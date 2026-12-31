"""Cache local déterministe des résultats d'analyse par empreinte de fichier."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .result_models import Finding


CACHE_SCHEMA_VERSION = 1
CACHE_ENGINE_VERSION = "0.1.0-phase4.1"


def default_scan_cache_dir(*, system: str | None = None) -> Path:
    override = os.environ.get("CEDJSCAN_SCAN_CACHE_DIR")
    if override:
        return Path(override).expanduser()
    if (system or os.name) == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
        return base / "CEDJSCAN" / "cache" / "scans"
    xdg_cache_home = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg_cache_home).expanduser() if xdg_cache_home else Path.home() / ".cache"
    return base / "cedjscan" / "scans"


def file_fingerprint(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with Path(path).open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def findings_to_cache(findings: list[Finding]) -> list[dict[str, Any]]:
    return [
        {
            "file": item.file,
            "line": item.line,
            "rule": item.rule,
            "severity": item.severity,
            "message": item.message,
            "fix": item.fix,
            "dataflow": item.dataflow,
            "confidence": item.confidence,
        }
        for item in findings
    ]


def _valid_cached_dataflow(value: object) -> bool:
    if not isinstance(value, list):
        return False
    return not any(
        not isinstance(step, dict)
        or not isinstance(step.get("kind"), str)
        or not isinstance(step.get("label"), str)
        or not isinstance(step.get("file"), str)
        or isinstance(step.get("line"), bool)
        or not isinstance(step.get("line"), (int, str))
        for step in value
    )


def _valid_cached_finding(item: object, required: set[str]) -> bool:
    if not isinstance(item, dict) or not required.issubset(item):
        return False
    return (
        isinstance(item["file"], str)
        and not isinstance(item["line"], bool)
        and isinstance(item["line"], int)
        and isinstance(item["rule"], str)
        and isinstance(item["severity"], str)
        and isinstance(item["message"], str)
        and isinstance(item["fix"], str)
        and _valid_cached_dataflow(item["dataflow"])
        and item["confidence"] in {"low", "medium", "high"}
    )


def findings_from_cache(value: object) -> list[Finding] | None:
    if not isinstance(value, list):
        return None
    findings: list[Finding] = []
    required = {
        "file", "line", "rule", "severity", "message", "fix", "dataflow", "confidence"
    }
    for item in value:
        if not _valid_cached_finding(item, required):
            return None
        assert isinstance(item, dict)
        findings.append(
            Finding(
                file=item["file"],
                line=item["line"],
                rule=item["rule"],
                severity=item["severity"],
                message=item["message"],
                fix=item["fix"],
                dataflow=item["dataflow"],
                confidence=item["confidence"],
            )
        )
    return findings


class ScanCache:
    """One JSON entry per project-relative file (or named scan group)."""

    def __init__(self, root: Path, cache_dir: Path | None = None) -> None:
        root = Path(root)
        project_root = root.parent if root.is_file() else root
        self.project_root = project_root.resolve()
        base = Path(cache_dir).expanduser() if cache_dir is not None else default_scan_cache_dir()
        project_key = hashlib.sha256(str(self.project_root).encode("utf-8")).hexdigest()
        self.directory = base / project_key

    def key_for(self, path: Path, root: Path) -> str:
        root = Path(root)
        base = root.parent if root.is_file() else root
        try:
            relative = Path(path).resolve().relative_to(base.resolve())
            return relative.as_posix()
        except (OSError, ValueError):
            return Path(path).name

    def contains_path(self, path: Path) -> bool:
        try:
            Path(path).resolve().relative_to(self.directory.resolve())
            return True
        except (OSError, ValueError):
            return False

    def _entry_path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.directory / f"{digest}.json"

    def load(self, key: str, fingerprint: str) -> dict[str, Any] | None:
        path = self._entry_path(key)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return None
        if (
            not isinstance(data, dict)
            or data.get("schema") != CACHE_SCHEMA_VERSION
            or data.get("engine") != CACHE_ENGINE_VERSION
            or data.get("file_fingerprint") != fingerprint
        ):
            return None
        return data

    def store(self, key: str, fingerprint: str, payload: dict[str, Any]) -> None:
        path = self._entry_path(key)
        data = {
            "schema": CACHE_SCHEMA_VERSION,
            "engine": CACHE_ENGINE_VERSION,
            "file_fingerprint": fingerprint,
            **payload,
        }
        temporary_name = ""
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=path.parent,
                prefix=path.name, suffix=".tmp", delete=False,
            ) as stream:
                temporary_name = stream.name
                json.dump(data, stream, ensure_ascii=False, sort_keys=True)
            Path(temporary_name).replace(path)
        except (OSError, TypeError, ValueError):
            # A cache is an optimization only; cache I/O must never break a scan.
            return
        finally:
            if temporary_name:
                try:
                    Path(temporary_name).unlink(missing_ok=True)
                except OSError:
                    pass
