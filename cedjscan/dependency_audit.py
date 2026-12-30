"""Audit intégré des dépendances Python avec la base publique OSV et un cache local."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .result_models import ScanResult
from .scanner import SEV_HIGH

try:
    import tomllib
except ImportError:  # pragma: no cover - exercised by the Python 3.10 test matrix
    import tomli as tomllib  # type: ignore[no-redef]


OSV_QUERY_URL = "https://api.osv.dev/v1/query"
CACHE_TTL_DAYS = 7
REQUEST_TIMEOUT_SECONDS = 20
_REQUIREMENT = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*===?\s*([^\s;#]+)"
)
_EXCLUDED = {
    ".git", ".venv", "venv", "node_modules", "__pycache__",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".cache", ".eggs", "build", "dist",
}


class DependencyAuditError(RuntimeError):
    """Erreur de lecture, de cache ou de consultation de la base OSV."""


class DependencyAuditBatchError(DependencyAuditError):
    """Some dependency inputs could not be checked; successful results are retained."""

    def __init__(
        self,
        errors: list[str],
        partial_result: "DependencyAuditResult",
        checked_count: int,
        total_count: int,
    ):
        self.errors = errors
        self.partial_result = partial_result
        self.checked_count = checked_count
        self.total_count = total_count
        super().__init__("; ".join(errors))


@dataclass(frozen=True)
class DependencySpec:
    name: str
    version: str
    source: Path
    line: int = 0


@dataclass
class DependencyAuditResult(ScanResult):
    files_checked: int = 0
    files_total: int = 0
    packages_checked: int = 0
    packages_total: int = 0
    warnings: list[str] = field(default_factory=list)


def default_cache_dir(*, system: str | None = None) -> Path:
    """Return the platform cache location, overridable for tests and managed installs."""
    override = os.environ.get("CEDJSCAN_CACHE_DIR")
    if override:
        return Path(override).expanduser() / "osv"
    if (system or os.name) == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
        return base / "CEDJSCAN" / "cache" / "osv"
    xdg_cache_home = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg_cache_home).expanduser() if xdg_cache_home else Path.home() / ".cache"
    return base / "cedjscan" / "osv"


def _inside_excluded_directory(path: Path) -> bool:
    return any(part.lower() in _EXCLUDED for part in path.parts)


def _is_safe_dependency_file(path: Path, root: Path) -> bool:
    if path.is_symlink():
        return False
    try:
        resolved_path = path.resolve(strict=True)
        resolved_root = root.resolve(strict=True)
        resolved_path.relative_to(resolved_root)
    except (OSError, ValueError):
        return False
    return resolved_path.is_file()


def find_requirement_files(root: Path) -> list[Path]:
    """Find requirements files without traversing virtual environments or caches."""
    root = Path(root)
    if root.is_file():
        candidates = [root] if root.name.startswith("requirements") and root.suffix == ".txt" else []
    elif root.is_dir():
        candidates = sorted(root.rglob("requirements*.txt"))
    else:
        candidates = []
    base = root if root.is_dir() else root.parent
    return [
        path for path in candidates
        if not _inside_excluded_directory(path) and _is_safe_dependency_file(path, base)
    ]


def find_locked_project_dirs(root: Path) -> list[Path]:
    """Find project directories containing supported PEP 751 pylock files."""
    root = Path(root)
    if root.is_file() and not root.name.startswith("pylock."):
        return []
    search_root = root.parent if root.is_file() else root
    if not search_root.is_dir():
        return []
    projects: set[Path] = set()
    for pattern in ("pylock.toml", "pylock.*.toml"):
        for lockfile in search_root.rglob(pattern):
            if not _inside_excluded_directory(lockfile) and _is_safe_dependency_file(lockfile, search_root):
                projects.add(lockfile.parent)
    return sorted(projects)


def find_locked_project_files(root: Path) -> list[Path]:
    """Find each supported PEP 751 lockfile, including named pylock variants."""
    files: list[Path] = []
    for project_dir in find_locked_project_dirs(root):
        for pattern in ("pylock.toml", "pylock.*.toml"):
            files.extend(
                path for path in project_dir.glob(pattern)
                if not _inside_excluded_directory(path)
                and _is_safe_dependency_file(path, project_dir)
            )
    return sorted(set(files))


def _normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_requirements_file(path: Path) -> tuple[list[DependencySpec], int]:
    specs: list[DependencySpec] = []
    skipped = 0
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeError) as exc:
        raise DependencyAuditError(f"Impossible de lire {path}: {exc}") from exc
    for number, raw in enumerate(lines, start=1):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
            skipped += 1
            continue
        if line.startswith("-"):
            continue
        match = _REQUIREMENT.match(line)
        if not match:
            if re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*", line):
                skipped += 1
            continue
        name, version = match.groups()
        if "*" in version or version.startswith("("):
            skipped += 1
            continue
        specs.append(DependencySpec(_normalize_name(name), version, path, number))
    return specs, skipped


def _parse_pylock_file(path: Path) -> list[DependencySpec]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise DependencyAuditError(f"Fichier pylock illisible ({path}): {exc}") from exc
    packages = data.get("packages", [])
    if not isinstance(packages, list):
        raise DependencyAuditError(f"Structure PEP 751 invalide dans {path}: packages doit être une liste.")
    specs: list[DependencySpec] = []
    for package in packages:
        if not isinstance(package, dict):
            raise DependencyAuditError(f"Entrée package invalide dans {path}.")
        name, version = package.get("name"), package.get("version")
        if not isinstance(name, str) or not name.strip() or not isinstance(version, str) or not version.strip():
            raise DependencyAuditError(f"Nom ou version absent dans {path}.")
        specs.append(DependencySpec(_normalize_name(name), version, path))
    return specs


def _cache_path(cache_dir: Path, name: str, version: str) -> Path:
    key = hashlib.sha256(f"pypi:{_normalize_name(name)}@{version}".encode("utf-8")).hexdigest()
    return cache_dir / f"{key}.json"


def _read_cache(path: Path) -> tuple[list[dict], datetime] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        fetched_at = datetime.fromisoformat(data["fetched_at"].replace("Z", "+00:00"))
        vulnerabilities = data["vulnerabilities"]
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError):
        return None
    if fetched_at.tzinfo is None or not isinstance(vulnerabilities, list):
        return None
    if any(not isinstance(item, dict) or not isinstance(item.get("id"), str) for item in vulnerabilities):
        return None
    return vulnerabilities, fetched_at.astimezone(timezone.utc)


def _write_cache(path: Path, vulnerabilities: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": 1,
        "source": "OSV",
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "vulnerabilities": vulnerabilities,
    }
    temporary_name = ""
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=path.parent, prefix=path.name, suffix=".tmp", delete=False
        ) as stream:
            temporary_name = stream.name
            json.dump(payload, stream, ensure_ascii=False, sort_keys=True)
        Path(temporary_name).replace(path)
    finally:
        if temporary_name:
            Path(temporary_name).unlink(missing_ok=True)


def _fetch_osv_vulnerabilities(name: str, version: str, timeout: int = REQUEST_TIMEOUT_SECONDS) -> list[dict]:
    query: dict[str, object] = {
        "package": {"name": _normalize_name(name), "ecosystem": "PyPI"},
        "version": version,
    }
    vulnerabilities: list[dict] = []
    page_count = 0
    while True:
        request = Request(
            OSV_QUERY_URL,
            data=json.dumps(query).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "CEDJSCAN-dependency-audit",
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise DependencyAuditError(f"OSV indisponible pour {name}=={version}: {exc}") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("vulns", []), list):
            raise DependencyAuditError(f"Réponse OSV invalide pour {name}=={version}.")
        page = payload.get("vulns", [])
        if any(not isinstance(item, dict) or not isinstance(item.get("id"), str) for item in page):
            raise DependencyAuditError(f"Entrée de vulnérabilité OSV invalide pour {name}=={version}.")
        vulnerabilities.extend(page)
        token = payload.get("next_page_token")
        if not token:
            return vulnerabilities
        if not isinstance(token, str) or page_count >= 19:
            raise DependencyAuditError(f"Pagination OSV invalide ou trop longue pour {name}=={version}.")
        query["page_token"] = token
        page_count += 1


def _load_vulnerabilities(
    name: str,
    version: str,
    cache_dir: Path,
    offline: bool,
    ttl_days: int,
    warnings: list[str],
) -> list[dict]:
    cache_file = _cache_path(cache_dir, name, version)
    cached = _read_cache(cache_file) if cache_file.exists() else None
    now = datetime.now(timezone.utc)
    if cached:
        cached_vulns, fetched_at = cached
        stale = now - fetched_at > timedelta(days=ttl_days)
        if not stale:
            return cached_vulns
        if offline:
            warnings.append(
                f"Cache OSV périmé pour {name}=={version} (dernière vérification : {fetched_at.date()}); résultats utilisés hors ligne."
            )
            return cached_vulns
    else:
        fetched_at = None
        cached_vulns = []

    if offline:
        raise DependencyAuditError(
            f"osv-cache-miss: aucune entrée de cache OSV pour {name}=={version}; lancez une analyse en ligne pour créer le cache."
        )
    try:
        vulnerabilities = _fetch_osv_vulnerabilities(name, version)
    except DependencyAuditError as exc:
        if cached:
            warnings.append(
                f"Base OSV inaccessible ; cache périmé utilisé pour {name}=={version} (dernière vérification : {fetched_at.date()})."
            )
            return cached_vulns
        raise exc
    try:
        _write_cache(cache_file, vulnerabilities)
    except OSError as exc:
        warnings.append(f"Impossible d'enregistrer le cache OSV pour {name}=={version}: {exc}")
    return vulnerabilities


def _fixed_versions(vulnerability: dict) -> list[str]:
    versions: set[str] = set()
    for affected in vulnerability.get("affected", []):
        if not isinstance(affected, dict):
            continue
        for version_range in affected.get("ranges", []):
            if not isinstance(version_range, dict):
                continue
            for event in version_range.get("events", []):
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    versions.add(event["fixed"])
    return sorted(versions)


def _add_vulnerabilities(spec: DependencySpec, vulnerabilities: list[dict], result: ScanResult) -> None:
    for vulnerability in vulnerabilities:
        vuln_id = vulnerability["id"]
        summary = vulnerability.get("summary") or ""
        if not isinstance(summary, str):
            summary = ""
        if not summary:
            details = vulnerability.get("details") or ""
            summary = details.splitlines()[0] if isinstance(details, str) and details else ""
        if len(summary) > 240:
            summary = summary[:237] + "..."
        aliases = vulnerability.get("aliases", [])
        alias = next((item for item in aliases if isinstance(item, str) and item.startswith("CVE-")), None)
        reference = f"{vuln_id} ({alias})" if alias else vuln_id
        fixes = _fixed_versions(vulnerability)
        fix_text = ", ".join(fixes) if fixes else "Aucune version corrigée indiquée par OSV"
        message = f"{spec.name} {spec.version} présente une vulnérabilité connue ({reference})."
        if summary:
            message += f" {summary}"
        result.add(
            str(spec.source),
            spec.line,
            "DEP-001",
            SEV_HIGH,
            message,
            f"Mettre à jour {spec.name} vers : {fix_text}. Vérifier la compatibilité avant déploiement.",
            confidence="medium",
        )


def scan_dependencies(
    root: Path,
    *,
    offline: bool = False,
    cache_dir: Path | None = None,
    cache_ttl_days: int = CACHE_TTL_DAYS,
) -> DependencyAuditResult:
    """Audit pinned PyPI dependencies against OSV, using fresh or stale local cache."""
    if cache_ttl_days < 0:
        raise ValueError("cache_ttl_days doit être positif ou nul.")
    root = Path(root)
    requirements_files = find_requirement_files(root)
    targets: list[tuple[Path, Callable[[Path], list[DependencySpec] | tuple[list[DependencySpec], int]]]] = [
        (path, _parse_requirements_file) for path in requirements_files
    ]
    targets.extend((path, _parse_pylock_file) for path in find_locked_project_files(root))
    result = DependencyAuditResult(files_total=len(targets))
    errors: list[str] = []
    specs: list[DependencySpec] = []
    for source, parser in targets:
        try:
            parsed = parser(source)
            if source.name.startswith("requirements"):
                if not isinstance(parsed, tuple):
                    raise DependencyAuditError(f"Résultat requirements invalide pour {source}.")
                file_specs, skipped = parsed
                specs.extend(file_specs)
                if skipped:
                    result.warnings.append(
                        f"{source}: {skipped} dépendance(s) non épinglée(s) ignorée(s); seules les versions exactes peuvent être auditées."
                    )
            else:
                if isinstance(parsed, tuple):
                    raise DependencyAuditError(f"Résultat pylock invalide pour {source}.")
                specs.extend(parsed)
            result.files_checked += 1
        except DependencyAuditError as exc:
            errors.append(f"{source}: {exc}")

    result.packages_total = len({(spec.name, spec.version) for spec in specs})
    cache = Path(cache_dir).expanduser() if cache_dir is not None else default_cache_dir()
    checked_keys: set[tuple[str, str]] = set()
    for spec in specs:
        key = (spec.name, spec.version)
        if key in checked_keys:
            continue
        checked_keys.add(key)
        try:
            vulnerabilities = _load_vulnerabilities(
                spec.name, spec.version, cache, offline, cache_ttl_days, result.warnings
            )
        except DependencyAuditError as exc:
            errors.append(f"{spec.name}=={spec.version}: {exc}")
            continue
        result.packages_checked += 1
        for matching in (item for item in specs if (item.name, item.version) == key):
            _add_vulnerabilities(matching, vulnerabilities, result)

    if errors:
        raise DependencyAuditBatchError(
            errors, result, result.packages_checked, result.packages_total
        )
    return result
