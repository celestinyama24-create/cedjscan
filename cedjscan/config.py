"""Project configuration loaded from an optional cedjscan.toml file."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .rule_metadata import KNOWN_RULE_IDS

DEFAULT_EXCLUDED_DIRS = frozenset({
    ".git", ".venv", "venv", "tests", "test", "fixtures",
    "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".cache", ".eggs", "build", "dist", "node_modules",
})
TEST_DIR_NAMES = frozenset({"tests", "test", "fixtures"})
CONFIDENCE_LEVELS = frozenset({"low", "medium", "high"})
FAIL_ON_LEVELS = frozenset({
    "critique", "haute", "moyenne", "faible", "info",
    "critical", "high", "medium", "low", "none",
})


class ConfigError(ValueError):
    """Raised when cedjscan.toml is invalid or inconsistent."""


@dataclass(frozen=True)
class ScanConfig:
    exclude_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS
    enabled_rules: dict[str, bool] = field(default_factory=dict)
    min_confidence: str = "low"
    fail_on: str = "haute"
    config_path: Path | None = None


def _mapping(value: Any, section: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"La section [{section}] doit être une table TOML.")
    return value


def load_scan_config(root: Path, config_path: Path | None = None) -> ScanConfig:
    """Load and validate explicit or project-local configuration."""
    root = Path(root)
    target_root = root if root.is_dir() else root.parent
    path = Path(config_path) if config_path is not None else target_root / "cedjscan.toml"
    if not path.exists():
        if config_path is not None:
            raise ConfigError(f"Fichier de configuration introuvable : {path}")
        return ScanConfig()
    if path.is_dir():
        raise ConfigError(f"Le chemin de configuration doit être un fichier : {path}")

    try:
        try:
            import tomllib
        except ImportError:  # Python 3.10
            import tomli as tomllib  # type: ignore[no-redef]
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise ConfigError(f"Configuration TOML illisible ({path}) : {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError("Le document cedjscan.toml doit contenir une table.")
    unknown_sections = set(raw) - {"scan", "rules", "thresholds"}
    if unknown_sections:
        raise ConfigError("Sections inconnues : " + ", ".join(sorted(unknown_sections)))

    scan = _mapping(raw.get("scan", {}), "scan")
    unknown_scan_keys = set(scan) - {"exclude_dirs", "include_tests"}
    if unknown_scan_keys:
        raise ConfigError("Clés [scan] inconnues : " + ", ".join(sorted(unknown_scan_keys)))

    exclude_dirs = set(DEFAULT_EXCLUDED_DIRS)
    include_tests = scan.get("include_tests", False)
    if not isinstance(include_tests, bool):
        raise ConfigError("[scan].include_tests doit être true ou false.")
    if include_tests:
        exclude_dirs.difference_update(TEST_DIR_NAMES)

    custom_excludes = scan.get("exclude_dirs", [])
    if not isinstance(custom_excludes, list) or any(
        not isinstance(item, str) or not item.strip() for item in custom_excludes
    ):
        raise ConfigError("[scan].exclude_dirs doit être une liste de noms de dossiers non vides.")
    exclude_dirs.update(item.strip().lower() for item in custom_excludes)

    rules = _mapping(raw.get("rules", {}), "rules")
    enabled_rules: dict[str, bool] = {}
    for rule_id, enabled in rules.items():
        if rule_id not in KNOWN_RULE_IDS:
            raise ConfigError(f"Identifiant de règle inconnu dans [rules] : {rule_id}")
        if not isinstance(enabled, bool):
            raise ConfigError(f"[rules].{rule_id} doit être true ou false.")
        enabled_rules[rule_id] = enabled

    thresholds = _mapping(raw.get("thresholds", {}), "thresholds")
    unknown_thresholds = set(thresholds) - {"min_confidence", "fail_on"}
    if unknown_thresholds:
        raise ConfigError("Clés [thresholds] inconnues : " + ", ".join(sorted(unknown_thresholds)))
    min_confidence = thresholds.get("min_confidence", "low")
    if not isinstance(min_confidence, str) or min_confidence not in CONFIDENCE_LEVELS:
        raise ConfigError("[thresholds].min_confidence doit être low, medium ou high.")
    fail_on = thresholds.get("fail_on", "haute")
    if not isinstance(fail_on, str) or fail_on not in FAIL_ON_LEVELS:
        raise ConfigError("[thresholds].fail_on contient une sévérité inconnue.")

    return ScanConfig(
        exclude_dirs=frozenset(exclude_dirs),
        enabled_rules=enabled_rules,
        min_confidence=min_confidence,
        fail_on=fail_on,
        config_path=path.resolve(),
    )
