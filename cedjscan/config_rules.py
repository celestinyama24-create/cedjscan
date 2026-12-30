"""Règles statiques appliquées aux fichiers de configuration."""
from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from .rule_constants import SECRET_NAMES, SEV_CRITICAL, SEV_INFO
from .secret_detection import PLACEHOLDER, _usable_candidate

if TYPE_CHECKING:
    from .scanner import ScanResult


DATABASE_URL_CREDENTIALS = re.compile(
    r"(?i)(?:jdbc:)?(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss)"
    r"(?:\+[a-z0-9_.-]+)?://[^/@:\s]+:[^/@\s]+@"
)


def _has_database_url_credentials(value: str) -> bool:
    """Repère les identifiants intégrés à une URL de base de données connue."""
    return DATABASE_URL_CREDENTIALS.search(value) is not None

CONFIG_SECRET_LINE = re.compile(
    r"""^\s*(?:export\s+)?(?P<key>"[^"]+"|'[^']+'|[A-Za-z_][A-Za-z0-9_-]*)\s*(?P<separator>=|:)\s*(?P<value>.*?)\s*$"""
)
PLACEHOLDER_SECRET = re.compile(
    r"^(?:your[_ -].*|change[_ -]?me|replace[_ -].*|placeholder|example|<.*>|\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*)$",
    re.IGNORECASE,
)


def _config_secret_value(raw_value: str) -> str | None:
    """Retourne une valeur de secret exploitable, sans commentaires ni placeholders."""
    value = raw_value.strip().rstrip(",").strip()
    if not value:
        return None
    if value.startswith(('"', "'")):
        quote = value[0]
        end = value.rfind(quote)
        if end <= 0:
            return None
        value = value[1:end]
    else:
        value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
    if len(value) < 4 or value.lower() in {"null", "none", "true", "false"}:
        return None
    if re.match(r"https?://", value, re.IGNORECASE) or PLACEHOLDER.fullmatch(value):
        return None
    if len(value) >= 32 and not _usable_candidate(value):
        return None
    return value


def scan_config_file(path: Path, result: ScanResult) -> None:
    """Recherche les secrets évidents dans .env, YAML et JSON sans exécuter le contenu."""
    finding_start = len(result.findings)
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeError, RecursionError, MemoryError):
        del result.findings[finding_start:]
        result.add(
            str(path), 0, "PARSE-001", SEV_INFO,
            "Fichier de configuration inaccessible ou impossible à analyser ; son contenu n'a pas été contrôlé.",
            "Vérifier les droits de lecture, l'encodage et la structure du fichier.",
        )
        return
    is_env = path.name.startswith(".env") or path.suffix.lower() == ".env"
    is_json = path.suffix.lower() == ".json"
    json_pair = re.compile(r'"(?P<key>[^"\\]+)"\s*:\s*(?P<value>"(?:\\.|[^"\\])*")')
    for line_number, line in enumerate(content.splitlines(), start=1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        if is_json:
            for match in json_pair.finditer(line):
                key = match.group("key")
                if _has_database_url_credentials(match.group("value")):
                    result.add(
                        str(path), line_number, "SEC-002", SEV_CRITICAL,
                        "Identifiants intégrés en clair dans une URL de base de données.",
                        "Retirer les identifiants de l'URL codée en dur et les charger depuis une variable d'environnement ou un gestionnaire de secrets.",
                    )
                if SECRET_NAMES.fullmatch(key) and _config_secret_value(match.group("value")) is not None:
                    result.add(
                        str(path), line_number, "SEC-001", SEV_CRITICAL,
                        f"Secret potentiellement codé en dur dans le fichier de configuration (« {key} »).",
                        "Remplacer cette valeur par une variable d'environnement ou un gestionnaire de secrets.",
                    )
            continue
        match = CONFIG_SECRET_LINE.match(line)
        if not match:
            continue
        key = match.group("key").strip("\"'")
        separator = match.group("separator")
        if (is_env and separator != "=") or (not is_env and separator != ":"):
            continue
        if _has_database_url_credentials(match.group("value")):
            result.add(
                str(path), line_number, "SEC-002", SEV_CRITICAL,
                "Identifiants intégrés en clair dans une URL de base de données.",
                "Retirer les identifiants de l'URL codée en dur et les charger depuis une variable d'environnement ou un gestionnaire de secrets.",
            )
        if not SECRET_NAMES.fullmatch(key):
            continue
        if _config_secret_value(match.group("value")) is None:
            continue
        result.add(
            str(path), line_number, "SEC-001", SEV_CRITICAL,
            f"Secret potentiellement codé en dur dans le fichier de configuration (« {key} »).",
            "Remplacer cette valeur par une variable d'environnement ou un gestionnaire de secrets.",
        )
