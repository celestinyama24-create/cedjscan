"""Conservative Android manifest and Flutter/Dart security checks."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .result_models import ScanResult
from .rule_constants import SEV_HIGH, SEV_INFO, SEV_MEDIUM

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
SENSITIVE_PREF_KEY = re.compile(
    r"(?:token|password|passwd|secret|api[_-]?key|auth|credential|private[_-]?key)",
    re.IGNORECASE,
)
HTTP_URL = re.compile(r"""https?://[A-Za-z0-9.-]+(?::\d+)?(?:/[^\s"'<>]*)?""", re.IGNORECASE)


def _line_for(source: str, needle: str) -> int:
    index = source.find(needle)
    return source.count("\n", 0, index) + 1 if index >= 0 else 1


def _attr(element: ET.Element, name: str) -> str | None:
    return element.attrib.get(ANDROID_NS + name) or element.attrib.get(name)


def _is_launcher(intent_filter: ET.Element) -> bool:
    has_main = any(
        _attr(action, "name") == "android.intent.action.MAIN"
        for action in intent_filter.findall("action")
    )
    has_launcher = any(
        _attr(category, "name") == "android.intent.category.LAUNCHER"
        for category in intent_filter.findall("category")
    )
    return has_main and has_launcher


def _component_is_launcher(component: ET.Element) -> bool:
    return any(_is_launcher(item) for item in component.findall("intent-filter"))


def _component_has_unrestricted_scheme(component: ET.Element) -> bool:
    for intent_filter in component.findall("intent-filter"):
        for data in intent_filter.findall("data"):
            scheme = (_attr(data, "scheme") or "").lower()
            if scheme and scheme not in {"http", "https"} and not _attr(data, "host"):
                return True
    return False


def _check_manifest_backup(path: Path, source: str, application: ET.Element, result: ScanResult) -> None:
    allow_backup = _attr(application, "allowBackup")
    if allow_backup is None or allow_backup.lower() == "true":
        needle = "allowBackup" if allow_backup is not None else "<application"
        result.add(
            str(path), _line_for(source, needle), "ANDROID-001", SEV_MEDIUM,
            "La sauvegarde Android est activée ou laissée à sa valeur par défaut ; des données locales peuvent être incluses dans les sauvegardes.",
            "Définir android:allowBackup=\"false\" si les données ne doivent pas être sauvegardées, et examiner séparément les règles d'extraction Android 12+.",
        )


def _check_exported_component(
    path: Path, source: str, component: ET.Element, result: ScanResult
) -> None:
    exported = _attr(component, "exported")
    if exported is None or exported.lower() != "true":
        return
    permission = _attr(component, "permission")
    if component.tag == "provider":
        permission = permission or _attr(component, "readPermission") or _attr(component, "writePermission")
    launcher = _component_is_launcher(component)
    custom_scheme = _component_has_unrestricted_scheme(component)
    protected_component = component.tag in {"service", "receiver", "provider"}
    unprotected_activity = (
        component.tag in {"activity", "activity-alias"}
        and not launcher and not custom_scheme
    )
    if not permission and (protected_component or unprotected_activity):
        name = _attr(component, "name") or component.tag
        result.add(
            str(path), _line_for(source, name), "ANDROID-002", SEV_HIGH,
            f"Composant Android exporté sans permission de protection ({name}).",
            "Restreindre l'export avec android:exported=\"false\" ou exiger une permission adaptée aux appelants autorisés.",
        )


def _check_custom_deep_links(
    path: Path, source: str, component: ET.Element, result: ScanResult
) -> None:
    if component.tag not in {"activity", "activity-alias"} or _component_is_launcher(component):
        return
    for intent_filter in component.findall("intent-filter"):
        for data in intent_filter.findall("data"):
            scheme = (_attr(data, "scheme") or "").lower()
            host = _attr(data, "host")
            if not scheme or scheme in {"http", "https"} or host:
                continue
            result.add(
                str(path), _line_for(source, scheme), "ANDROID-004", SEV_MEDIUM,
                f"Deep link avec schéma personnalisé « {scheme} » exposé sans permission ni hôte restrictif.",
                "Valider strictement chaque paramètre reçu, éviter les actions sensibles depuis ce deep link et envisager un Android App Link HTTPS vérifié.",
            )
            break


def _check_manifest_components(
    path: Path, source: str, application: ET.Element, result: ScanResult
) -> None:
    components = {"activity", "activity-alias", "service", "receiver", "provider"}
    for component in application:
        if component.tag not in components:
            continue
        _check_exported_component(path, source, component, result)
        _check_custom_deep_links(path, source, component, result)


def _check_cleartext_traffic(
    path: Path, source: str, application: ET.Element, result: ScanResult
) -> None:
    cleartext = _attr(application, "usesCleartextTraffic")
    if cleartext and cleartext.lower() == "true":
        result.add(
            str(path), _line_for(source, "usesCleartextTraffic"), "ANDROID-003", SEV_HIGH,
            "Le trafic HTTP en clair est explicitement autorisé par l'application Android.",
            "Désactiver android:usesCleartextTraffic et utiliser HTTPS ; si une exception est indispensable, la limiter par domaine dans networkSecurityConfig.",
        )


def scan_android_manifest(path: Path, result: ScanResult) -> None:
    """Inspect one AndroidManifest.xml without executing or resolving resources."""
    start = len(result.findings)
    try:
        source = path.read_text(encoding="utf-8-sig")
        root = ET.fromstring(source)
    except (OSError, UnicodeError, ET.ParseError, RecursionError, MemoryError):
        del result.findings[start:]
        result.add(
            str(path), 0, "PARSE-001", SEV_INFO,
            "Manifest Android illisible ou XML mal formé ; ses paramètres n'ont pas été contrôlés.",
            "Vérifier l'encodage UTF-8 et la structure XML, puis relancer l'analyse.",
        )
        return
    application = root.find("application")
    if application is None:
        return
    _check_manifest_backup(path, source, application, result)
    _check_manifest_components(path, source, application, result)
    _check_cleartext_traffic(path, source, application, result)


def _blank_comment_range(
    source: str, output: list[str], start: int, end: int
) -> None:
    for position in range(start, end):
        if source[position] != "\\n":
            output[position] = " "


def _line_comment_end(source: str, start: int) -> int:
    end = source.find("\\n", start)
    return len(source) if end < 0 else end


def _block_comment_end(source: str, start: int) -> int:
    end = source.find("*/", start + 2)
    return len(source) if end < 0 else end + 2


def _advance_dart_string(
    source: str, index: int, quote: str, triple: bool
) -> tuple[int, str | None, bool]:
    if triple and source.startswith(quote * 3, index):
        return index + 3, None, False
    if not triple and source[index] == quote and (
        index == 0 or source[index - 1] != "\\\\"
    ):
        return index + 1, None, False
    return index + 1, quote, triple


def _without_dart_comments(source: str) -> str:
    """Blank Dart comments outside strings while preserving offsets and newlines."""
    output = list(source)
    index = 0
    quote: str | None = None
    triple = False
    while index < len(source):
        if quote is not None:
            index, quote, triple = _advance_dart_string(source, index, quote, triple)
            continue
        if source.startswith("//", index):
            end = _line_comment_end(source, index)
            _blank_comment_range(source, output, index, end)
            index = end
            continue
        if source.startswith("/*", index):
            end = _block_comment_end(source, index)
            _blank_comment_range(source, output, index, end)
            index = end
            continue
        if source.startswith("'''", index) or source.startswith('"""', index):
            quote, triple = source[index], True
            index += 3
            continue
        if source[index] in {"'", '"'}:
            quote = source[index]
        index += 1
    return "".join(output)

def scan_dart_file(path: Path, result: ScanResult) -> None:
    """Find plaintext HTTP endpoints and sensitive values stored in SharedPreferences."""
    start = len(result.findings)
    try:
        source = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError, RecursionError, MemoryError):
        del result.findings[start:]
        result.add(
            str(path), 0, "PARSE-001", SEV_INFO,
            "Fichier Dart inaccessible ou impossible à analyser ; son contenu n'a pas été contrôlé.",
            "Vérifier les droits de lecture et l'encodage, puis relancer l'analyse.",
        )
        return

    # Remove comments before searching, while preserving line positions.
    visible = _without_dart_comments(source)
    for match in HTTP_URL.finditer(visible):
        url = match.group(0)
        host_match = re.match(r"https?://([^/:]+)", url, re.IGNORECASE)
        host = host_match.group(1).lower() if host_match else ""
        if host in {"localhost", "127.0.0.1", "10.0.2.2", "example.com"} or host.endswith(".example"):
            continue
        if url.lower().startswith("http://"):
            line = visible.count("\n", 0, match.start()) + 1
            result.add(
                str(path), line, "ANDROID-003", SEV_HIGH,
                "URL HTTP codée en dur dans le code Flutter ; le trafic réseau peut être intercepté ou modifié.",
                "Utiliser HTTPS avec validation normale des certificats ; ne pas contourner les contrôles TLS.",
            )

    for match in re.finditer(
        r"""\b(?:SharedPreferences|prefs|preferences|_prefs)\s*\.\s*set(?:String|Int|Bool)\s*\(\s*(['"])(?P<key>[^'"]+)\1""",
        visible,
    ):
        key = match.group("key")
        if not SENSITIVE_PREF_KEY.search(key):
            continue
        line = visible.count("\n", 0, match.start()) + 1
        result.add(
            str(path), line, "ANDROID-005", SEV_HIGH,
            f"Valeur sensible enregistrée dans SharedPreferences sous la clé « {key} ».",
            "Ne pas stocker de jeton, mot de passe ou clé dans SharedPreferences ; utiliser Android Keystore via un stockage sécurisé adapté, et prévoir la rotation des secrets déjà exposés.",
        )
