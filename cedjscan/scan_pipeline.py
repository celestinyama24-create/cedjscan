"""Orchestration of cached per-file and project-wide Python scans."""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from typing import Any

from .access_control import scan_access_control
from .android_flutter_rules import scan_android_manifest, scan_dart_file
from .config import ScanConfig
from .config_rules import scan_config_file
from .data_exposure import scan_sensitive_response_exposure
from .result_models import ScanResult
from .rule_constants import SEV_INFO
from .scan_cache import (
    ScanCache,
    file_fingerprint,
    findings_from_cache,
    findings_to_cache,
)
from .secret_detection import scan_secret_text_file
from .sql_security import scan_sql_files
from .suppression import apply_suppressions
from .template_rules import scan_template_file
from .upload_rules import _flask_upload_size_limit_status


def scan_python_file(
    path: Path,
    result: ScanResult,
    external_function_taint_summaries: dict[tuple[str, str], list[dict[str, object]]] | None,
    visitor_cls: type[Any],
    source: str | None = None,
    tree: ast.Module | None = None,
) -> None:
    finding_start = len(result.findings)
    try:
        source_text = source if source is not None else path.read_text(
            encoding="utf-8-sig", errors="replace"
        )
        parsed_tree = tree if tree is not None else ast.parse(source_text, filename=str(path))
        visitor_cls(str(path), result, external_function_taint_summaries).visit(parsed_tree)
        scan_sensitive_response_exposure(parsed_tree, str(path), result)
        scan_access_control(parsed_tree, str(path), result)
        apply_suppressions(source_text, str(path), result, finding_start)
    except (SyntaxError, UnicodeError, RecursionError, MemoryError) as exc:
        del result.findings[finding_start:]
        result.add(
            str(path), getattr(exc, "lineno", 0) or 0, "PARSE-001", SEV_INFO,
            "Fichier non analysable (syntaxe, encodage ou limites de ressources).", "-",
        )
    except OSError:
        del result.findings[finding_start:]
        result.add(
            str(path), 0, "PARSE-001", SEV_INFO,
            "Fichier inaccessible ou impossible à analyser ; son contenu n'a pas pu être contrôlé.",
            "Vérifier les droits de lecture, l'encodage et la structure du fichier, puis relancer l'analyse.",
        )


def _module_name(path: Path, root: Path, directory_scan: bool) -> str:
    relative = path.relative_to(root) if directory_scan else Path(path.name)
    module = ".".join(relative.with_suffix("").parts)
    return module[:-9] if module.endswith(".__init__") else module


def _imports_from_tree(tree: ast.Module) -> list[str]:
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
            modules.update(
                f"{node.module}.{alias.name}"
                for alias in node.names
                if alias.name != "*"
            )
    return sorted(modules)


def _summary_to_cache(
    summary: dict[str, list[dict[str, object]]]
) -> dict[str, list[dict[str, object]]]:
    cached: dict[str, list[dict[str, object]]] = {}
    for function_name, items in summary.items():
        converted: list[dict[str, object]] = []
        for item in items:
            record = dict(item)
            for field_name in ("path_findings", "sql_findings"):
                value = record.get(field_name)
                if isinstance(value, list):
                    record[field_name] = findings_to_cache(value)
            converted.append(record)
        cached[function_name] = converted
    return cached


def _summary_from_cache(value: object) -> dict[str, list[dict[str, object]]] | None:
    if not isinstance(value, dict):
        return None
    restored: dict[str, list[dict[str, object]]] = {}
    for function_name, items in value.items():
        if not isinstance(function_name, str) or not isinstance(items, list):
            return None
        converted: list[dict[str, object]] = []
        for item in items:
            if not isinstance(item, dict):
                return None
            record = dict(item)
            for field_name in ("path_findings", "sql_findings"):
                if field_name in record:
                    findings = findings_from_cache(record[field_name])
                    if findings is None:
                        return None
                    record[field_name] = findings
            converted.append(record)
        restored[function_name] = converted
    return restored


def _summary_dependency_fingerprint(
    imports: list[str],
    external_summaries: dict[tuple[str, str], list[dict[str, object]]],
) -> str:
    relevant = {
        module: _summary_to_cache({
            function: summaries
            for (summary_module, function), summaries in external_summaries.items()
            if summary_module == module
        })
        for module in imports
    }
    encoded = json.dumps(relevant, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _valid_summary_cache(entry: dict[str, Any] | None) -> bool:
    if entry is None:
        return False
    summary = _summary_from_cache(entry.get("summary"))
    imports = entry.get("imports")
    upload_status = entry.get("upload_status")
    return (
        isinstance(summary, dict)
        and all(isinstance(name, str) and isinstance(items, list) for name, items in summary.items())
        and isinstance(imports, list)
        and all(isinstance(module, str) for module in imports)
        and isinstance(upload_status, list)
        and len(upload_status) == 3
        and isinstance(upload_status[0], bool)
        and isinstance(upload_status[1], bool)
        and (upload_status[2] is None or isinstance(upload_status[2], int))
    )


def _scan_independent_file(
    path: Path,
    root: Path,
    result: ScanResult,
    cache: ScanCache | None,
) -> None:
    fingerprint = file_fingerprint(path) if cache is not None else None
    key = cache.key_for(path, root) if cache is not None else ""
    if cache is not None and fingerprint is not None:
        entry = cache.load(key, fingerprint)
        if entry is not None:
            cached_findings = findings_from_cache(entry.get("findings"))
            if cached_findings is not None:
                result.findings.extend(cached_findings)
                return

    start = len(result.findings)
    suffix = path.suffix.lower()
    if suffix in {".html", ".htm", ".jinja", ".jinja2", ".j2"}:
        scan_template_file(path, result)
    elif path.name.startswith(".env") or suffix in {".env", ".yaml", ".yml", ".json"}:
        scan_config_file(path, result)
    elif suffix == ".dart":
        scan_dart_file(path, result)
    elif path.name == "AndroidManifest.xml":
        scan_android_manifest(path, result)
    scan_secret_text_file(path, result)
    if cache is not None and fingerprint is not None:
        cache.store(
            key,
            fingerprint,
            {"findings": findings_to_cache(result.findings[start:])},
        )


def scan_directory(
    root: Path,
    visitor_cls: type[Any],
    config: ScanConfig | None = None,
    *,
    cache_dir: Path | None = None,
    use_cache: bool = True,
) -> ScanResult:
    """Analyse un fichier ou répertoire avec cache déterministe par empreinte."""
    result = ScanResult()
    config = config or ScanConfig()
    root = Path(root)
    if root.is_symlink() or not root.exists():
        return result

    directory_scan = root.is_dir()
    cache = ScanCache(root, cache_dir) if use_cache else None
    paths = [root] if root.is_file() else sorted(root.rglob("*"))
    python_paths: list[Path] = []
    sql_paths: list[Path] = []
    python_states: dict[Path, dict[str, Any]] = {}

    for path in paths:
        if directory_scan and path.is_symlink():
            continue
        if not path.is_file():
            continue
        if cache is not None and cache.contains_path(path):
            continue
        if directory_scan:
            relative_parts = path.relative_to(root).parts
            if any(part.lower() in config.exclude_dirs for part in relative_parts[:-1]):
                continue
        suffix = path.suffix.lower()
        if suffix == ".py":
            python_paths.append(path)
        elif suffix == ".sql":
            sql_paths.append(path)
        else:
            _scan_independent_file(path, root, result, cache)

    # Pass 1: reuse or compute each module's function summaries and import list.
    external_summaries: dict[tuple[str, str], list[dict[str, object]]] = {}
    for python_path in python_paths:
        key = cache.key_for(python_path, root) if cache is not None else ""
        try:
            raw_source = python_path.read_bytes()
            source = raw_source.decode("utf-8-sig", errors="replace")
            fingerprint = hashlib.sha256(raw_source).hexdigest()
        except OSError:
            source = None
            fingerprint = None
        entry = cache.load(key, fingerprint) if cache is not None and fingerprint else None
        tree: ast.AST | None = None
        if entry is not None and _valid_summary_cache(entry):
            summary = _summary_from_cache(entry["summary"]) or {}
            imports_value = entry.get("imports")
            imports = imports_value if isinstance(imports_value, list) else []
            upload_value = entry.get("upload_status")
            upload_status = (
                upload_value[0], upload_value[1], upload_value[2]
            ) if isinstance(upload_value, list) else (False, False, None)
        else:
            summary = {}
            imports = []
            upload_status = (False, False, None)
            if source is not None:
                try:
                    tree = ast.parse(source, filename=str(python_path))
                    imports = _imports_from_tree(tree)
                    summary_visitor = visitor_cls(str(python_path), ScanResult())
                    try:
                        summary_visitor.visit(tree)
                        summary = summary_visitor.function_taint_summaries
                    except (RecursionError, MemoryError):
                        summary = {}
                    upload_status = _flask_upload_size_limit_status(python_path, tree)
                except (SyntaxError, UnicodeError, RecursionError, MemoryError):
                    summary = {}
                    imports = []
                    upload_status = (False, False, None)
        module_name = _module_name(python_path, root, directory_scan)
        for function_name, summaries in summary.items():
            if isinstance(function_name, str) and isinstance(summaries, list):
                external_summaries[(module_name, function_name)] = summaries
        python_states[python_path] = {
            "source": source,
            "fingerprint": fingerprint,
            "key": key,
            "entry": entry,
            "tree": tree,
            "summary": summary,
            "imports": imports,
            "upload_status": upload_status,
            "module_name": module_name,
        }

    # Pass 2: a module is rescanned only if its own content or imported summaries changed.
    upload_statuses: dict[Path, tuple[bool, bool, int | None]] = {}
    for python_path in python_paths:
        state = python_states[python_path]
        dependency_fingerprint = _summary_dependency_fingerprint(
            state["imports"], external_summaries
        )
        findings_fingerprint = hashlib.sha256(
            f'{state["fingerprint"] or "unreadable"}:{dependency_fingerprint}'.encode("utf-8")
        ).hexdigest()
        entry = state["entry"]
        if (
            cache is not None
            and entry is not None
            and entry.get("findings_fingerprint") == findings_fingerprint
        ):
            cached_findings = findings_from_cache(entry.get("findings"))
        else:
            cached_findings = None
        if cached_findings is not None:
            result.findings.extend(cached_findings)
        else:
            start = len(result.findings)
            source = state["source"]
            tree = state["tree"]
            if tree is None and source is not None:
                try:
                    tree = ast.parse(source, filename=str(python_path))
                except (SyntaxError, UnicodeError, RecursionError, MemoryError):
                    tree = None
            scan_python_file(
                python_path,
                result,
                external_summaries,
                visitor_cls,
                source=source,
                tree=tree,
            )
            scan_secret_text_file(python_path, result)
            if cache is not None and state["fingerprint"] is not None:
                cache.store(
                    state["key"],
                    state["fingerprint"],
                    {
                        "summary": _summary_to_cache(state["summary"]),
                        "imports": state["imports"],
                        "upload_status": list(state["upload_status"]),
                        "findings_fingerprint": findings_fingerprint,
                        "findings": findings_to_cache(result.findings[start:]),
                    },
                )
        upload_statuses[python_path] = state["upload_status"]

    # SQL migrations are analysed as one group because RLS, tables and grants
    # can be declared in different files and order matters.
    if sql_paths:
        sql_fingerprints = [
            (cache.key_for(path, root) if cache is not None else str(path), file_fingerprint(path))
            for path in sorted(sql_paths)
        ]
        group_fingerprint = hashlib.sha256(
            json.dumps(sql_fingerprints, sort_keys=True).encode("utf-8")
        ).hexdigest()
        cached_sql = cache.load("__group__:sql", group_fingerprint) if cache is not None else None
        sql_findings = findings_from_cache(cached_sql.get("findings")) if cached_sql else None
        if sql_findings is not None:
            result.findings.extend(sql_findings)
        else:
            start = len(result.findings)
            scan_sql_files(sql_paths, result)
            if cache is not None:
                cache.store(
                    "__group__:sql",
                    group_fingerprint,
                    {"findings": findings_to_cache(result.findings[start:])},
                )
        for sql_path in sql_paths:
            # Secret scanning remains per-file; it has no cross-migration state.
            _scan_independent_secret_only(sql_path, root, result, cache)

    # Upload limits are project-wide, but each file's AST result is cached.
    upload_location = None
    has_size_limit = False
    for python_path in python_paths:
        has_upload, limit_declared, upload_line = upload_statuses[python_path]
        if has_upload and upload_line is not None and upload_location is None:
            upload_location = (python_path, upload_line)
        if limit_declared:
            has_size_limit = True
    if upload_location is not None and not has_size_limit:
        upload_path, upload_line = upload_location
        result.add(
            str(upload_path), upload_line, "UPLOAD-003", SEV_INFO,
            "Aucune déclaration de limite Flask MAX_CONTENT_LENGTH n'a été repérée dans les fichiers Python analysés pour ce téléversement.",
            "Définir une limite positive avec app.config['MAX_CONTENT_LENGTH'] (par exemple en octets) et appliquer également une limite au niveau du serveur ou du proxy. Une protection externe peut déjà exister ; vérifiez la configuration complète du déploiement.",
        )

    if config.enabled_rules:
        result.findings = [
            finding for finding in result.findings
            if config.enabled_rules.get(finding.rule, True)
        ]
    return result


def _scan_independent_secret_only(
    path: Path, root: Path, result: ScanResult, cache: ScanCache | None
) -> None:
    fingerprint = file_fingerprint(path) if cache is not None else None
    key = cache.key_for(path, root) if cache is not None else ""
    if cache is not None and fingerprint is not None:
        entry = cache.load(key, fingerprint)
        if entry is not None:
            cached_findings = findings_from_cache(entry.get("findings"))
            if cached_findings is not None:
                result.findings.extend(cached_findings)
                return
    start = len(result.findings)
    scan_secret_text_file(path, result)
    if cache is not None and fingerprint is not None:
        cache.store(key, fingerprint, {"findings": findings_to_cache(result.findings[start:])})
