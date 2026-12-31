"""Orchestration of cached per-file and project-wide Python scans."""
from __future__ import annotations

import ast
import hashlib
import json
import os
from concurrent.futures import ProcessPoolExecutor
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


def _discover_python_file(
    path: Path,
) -> tuple[Path, list[str], tuple[bool, bool, int | None]]:
    """Prépare les dépendances et les métadonnées d'upload pour un module."""
    try:
        source = path.read_text(encoding="utf-8-sig", errors="replace")
        tree = ast.parse(source, filename=str(path))
        return path, _imports_from_tree(tree), _flask_upload_size_limit_status(path, tree)
    except (OSError, SyntaxError, UnicodeError, RecursionError, MemoryError):
        return path, [], (False, False, None)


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


_SCAN_WORKER_CONTEXT: tuple[
    Path,
    type[Any],
    dict[tuple[str, str], list[dict[str, object]]],
    ScanCache | None,
] | None = None


def _init_scan_worker(
    root: Path,
    visitor_cls: type[Any],
    external_summaries: dict[tuple[str, str], list[dict[str, object]]],
    cache: ScanCache | None,
) -> None:
    global _SCAN_WORKER_CONTEXT
    _SCAN_WORKER_CONTEXT = (root, visitor_cls, external_summaries, cache)


def _execute_scan_task(task: dict[str, Any]) -> tuple[Path, ScanResult]:
    if _SCAN_WORKER_CONTEXT is None:
        raise RuntimeError("Le contexte du worker de scan n'est pas initialisé.")
    root, visitor_cls, external_summaries, cache = _SCAN_WORKER_CONTEXT
    path = Path(task["path"])
    result = ScanResult()
    kind = task["kind"]
    if kind == "independent":
        _scan_independent_file(path, root, result, cache)
    elif kind == "secret":
        _scan_independent_secret_only(path, root, result, cache)
    elif kind == "python":
        state = task["state"]
        source = state["source"]
        tree = state["tree"]
        if tree is None and source is not None:
            try:
                tree = ast.parse(source, filename=str(path))
            except (SyntaxError, UnicodeError, RecursionError, MemoryError):
                tree = None
        start = len(result.findings)
        scan_python_file(
            path,
            result,
            external_summaries,
            visitor_cls,
            source=source,
            tree=tree,
        )
        scan_secret_text_file(path, result)
        if cache is not None and state["fingerprint"] is not None:
            cache.store(
                state["key"],
                state["fingerprint"],
                {
                    "summary": _summary_to_cache(state["summary"]),
                    "imports": state["imports"],
                    "upload_status": list(state["upload_status"]),
                    "findings_fingerprint": task["findings_fingerprint"],
                    "findings": findings_to_cache(result.findings[start:]),
                },
            )
    else:
        raise ValueError(f"Type de tâche de scan inconnu : {kind}")
    return path, result


def _cached_file_result(
    path: Path,
    root: Path,
    cache: ScanCache | None,
    fingerprint: str | None,
    findings_fingerprint: str | None = None,
) -> ScanResult | None:
    if cache is None or fingerprint is None:
        return None
    key = cache.key_for(path, root)
    entry = cache.load(key, fingerprint)
    if entry is None:
        return None
    if findings_fingerprint is not None and entry.get("findings_fingerprint") != findings_fingerprint:
        return None
    findings = findings_from_cache(entry.get("findings"))
    if findings is None:
        return None
    return ScanResult(findings=findings)


def scan_directory(
    root: Path,
    visitor_cls: type[Any],
    config: ScanConfig | None = None,
    *,
    cache_dir: Path | None = None,
    use_cache: bool = True,
    workers: int | None = None,
    included_paths: set[Path] | None = None,
) -> ScanResult:
    """Analyse un fichier ou répertoire ; parallélisme déterministe sur les fichiers indépendants."""
    result = ScanResult()
    config = config or ScanConfig()
    root = Path(root)
    if workers is not None and not 1 <= workers <= 4:
        raise ValueError("workers doit être compris entre 1 et 4.")
    if root.is_symlink() or not root.exists():
        return result

    directory_scan = root.is_dir()
    selected_paths = {Path(path).resolve() for path in included_paths} if included_paths is not None else None
    cache = ScanCache(root, cache_dir) if use_cache else None
    paths = [root] if root.is_file() else sorted(root.rglob("*"))
    python_paths: list[Path] = []
    sql_paths: list[Path] = []
    independent_paths: list[Path] = []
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
        elif selected_paths is None or path.resolve() in selected_paths:
            independent_paths.append(path)

    effective_workers = workers if workers is not None else min(4, os.cpu_count() or 1)
    if workers is None and not visitor_cls.__module__.startswith("cedjscan."):
        effective_workers = 1

    # Reuse cached dependency metadata before parsing Python files. A warm
    # scan must not rebuild identical ASTs merely to rediscover unchanged imports.
    discovered_imports: dict[Path, list[str]] = {}
    discovered_upload_status: dict[Path, tuple[bool, bool, int | None]] = {}
    discovery_paths: list[Path] = []
    for python_path in python_paths:
        if cache is not None:
            cache_key = cache.key_for(python_path, root)
            current_fingerprint = file_fingerprint(python_path)
            cached_entry = cache.load(cache_key, current_fingerprint) if current_fingerprint else None
            if cached_entry is not None and _valid_summary_cache(cached_entry):
                cached_imports = cached_entry.get("imports", [])
                cached_upload = cached_entry.get("upload_status", [False, False, None])
                discovered_imports[python_path] = list(cached_imports)
                discovered_upload_status[python_path] = (
                    cached_upload[0], cached_upload[1], cached_upload[2]
                )
                continue
        discovery_paths.append(python_path)

    if effective_workers > 1 and len(discovery_paths) >= 4:
        with ProcessPoolExecutor(max_workers=effective_workers) as discovery_pool:
            discovered = list(discovery_pool.map(
                _discover_python_file,
                discovery_paths,
                chunksize=max(1, len(discovery_paths) // (effective_workers * 4)),
            ))
    else:
        discovered = [_discover_python_file(path) for path in discovery_paths]
    discovered_imports.update({path: imports for path, imports, _ in discovered})
    discovered_upload_status.update({path: status for path, _, status in discovered})

    # A summary visitor is needed only for modules that import local helpers,
    # and for local modules imported by another file. Avoid retaining every
    # large AST in the parent process; only parse again where summaries matter.
    local_module_names = {
        _module_name(path, root, directory_scan) for path in python_paths
    }
    imported_local_modules: set[str] = set()
    for candidate, imports in discovered_imports.items():
        for imported in imports:
            imported_local_modules.update(
                local for local in local_module_names
                if imported == local or imported.startswith(f"{local}.")
            )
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
        tree: ast.Module | None = None
        imports = discovered_imports.get(python_path, [])
        upload_status = discovered_upload_status.get(
            python_path, (False, False, None)
        )
        if entry is not None and _valid_summary_cache(entry):
            summary = _summary_from_cache(entry["summary"]) or {}
            imports_value = entry.get("imports")
            if isinstance(imports_value, list):
                imports = imports_value
        else:
            summary = {}
            module_name = _module_name(python_path, root, directory_scan)
            has_local_import = any(
                imported == local
                or imported.startswith(f"{local}.")
                or local.startswith(f"{imported}.")
                for imported in imports
                for local in local_module_names
            )
            if source is not None and (has_local_import or module_name in imported_local_modules):
                try:
                    tree = ast.parse(source, filename=str(python_path))
                    summary_visitor = visitor_cls(str(python_path), ScanResult())
                    try:
                        summary_visitor.visit(tree)
                        summary = summary_visitor.function_taint_summaries
                    except (RecursionError, MemoryError):
                        summary = {}
                except (SyntaxError, UnicodeError, RecursionError, MemoryError):
                    summary = {}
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

    # Preload cache hits in the parent process; only misses are dispatched to workers.
    file_results: dict[Path, ScanResult] = {}
    tasks: list[dict[str, Any]] = []
    for path in independent_paths:
        fingerprint = file_fingerprint(path) if cache is not None else None
        cached = _cached_file_result(path, root, cache, fingerprint)
        if cached is not None:
            file_results[path] = cached
        else:
            tasks.append({"kind": "independent", "path": str(path)})

    upload_statuses: dict[Path, tuple[bool, bool, int | None]] = {}
    for python_path in python_paths:
        state = python_states[python_path]
        upload_statuses[python_path] = state["upload_status"]
        if selected_paths is not None and python_path.resolve() not in selected_paths:
            continue
        dependency_fingerprint = _summary_dependency_fingerprint(
            state["imports"], external_summaries
        )
        findings_fingerprint = hashlib.sha256(
            f'{state["fingerprint"] or "unreadable"}:{dependency_fingerprint}'.encode("utf-8")
        ).hexdigest()
        cached = _cached_file_result(
            python_path, root, cache, state["fingerprint"], findings_fingerprint
        )
        if cached is not None:
            file_results[python_path] = cached
        else:
            # Keep process-pool payloads small: AST trees and source text are
            # already available in the parent for dependency discovery, but
            # serializing them for every worker duplicates large object graphs.
            # Workers read their own file and parse it locally; only cache
            # metadata and the compact function summary cross the process boundary.
            worker_state = {
                "source": None,
                "tree": None,
                "fingerprint": state["fingerprint"],
                "key": state["key"],
                "summary": state["summary"],
                "imports": state["imports"],
                "upload_status": state["upload_status"],
            }
            tasks.append({
                "kind": "python",
                "path": str(python_path),
                "state": worker_state,
                "findings_fingerprint": findings_fingerprint,
            })
    # SQL migration findings depend on the whole ordered migration set.
    sql_group_result = ScanResult()
    if sql_paths and (selected_paths is None or any(path.resolve() in selected_paths for path in sql_paths)):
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
            sql_group_result.findings = sql_findings
        else:
            scan_sql_files(sql_paths, sql_group_result)
            if cache is not None:
                cache.store(
                    "__group__:sql",
                    group_fingerprint,
                    {"findings": findings_to_cache(sql_group_result.findings)},
                )
        for sql_path in sql_paths:
            fingerprint = file_fingerprint(sql_path) if cache is not None else None
            cached = _cached_file_result(sql_path, root, cache, fingerprint)
            if cached is not None:
                file_results[sql_path] = cached
            else:
                tasks.append({"kind": "secret", "path": str(sql_path)})

    if effective_workers > 1 and len(tasks) >= 4:
        with ProcessPoolExecutor(
            max_workers=effective_workers,
            initializer=_init_scan_worker,
            initargs=(root, visitor_cls, external_summaries, cache),
        ) as executor:
            task_results = list(
                executor.map(_execute_scan_task, tasks, chunksize=max(1, len(tasks) // (effective_workers * 4)))
            )
    else:
        _init_scan_worker(root, visitor_cls, external_summaries, cache)
        task_results = [_execute_scan_task(task) for task in tasks]
    for path, task_result in task_results:
        file_results[path] = task_result

    # Merge all per-file results in a stable path order, independent of worker completion order.
    for path in sorted(file_results, key=lambda item: item.as_posix()):
        result.findings.extend(file_results[path].findings)
    result.findings.extend(sql_group_result.findings)

    upload_location = None
    has_size_limit = False
    for python_path in python_paths:
        has_upload, limit_declared, upload_line = upload_statuses[python_path]
        if (
            has_upload
            and upload_line is not None
            and upload_location is None
            and (selected_paths is None or python_path.resolve() in selected_paths)
        ):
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
