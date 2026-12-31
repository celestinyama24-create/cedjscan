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


def _collect_scan_paths(
    root: Path, directory_scan: bool, config: ScanConfig,
    selected_paths: set[Path] | None, cache: ScanCache | None,
) -> tuple[list[Path], list[Path], list[Path]]:
    paths = [root] if root.is_file() else sorted(root.rglob("*"))
    python_paths: list[Path] = []
    sql_paths: list[Path] = []
    independent_paths: list[Path] = []
    for path in paths:
        if directory_scan and path.is_symlink():
            continue
        if not path.is_file() or (cache is not None and cache.contains_path(path)):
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
    return python_paths, sql_paths, independent_paths


def _effective_worker_count(workers: int | None, visitor_cls: type[Any]) -> int:
    effective = workers if workers is not None else min(4, os.cpu_count() or 1)
    if workers is None and not visitor_cls.__module__.startswith("cedjscan."):
        return 1
    return effective


def _load_cached_python_metadata(
    path: Path, root: Path, cache: ScanCache | None,
    imports_by_path: dict[Path, list[str]],
    uploads_by_path: dict[Path, tuple[bool, bool, int | None]],
) -> bool:
    if cache is None:
        return False
    key = cache.key_for(path, root)
    fingerprint = file_fingerprint(path)
    entry = cache.load(key, fingerprint) if fingerprint else None
    if entry is None or not _valid_summary_cache(entry):
        return False
    imports_by_path[path] = list(entry.get("imports", []))
    upload = entry.get("upload_status", [False, False, None])
    uploads_by_path[path] = (upload[0], upload[1], upload[2])
    return True


def _discover_python_paths(
    paths: list[Path], effective_workers: int
) -> list[tuple[Path, list[str], tuple[bool, bool, int | None]]]:
    if effective_workers > 1 and len(paths) >= 4:
        with ProcessPoolExecutor(max_workers=effective_workers) as pool:
            return list(pool.map(
                _discover_python_file,
                paths,
                chunksize=max(1, len(paths) // (effective_workers * 4)),
            ))
    return [_discover_python_file(path) for path in paths]


def _discover_python_metadata(
    python_paths: list[Path], root: Path, cache: ScanCache | None,
    effective_workers: int,
) -> tuple[dict[Path, list[str]], dict[Path, tuple[bool, bool, int | None]]]:
    imports_by_path: dict[Path, list[str]] = {}
    uploads_by_path: dict[Path, tuple[bool, bool, int | None]] = {}
    discovery_paths = [
        path for path in python_paths
        if not _load_cached_python_metadata(
            path, root, cache, imports_by_path, uploads_by_path
        )
    ]
    discovered = _discover_python_paths(discovery_paths, effective_workers)
    imports_by_path.update({path: imports for path, imports, _ in discovered})
    uploads_by_path.update({path: status for path, _, status in discovered})
    return imports_by_path, uploads_by_path


def _imported_local_modules(
    local_module_names: set[str], discovered_imports: dict[Path, list[str]]
) -> set[str]:
    imported_local: set[str] = set()
    for imports in discovered_imports.values():
        for imported in imports:
            imported_local.update(
                local for local in local_module_names
                if imported == local or imported.startswith(f"{local}.")
            )
    return imported_local


def _build_function_summary(
    path: Path, source: str, visitor_cls: type[Any]
) -> tuple[dict[str, list[dict[str, object]]], ast.Module | None]:
    try:
        tree = ast.parse(source, filename=str(path))
    except (SyntaxError, UnicodeError, RecursionError, MemoryError):
        return {}, None
    visitor = visitor_cls(str(path), ScanResult())
    try:
        visitor.visit(tree)
    except (RecursionError, MemoryError):
        return {}, tree
    return visitor.function_taint_summaries, tree


def _load_python_state(
    path: Path, root: Path, directory_scan: bool, visitor_cls: type[Any],
    cache: ScanCache | None, imports: list[str],
    upload_status: tuple[bool, bool, int | None],
    local_module_names: set[str], imported_local_modules: set[str],
) -> tuple[dict[str, Any], dict[str, list[dict[str, object]]]]:
    key = cache.key_for(path, root) if cache is not None else ""
    try:
        raw_source = path.read_bytes()
        source = raw_source.decode("utf-8-sig", errors="replace")
        fingerprint = hashlib.sha256(raw_source).hexdigest()
    except OSError:
        source, fingerprint = None, None
    entry = cache.load(key, fingerprint) if cache is not None and fingerprint else None
    tree: ast.Module | None = None
    summary: dict[str, list[dict[str, object]]] = {}
    if entry is not None and _valid_summary_cache(entry):
        summary = _summary_from_cache(entry["summary"]) or {}
        cached_imports = entry.get("imports")
        if isinstance(cached_imports, list):
            imports = cached_imports
    else:
        module_name = _module_name(path, root, directory_scan)
        has_local_import = any(
            imported == local
            or imported.startswith(f"{local}.")
            or local.startswith(f"{imported}.")
            for imported in imports for local in local_module_names
        )
        if source is not None and (has_local_import or module_name in imported_local_modules):
            summary, tree = _build_function_summary(path, source, visitor_cls)
    module_name = _module_name(path, root, directory_scan)
    state = {
        "source": source, "fingerprint": fingerprint, "key": key, "entry": entry,
        "tree": tree, "summary": summary, "imports": imports,
        "upload_status": upload_status, "module_name": module_name,
    }
    return state, summary


def _build_python_states(
    python_paths: list[Path], root: Path, directory_scan: bool,
    visitor_cls: type[Any], cache: ScanCache | None,
    discovered_imports: dict[Path, list[str]],
    discovered_upload_status: dict[Path, tuple[bool, bool, int | None]],
) -> tuple[dict[Path, dict[str, Any]], dict[tuple[str, str], list[dict[str, object]]]]:
    local_module_names = {
        _module_name(path, root, directory_scan) for path in python_paths
    }
    imported_local = _imported_local_modules(local_module_names, discovered_imports)
    states: dict[Path, dict[str, Any]] = {}
    external_summaries: dict[tuple[str, str], list[dict[str, object]]] = {}
    for path in python_paths:
        state, summary = _load_python_state(
            path, root, directory_scan, visitor_cls, cache,
            discovered_imports.get(path, []),
            discovered_upload_status.get(path, (False, False, None)),
            local_module_names, imported_local,
        )
        for function_name, summaries in summary.items():
            if isinstance(function_name, str) and isinstance(summaries, list):
                external_summaries[(state["module_name"], function_name)] = summaries
        states[path] = state
    return states, external_summaries


def _prepare_independent_tasks(
    paths: list[Path], root: Path, cache: ScanCache | None,
    file_results: dict[Path, ScanResult], tasks: list[dict[str, Any]],
) -> None:
    for path in paths:
        fingerprint = file_fingerprint(path) if cache is not None else None
        cached = _cached_file_result(path, root, cache, fingerprint)
        if cached is not None:
            file_results[path] = cached
        else:
            tasks.append({"kind": "independent", "path": str(path)})


def _prepare_python_tasks(
    python_paths: list[Path], root: Path, selected_paths: set[Path] | None,
    cache: ScanCache | None, states: dict[Path, dict[str, Any]],
    external_summaries: dict[tuple[str, str], list[dict[str, object]]],
    file_results: dict[Path, ScanResult], tasks: list[dict[str, Any]],
) -> dict[Path, tuple[bool, bool, int | None]]:
    upload_statuses: dict[Path, tuple[bool, bool, int | None]] = {}
    for path in python_paths:
        state = states[path]
        upload_statuses[path] = state["upload_status"]
        if selected_paths is not None and path.resolve() not in selected_paths:
            continue
        dependency_fingerprint = _summary_dependency_fingerprint(
            state["imports"], external_summaries
        )
        findings_fingerprint = hashlib.sha256(
            f'{state["fingerprint"] or "unreadable"}:{dependency_fingerprint}'.encode("utf-8")
        ).hexdigest()
        cached = _cached_file_result(
            path, root, cache, state["fingerprint"], findings_fingerprint
        )
        if cached is not None:
            file_results[path] = cached
            continue
        worker_state = {
            "source": None, "tree": None, "fingerprint": state["fingerprint"],
            "key": state["key"], "summary": state["summary"],
            "imports": state["imports"], "upload_status": state["upload_status"],
        }
        tasks.append({
            "kind": "python", "path": str(path), "state": worker_state,
            "findings_fingerprint": findings_fingerprint,
        })
    return upload_statuses


def _prepare_sql_secret_tasks(
    paths: list[Path], root: Path, cache: ScanCache | None,
    file_results: dict[Path, ScanResult], tasks: list[dict[str, Any]],
) -> None:
    for path in paths:
        fingerprint = file_fingerprint(path) if cache is not None else None
        cached = _cached_file_result(path, root, cache, fingerprint)
        if cached is not None:
            file_results[path] = cached
        else:
            tasks.append({"kind": "secret", "path": str(path)})


def _scan_sql_group(
    sql_paths: list[Path], root: Path, selected_paths: set[Path] | None,
    cache: ScanCache | None, file_results: dict[Path, ScanResult],
    tasks: list[dict[str, Any]],
) -> ScanResult:
    group_result = ScanResult()
    if not sql_paths or (
        selected_paths is not None
        and not any(path.resolve() in selected_paths for path in sql_paths)
    ):
        return group_result
    fingerprints = [
        (cache.key_for(path, root) if cache is not None else str(path), file_fingerprint(path))
        for path in sorted(sql_paths)
    ]
    group_fingerprint = hashlib.sha256(
        json.dumps(fingerprints, sort_keys=True).encode("utf-8")
    ).hexdigest()
    cached_group = cache.load("__group__:sql", group_fingerprint) if cache is not None else None
    cached_findings = findings_from_cache(cached_group.get("findings")) if cached_group else None
    if cached_findings is not None:
        group_result.findings = cached_findings
    else:
        scan_sql_files(sql_paths, group_result)
        if cache is not None:
            cache.store(
                "__group__:sql", group_fingerprint,
                {"findings": findings_to_cache(group_result.findings)},
            )
    _prepare_sql_secret_tasks(sql_paths, root, cache, file_results, tasks)
    return group_result


def _execute_scan_tasks(
    tasks: list[dict[str, Any]], effective_workers: int, root: Path,
    visitor_cls: type[Any],
    external_summaries: dict[tuple[str, str], list[dict[str, object]]],
    cache: ScanCache | None,
) -> list[tuple[Path, ScanResult]]:
    if effective_workers > 1 and len(tasks) >= 4:
        with ProcessPoolExecutor(
            max_workers=effective_workers,
            initializer=_init_scan_worker,
            initargs=(root, visitor_cls, external_summaries, cache),
        ) as executor:
            return list(executor.map(
                _execute_scan_task, tasks,
                chunksize=max(1, len(tasks) // (effective_workers * 4)),
            ))
    _init_scan_worker(root, visitor_cls, external_summaries, cache)
    return [_execute_scan_task(task) for task in tasks]


def _add_upload_limit_finding(
    result: ScanResult, python_paths: list[Path],
    upload_statuses: dict[Path, tuple[bool, bool, int | None]],
    selected_paths: set[Path] | None,
) -> None:
    upload_location = None
    has_size_limit = False
    for path in python_paths:
        has_upload, limit_declared, upload_line = upload_statuses[path]
        if (
            has_upload and upload_line is not None and upload_location is None
            and (selected_paths is None or path.resolve() in selected_paths)
        ):
            upload_location = (path, upload_line)
        if limit_declared:
            has_size_limit = True
    if upload_location is None or has_size_limit:
        return
    upload_path, upload_line = upload_location
    result.add(
        str(upload_path), upload_line, "UPLOAD-003", SEV_INFO,
        "Aucune déclaration de limite Flask MAX_CONTENT_LENGTH n'a été repérée dans les fichiers Python analysés pour ce téléversement.",
        "Définir une limite positive avec app.config['MAX_CONTENT_LENGTH'] (par exemple en octets) et appliquer également une limite au niveau du serveur ou du proxy. Une protection externe peut déjà exister ; vérifiez la configuration complète du déploiement.",
    )


def _filter_enabled_rules(result: ScanResult, config: ScanConfig) -> None:
    if config.enabled_rules:
        result.findings = [
            finding for finding in result.findings
            if config.enabled_rules.get(finding.rule, True)
        ]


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
    """Analyse un fichier ou répertoire avec cache et fusion déterministe."""
    result = ScanResult()
    config = config or ScanConfig()
    root = Path(root)
    if workers is not None and not 1 <= workers <= 4:
        raise ValueError("workers doit être compris entre 1 et 4.")
    if root.is_symlink() or not root.exists():
        return result

    directory_scan = root.is_dir()
    selected_paths = (
        {Path(path).resolve() for path in included_paths}
        if included_paths is not None else None
    )
    cache = ScanCache(root, cache_dir) if use_cache else None
    python_paths, sql_paths, independent_paths = _collect_scan_paths(
        root, directory_scan, config, selected_paths, cache
    )
    effective_workers = _effective_worker_count(workers, visitor_cls)
    discovered_imports, discovered_upload_status = _discover_python_metadata(
        python_paths, root, cache, effective_workers
    )
    states, external_summaries = _build_python_states(
        python_paths, root, directory_scan, visitor_cls, cache,
        discovered_imports, discovered_upload_status,
    )

    file_results: dict[Path, ScanResult] = {}
    tasks: list[dict[str, Any]] = []
    _prepare_independent_tasks(independent_paths, root, cache, file_results, tasks)
    upload_statuses = _prepare_python_tasks(
        python_paths, root, selected_paths, cache, states,
        external_summaries, file_results, tasks,
    )
    sql_group_result = _scan_sql_group(
        sql_paths, root, selected_paths, cache, file_results, tasks
    )
    task_results = _execute_scan_tasks(
        tasks, effective_workers, root, visitor_cls, external_summaries, cache
    )
    file_results.update(task_results)
    for path in sorted(file_results, key=lambda item: item.as_posix()):
        result.findings.extend(file_results[path].findings)
    result.findings.extend(sql_group_result.findings)
    _add_upload_limit_finding(result, python_paths, upload_statuses, selected_paths)
    _filter_enabled_rules(result, config)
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
