"""Moteur d'analyse statique CEDJSCAN basé sur l'AST Python."""
from __future__ import annotations

import ast
from .call_rules import _CallRulesMixin
from .visitor_support import _VisitorSupportMixin
from .config import ScanConfig
from .result_models import Finding, ScanResult  # noqa: F401 - public compatibility re-export
from .access_control import scan_access_control  # noqa: F401 - public compatibility re-export
from .data_exposure import scan_sensitive_response_exposure  # noqa: F401 - public compatibility re-export
from .rule_constants import (
    SEV_CRITICAL,  # noqa: F401 - public compatibility re-export
    SEV_HIGH,  # noqa: F401 - public compatibility re-export
    SEV_INFO,  # noqa: F401 - public compatibility re-export
    SEV_LOW,  # noqa: F401 - public compatibility re-export
    SEV_MEDIUM,  # noqa: F401 - public compatibility re-export
)
from .config_rules import _has_database_url_credentials, scan_config_file  # noqa: F401 - public compatibility re-export
from .template_rules import scan_template_file  # noqa: F401 - public compatibility re-export
from .settings_rules import _SettingsRulesMixin
from .upload_rules import _UploadRulesMixin, _flask_upload_size_limit_status  # noqa: F401 - public compatibility re-export
from .taint_analysis import _TaintAnalysisMixin, _sql_expression_kind  # noqa: F401 - public compatibility re-export
from .class_analysis import _ClassAnalysisMixin
from .function_analysis import _FunctionAnalysisMixin
from .path_analysis import _PathAnalysisMixin
from .import_analysis import _ImportAnalysisMixin
from .control_flow_analysis import _ControlFlowAnalysisMixin
from .assignment_analysis import _AssignmentAnalysisMixin
from .scan_pipeline import scan_directory as _scan_directory, scan_python_file as _scan_python_file
from pathlib import Path


SQL_SINKS = {
    "execute", "executemany", "executescript", "exec_driver_sql",
    "raw", "extra", "query_db", "execute_query", "run_query",
}
class _Visitor(_VisitorSupportMixin, _SettingsRulesMixin, _UploadRulesMixin, _ImportAnalysisMixin, _AssignmentAnalysisMixin, _FunctionAnalysisMixin, _ControlFlowAnalysisMixin, _PathAnalysisMixin, _ClassAnalysisMixin, _TaintAnalysisMixin, _CallRulesMixin, ast.NodeVisitor):
    def __init__(self, filename: str, result: ScanResult, external_function_taint_summaries: dict[tuple[str, str], list[dict[str, object]]] | None = None) -> None:
        self.external_function_taint_summaries = external_function_taint_summaries or {}
        self.filename = filename
        self.result = result
        self.dynamic_sql_names: dict[str, str] = {}
        self.dataflow_sources: dict[str, dict[str, str | int]] = {}
        self.dataflow_steps: dict[str, list[dict[str, str | int]]] = {}
        self.dynamic_sql_container_items: dict[str, dict[str | int, str]] = {}
        self.known_sql_container_keys: dict[str, set[str | int]] = {}
        self.module_aliases: dict[str, str] = {}
        self.imported_names: dict[str, str] = {}
        self.static_template_names: set[str] = set()
        self.unsafe_template_names: set[str] = set()
        # Variables dont la valeur dépend d'une entrée de requête.
        self.untrusted_path_names: set[str] = set()
        # Pydantic request-body models used by FastAPI route handlers.
        self.pydantic_model_names: set[str] = set()
        self.pathlib_path_names: set[str] = set()
        self.upload_file_names: set[str] = set()
        self.tar_archive_names: set[str] = set()
        self.uploaded_files_collection_names: set[str] = set()
        self.unsafe_upload_filename_names: set[str] = set()
        # Résumés prudents des sinks atteignables par les paramètres des fonctions locales.
        self.function_taint_summaries: dict[str, list[dict[str, object]]] = {}
        self.function_return_summaries: dict[str, list[dict[str, object]]] = {}
        # Attributs d'instance dont la valeur dépend d'une entrée non fiable.
        self.untrusted_self_attrs: set[str] = set()
        self.dynamic_sql_self_attrs: dict[str, str] = {}
        # Résumés par classe et état par instance (les alias partagent une identité canonique).
        self.class_methods: dict[str, dict[str, ast.FunctionDef | ast.AsyncFunctionDef]] = {}
        self.class_bases: dict[str, list[str]] = {}
        self.class_mro: dict[str, list[str]] = {}
        self.class_aliases: dict[str, str] = {}
        self._active_class: str | None = None
        self.class_direct_path_attrs: dict[str, set[str]] = {}
        self.class_path_attr_params: dict[str, dict[str, set[int]]] = {}
        self.class_direct_sql_attrs: dict[str, dict[str, str]] = {}
        self.class_sql_attr_params: dict[str, dict[str, dict[int, str]]] = {}
        self.instance_classes: dict[str, str] = {}
        self.instance_aliases: dict[str, str] = {}
        self.instance_path_attrs: dict[str, set[str]] = {}
        self.instance_sql_attrs: dict[str, dict[str, str]] = {}
        # Clients HTTP conservés dans des variables locales (Session/Client/PoolManager).
        self.http_client_types: dict[str, str] = {}
        self.http_client_attrs: dict[str, str] = {}
        self.class_http_client_attrs: dict[str, dict[str, str]] = {}
        self._security_sensitive_assignment: bool = False
        self._active_function: ast.FunctionDef | ast.AsyncFunctionDef | None = None

    _REQUEST_FIELDS = {
        "args", "form", "values", "GET", "POST", "FILES", "json",
        "body", "data", "headers", "COOKIES", "query", "query_params",
        "params", "match_info",
    }

    def _is_request_container(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Attribute) or node.attr not in self._REQUEST_FIELDS:
            return False
        if not isinstance(node.value, ast.Name):
            return False
        base = node.value.id
        imported = self.imported_names.get(base, "")
        return base == "request" or imported.endswith(".request")

    def _request_source_expression(self, node: ast.AST) -> ast.AST | None:
        candidates: list[ast.AST] = []
        for item in ast.walk(node):
            if (
                isinstance(item, ast.Call)
                and isinstance(item.func, ast.Attribute)
                and item.func.attr in {"get", "getlist", "get_json"}
                and self._is_request_container(item.func.value)
            ):
                candidates.append(item)
            elif isinstance(item, ast.Subscript) and self._is_request_container(item.value):
                candidates.append(item)
            elif self._is_request_container(item):
                candidates.append(item)
            elif isinstance(item, ast.Name) and item.id in self.pydantic_model_names:
                candidates.append(item)
        return max(candidates, key=lambda item: sum(1 for _ in ast.walk(item)), default=None)

    def _store_dataflow_binding(
        self, target: ast.AST, value: ast.AST, line: int, tainted: bool
    ) -> None:
        if isinstance(target, ast.Name):
            key = target.id
        elif isinstance(target, ast.Attribute):
            key = ast.unparse(target)
        else:
            return
        if not tainted:
            self.dataflow_sources.pop(key, None)
            self.dataflow_steps.pop(key, None)
            return
        source, steps = self._dataflow_for_assignment(value, key, line)
        self.dataflow_sources[key] = source
        self.dataflow_steps[key] = steps

    def _extend_dataflow_binding(self, target: ast.AST, value: ast.AST, line: int) -> None:
        key = target.id if isinstance(target, ast.Name) else ast.unparse(target)
        if key in self.dataflow_sources and self._request_source_expression(value) is None:
            source = self.dataflow_sources[key].copy()
            steps = [step.copy() for step in self.dataflow_steps.get(key, [])]
            steps.append({
                "kind": "step",
                "label": f"{key} += {ast.unparse(value)[:160]}",
                "file": self.filename,
                "line": line,
            })
            self.dataflow_sources[key] = source
            self.dataflow_steps[key] = steps
        else:
            self._store_dataflow_binding(target, value, line, True)

    def _dataflow_for_assignment(
        self, value: ast.AST, target_name: str, line: int
    ) -> tuple[dict[str, str | int], list[dict[str, str | int]]]:
        source = self._request_source_expression(value)
        if source is not None:
            origin: dict[str, str | int] = {
                "kind": "source",
                "label": ast.unparse(source)[:180],
                "file": self.filename,
                "line": max(int(getattr(source, "lineno", line) or line), 1),
            }
            steps: list[dict[str, str | int]] = []
        else:
            inherited = next(
                (
                    name
                    for item in ast.walk(value)
                    for name in [item.id if isinstance(item, ast.Name) else ast.unparse(item)]
                    if name in self.dataflow_sources
                ),
                None,
            )
            if inherited is not None:
                origin = self.dataflow_sources[inherited].copy()
                steps = [step.copy() for step in self.dataflow_steps.get(inherited, [])]
            else:
                origin = {
                    "kind": "source",
                    "label": "Entrée de requête propagée par une fonction locale",
                    "file": self.filename,
                    "line": line,
                }
                steps = []
        expression = ast.unparse(value)[:180]
        steps.append({
            "kind": "step",
            "label": f"{target_name} = {expression}",
            "file": self.filename,
            "line": max(line, 1),
        })
        return origin, steps

    def _build_dataflow(self, node: ast.AST, rule: str) -> list[dict[str, str | int]]:
        sink_line = getattr(node, "lineno", 0)
        sink_label = ast.unparse(node).replace("\\n", " ")[:180]
        tainted_name = next(
            (
                name
                for item in ast.walk(node)
                for name in [
                    item.id if isinstance(item, ast.Name)
                    else ast.unparse(item) if isinstance(item, ast.Attribute)
                    else ""
                ]
                if name in self.dataflow_sources
            ),
            None,
        )
        if tainted_name is not None:
            source = self.dataflow_sources[tainted_name].copy()
            steps = [step.copy() for step in self.dataflow_steps.get(tainted_name, [])]
        else:
            source_expression = self._request_source_expression(node)
            if source_expression is not None:
                source = {
                    "kind": "source",
                    "label": ast.unparse(source_expression)[:180],
                    "file": self.filename,
                    "line": getattr(source_expression, "lineno", sink_line),
                }
                steps = []
            elif self._contains_request_path(node):
                source = {
                    "kind": "source",
                    "label": "Entrée de requête propagée par une fonction locale",
                    "file": self.filename,
                    "line": max(sink_line, 1),
                }
                steps = [{
                    "kind": "step",
                    "label": "Propagation interprocédurale vers le puits",
                    "file": self.filename,
                    "line": sink_line,
                }]
            else:
                source = {
                    "kind": "source",
                    "label": ast.unparse(node)[:180] or f"Valeur analysée pour {rule}",
                    "file": self.filename,
                    "line": sink_line,
                }
                steps = []
        return [
            source,
            *steps,
            {
                "kind": "sink",
                "label": sink_label or rule,
                "file": self.filename,
                "line": sink_line,
            },
        ]

    def _flag(self, node: ast.AST, rule: str, severity: str, message: str, fix: str) -> None:
        self.result.add(
            self.filename,
            getattr(node, "lineno", 0),
            rule,
            severity,
            message,
            fix,
            dataflow=self._build_dataflow(node, rule),
        )


def scan_python_file(
    path: Path,
    result: ScanResult,
    external_function_taint_summaries: dict[tuple[str, str], list[dict[str, object]]] | None = None,
) -> None:
    """Analyse un fichier Python en conservant l'interface historique."""
    _scan_python_file(path, result, external_function_taint_summaries, _Visitor)


def scan_directory(
    root: Path,
    config: ScanConfig | None = None,
    *,
    cache_dir: Path | None = None,
    use_cache: bool = True,
    workers: int | None = None,
    included_paths: set[Path] | None = None,
) -> ScanResult:
    """Analyse un fichier ou répertoire avec cache activé par défaut."""
    return _scan_directory(
        root, _Visitor, config, cache_dir=cache_dir, use_cache=use_cache, workers=workers,
        included_paths=included_paths,
    )
