"""Moteur d'analyse statique CEDJSCAN basé sur l'AST Python."""
from __future__ import annotations

import ast
from .call_rules import _CallRulesMixin
from .visitor_support import _VisitorSupportMixin
from .result_models import Finding, ScanResult
from .access_control import scan_access_control
from .data_exposure import scan_sensitive_response_exposure
from .rule_constants import (
    SEV_CRITICAL,
    SEV_HIGH,
    SEV_INFO,
    SEV_LOW,
    SEV_MEDIUM,
    SQL_SINKS,
)
from .config_rules import _has_database_url_credentials, scan_config_file
from .template_rules import scan_template_file
from .settings_rules import _SettingsRulesMixin
from .upload_rules import _UploadRulesMixin, _flask_upload_size_limit_status
from .taint_analysis import _TaintAnalysisMixin, _sql_expression_kind
from .class_analysis import _ClassAnalysisMixin
from .function_analysis import _FunctionAnalysisMixin
from .path_analysis import _PathAnalysisMixin
from .import_analysis import _ImportAnalysisMixin
from .control_flow_analysis import _ControlFlowAnalysisMixin
from .assignment_analysis import _AssignmentAnalysisMixin
from .scan_pipeline import scan_directory as _scan_directory, scan_python_file as _scan_python_file
from copy import deepcopy
import re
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
        self._security_sensitive_assignment = False
        self._active_function: ast.FunctionDef | ast.AsyncFunctionDef | None = None

    def _flag(self, node: ast.AST, rule: str, severity: str, message: str, fix: str) -> None:
        self.result.add(self.filename, getattr(node, "lineno", 0), rule, severity, message, fix)


def scan_python_file(
    path: Path,
    result: ScanResult,
    external_function_taint_summaries: dict[tuple[str, str], list[dict[str, object]]] | None = None,
) -> None:
    """Analyse un fichier Python en conservant l'interface historique."""
    _scan_python_file(path, result, external_function_taint_summaries, _Visitor)


def scan_directory(root: Path) -> ScanResult:
    """Analyse un fichier unique ou récursivement un répertoire."""
    return _scan_directory(root, _Visitor)
