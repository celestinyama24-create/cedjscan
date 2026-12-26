"""Moteur d'analyse statique CEDJSCAN basé sur l'AST Python."""
from __future__ import annotations

import ast
from .call_rules import _CallRulesMixin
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
from copy import deepcopy
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    message: str
    fix: str


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)

    def add(self, file: str, line: int, rule: str, severity: str, message: str, fix: str) -> None:
        self.findings.append(Finding(file, line, rule, severity, message, fix))

    @property
    def counts_by_severity(self) -> dict:
        counts: dict = {}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts


SQL_SINKS = {
    "execute", "executemany", "executescript", "exec_driver_sql",
    "raw", "extra", "query_db", "execute_query", "run_query",
}
class _Visitor(_SettingsRulesMixin, _UploadRulesMixin, _ImportAnalysisMixin, _AssignmentAnalysisMixin, _FunctionAnalysisMixin, _ControlFlowAnalysisMixin, _PathAnalysisMixin, _ClassAnalysisMixin, _TaintAnalysisMixin, _CallRulesMixin, ast.NodeVisitor):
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

    def visit_Module(self, node: ast.Module) -> None:  # noqa: N802
        """Prépare les imports et les résumés locaux avant l'analyse du module."""
        # Les imports de premier niveau doivent être connus même si une fonction
        # est déclarée avant eux dans le fichier.
        for statement in node.body:
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                self.visit(statement)

        # Identify local Pydantic models before visiting route functions. Their
        # instances represent request-body data when used by a FastAPI handler.
        for statement in node.body:
            if not isinstance(statement, ast.ClassDef):
                continue
            for base in statement.bases:
                if isinstance(base, ast.Name):
                    imported = self.imported_names.get(base.id)
                    if imported == "pydantic.BaseModel":
                        self.pydantic_model_names.add(statement.name)
                elif (
                    isinstance(base, ast.Attribute)
                    and isinstance(base.value, ast.Name)
                    and self.module_aliases.get(base.value.id, base.value.id) == "pydantic"
                    and base.attr == "BaseModel"
                ):
                    self.pydantic_model_names.add(statement.name)

        functions = [
            statement for statement in node.body
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        # Résout progressivement les chaînes de fonctions locales, même lorsque
        # l'appelant est déclaré avant la fonction qu'il délègue.
        for _ in range(len(functions) + 1):
            previous_parameter_summaries = deepcopy(self.function_taint_summaries)
            previous_return_summaries = deepcopy(self.function_return_summaries)
            for function in functions:
                self._summarize_function_parameters(function)
                self._summarize_function_returns(function)
            # Les dictionnaires de résumés servent aussi de cache : dès qu'un
            # passage ne les modifie plus, les dépendances locales ont convergé.
            if (
                self.function_taint_summaries == previous_parameter_summaries
                and self.function_return_summaries == previous_return_summaries
            ):
                break
        self.generic_visit(node)

    def _summarize_function_parameters(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Repère les paramètres qui atteignent directement un sink de sécurité."""
        arguments = (
            list(node.args.posonlyargs) + list(node.args.args)
            + list(node.args.kwonlyargs)
        )
        summaries: list[dict[str, object]] = []
        for index, argument in enumerate(arguments):
            path_probe = _Visitor(self.filename, ScanResult())
            path_probe.module_aliases = self.module_aliases.copy()
            path_probe.imported_names = self.imported_names.copy()
            path_probe.function_taint_summaries = self.function_taint_summaries.copy()
            path_probe.function_return_summaries = self.function_return_summaries.copy()
            path_probe.untrusted_path_names.add(argument.arg)
            for statement in node.body:
                path_probe.visit(statement)
            path_findings = [
                finding for finding in path_probe.result.findings
                if finding.rule in {"SSRF-001", "PATH-001", "REDIR-001"}
            ]

            sql_probe = _Visitor(self.filename, ScanResult())
            sql_probe.module_aliases = self.module_aliases.copy()
            sql_probe.imported_names = self.imported_names.copy()
            sql_probe.function_taint_summaries = self.function_taint_summaries.copy()
            sql_probe.function_return_summaries = self.function_return_summaries.copy()
            sql_probe.dynamic_sql_names[argument.arg] = "concaténation/formatage"
            for statement in node.body:
                sql_probe.visit(statement)
            sql_findings = [
                finding for finding in sql_probe.result.findings
                if finding.rule in {"SQLI-001", "SQLI-002"}
            ]
            if path_findings or sql_findings:
                summaries.append({
                    "index": index,
                    "name": argument.arg,
                    "path_findings": path_findings,
                    "sql_findings": sql_findings,
                })
        if summaries:
            self.function_taint_summaries[node.name] = summaries

    def _function_return_expressions(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.AST]:
        """Collecte les retours sans entrer dans les fonctions imbriquées."""
        expressions: list[ast.AST] = []

        class ReturnCollector(ast.NodeVisitor):
            def visit_FunctionDef(self, child: ast.FunctionDef) -> None:
                return
            def visit_AsyncFunctionDef(self, child: ast.AsyncFunctionDef) -> None:
                return
            def visit_Lambda(self, child: ast.Lambda) -> None:
                return
            def visit_Return(self, child: ast.Return) -> None:
                if child.value is not None:
                    expressions.append(child.value)

        collector = ReturnCollector()
        for statement in node.body:
            collector.visit(statement)
        return expressions

    def _summarize_function_returns(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Résume les retours dépendant d'une entrée web ou d'un SQL dynamique."""
        expressions = self._function_return_expressions(node)
        if not expressions:
            self.function_return_summaries.pop(node.name, None)
            return
        summaries: list[dict[str, object]] = []
        arguments = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        for index, argument in enumerate(arguments):
            path_probe = _Visitor(self.filename, ScanResult())
            path_probe.module_aliases = self.module_aliases.copy()
            path_probe.imported_names = self.imported_names.copy()
            path_probe.function_return_summaries = self.function_return_summaries.copy()
            path_probe.untrusted_path_names.add(argument.arg)
            sql_probe = _Visitor(self.filename, ScanResult())
            sql_probe.module_aliases = self.module_aliases.copy()
            sql_probe.imported_names = self.imported_names.copy()
            sql_probe.function_return_summaries = self.function_return_summaries.copy()
            sql_probe.dynamic_sql_names[argument.arg] = "concaténation/formatage"
            for statement in node.body:
                if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    path_probe.visit(statement)
                    sql_probe.visit(statement)
            path_tainted = any(path_probe._contains_request_path(expr) for expr in expressions)
            sql_tainted = any(sql_probe._contains_dynamic_sql(expr) for expr in expressions)
            container_items: dict[str | int, str] = {}
            container_passthrough = any(
                isinstance(expression, ast.Name) and expression.id == argument.arg
                for expression in expressions
            )
            for expression in expressions:
                if isinstance(expression, ast.Dict):
                    for key, value in zip(expression.keys, expression.values):
                        if (
                            isinstance(key, ast.Constant)
                            and isinstance(key.value, (str, int))
                            and any(isinstance(item, ast.Name) and item.id == argument.arg for item in ast.walk(value))
                        ):
                            kind = sql_probe._dynamic_sql_kind(value)
                            if kind:
                                container_items[key.value] = kind
                elif isinstance(expression, (ast.List, ast.Tuple)):
                    for item_index, value in enumerate(expression.elts):
                        if any(isinstance(item, ast.Name) and item.id == argument.arg for item in ast.walk(value)):
                            kind = sql_probe._dynamic_sql_kind(value)
                            if kind:
                                container_items[item_index] = kind
                elif isinstance(expression, ast.Name):
                    for statement in node.body:
                        for candidate in ast.walk(statement):
                            target = None
                            value = None
                            if isinstance(candidate, ast.Assign):
                                value = candidate.value
                                target = next((item for item in candidate.targets if isinstance(item, ast.Subscript)), None)
                            elif isinstance(candidate, (ast.AnnAssign, ast.AugAssign)):
                                value = candidate.value
                                target = candidate.target if isinstance(candidate.target, ast.Subscript) else None
                            depends_on_parameter = value is not None and any(
                                isinstance(item, ast.Name) and item.id == argument.arg
                                for item in ast.walk(value)
                            )
                            if (
                                isinstance(target, ast.Name)
                                and target.id == expression.id
                                and depends_on_parameter
                            ):
                                container_items.update(sql_probe.dynamic_sql_container_items.get(expression.id, {}))
                            elif (
                                isinstance(target, ast.Subscript)
                                and isinstance(target.value, ast.Name)
                                and target.value.id == expression.id
                                and isinstance(target.slice, ast.Constant)
                                and isinstance(target.slice.value, (str, int))
                                and depends_on_parameter
                            ):
                                kind = sql_probe.dynamic_sql_container_items.get(expression.id, {}).get(target.slice.value)
                                if kind:
                                    container_items[target.slice.value] = kind
                    container_items.update(sql_probe.dynamic_sql_container_items.get(expression.id, {}))
                elif isinstance(expression, ast.Call):
                    if any(isinstance(item, ast.Name) and item.id == argument.arg for item in ast.walk(expression)):
                        container_items.update(sql_probe._container_sql_items(expression))
            sql_constructed = bool(container_items) or any(
                _sql_expression_kind(expr) is not None
                or any(
                    isinstance(item, ast.Call)
                    and isinstance(item.func, ast.Name)
                    and any(summary.get("sql_constructed") for summary in self.function_return_summaries.get(item.func.id, []))
                    for item in ast.walk(expr)
                )
                for expr in expressions
            )
            if path_tainted or sql_tainted or container_items or container_passthrough:
                sql_kind = "f-string" if (
                    any(isinstance(item, ast.JoinedStr) or (isinstance(item, ast.Name) and sql_probe.dynamic_sql_names.get(item.id) == "f-string") for expr in expressions for item in ast.walk(expr))
                    or any(
                        isinstance(item, ast.Call) and isinstance(item.func, ast.Name)
                        and any(summary.get("sql_kind") == "f-string" for summary in self.function_return_summaries.get(item.func.id, []))
                        for expr in expressions for item in ast.walk(expr)
                    )
                ) else "concaténation/formatage"
                summaries.append({"index": index, "name": argument.arg, "path_tainted": path_tainted, "sql_tainted": sql_tainted, "sql_constructed": sql_constructed, "sql_kind": sql_kind, "container_items": container_items, "container_passthrough": container_passthrough})
        direct = _Visitor(self.filename, ScanResult())
        direct.module_aliases = self.module_aliases.copy()
        direct.imported_names = self.imported_names.copy()
        direct.function_return_summaries = self.function_return_summaries.copy()
        for statement in node.body:
            if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                direct.visit(statement)
        direct_path = any(direct._contains_request_path(expr) for expr in expressions)
        direct_sql = any(direct._contains_dynamic_sql(expr) for expr in expressions)
        direct_container_items: dict[str | int, str] = {}
        # For parameterized helpers, container taint must be attributed to the
        # parameter that produced it; a parameter-free summary would taint even
        # calls made with literal arguments.
        if not arguments:
            for expression in expressions:
                direct_container_items.update(direct._container_sql_items(expression))
        direct_sql_constructed = bool(direct_container_items) or any(
            _sql_expression_kind(expr) is not None
            or any(isinstance(item, ast.Name) and item.id in direct.dynamic_sql_names for item in ast.walk(expr))
            for expr in expressions
        )
        if direct_path or direct_sql or direct_container_items:
            direct_sql_kind = "f-string" if any(
                isinstance(item, ast.JoinedStr) or (isinstance(item, ast.Name) and direct.dynamic_sql_names.get(item.id) == "f-string")
                for expr in expressions for item in ast.walk(expr)
            ) else "concaténation/formatage"
            summaries.append({"index": None, "name": None, "path_tainted": direct_path, "sql_tainted": direct_sql, "sql_constructed": direct_sql_constructed, "sql_kind": direct_sql_kind, "container_items": direct_container_items})
        if summaries:
            self.function_return_summaries[node.name] = summaries
        else:
            self.function_return_summaries.pop(node.name, None)

    def visit_With(self, node: ast.With) -> None:  # noqa: N802
        """Track TarFile context managers so extract/extractall calls are recognized."""
        tracked = []
        for item in node.items:
            if not isinstance(item.context_expr, ast.Call) or item.optional_vars is None:
                continue
            module, method = self._call_target(item.context_expr.func)
            if module == "tarfile" and method == "open" and isinstance(item.optional_vars, ast.Name):
                name = item.optional_vars.id
                self.tar_archive_names.add(name)
                tracked.append(name)
        for item in node.items:
            self.visit(item.context_expr)
        for statement in node.body:
            self.visit(statement)
        for name in tracked:
            self.tar_archive_names.discard(name)

    def _flag(self, node: ast.AST, rule: str, severity: str, message: str, fix: str) -> None:
        self.result.add(self.filename, getattr(node, "lineno", 0), rule, severity, message, fix)

    def _is_external_entity_feature(self, node: ast.AST) -> bool:
        """Reconnaît les options SAX qui activent les entités XML externes."""
        feature_names = {"feature_external_ges", "feature_external_pes"}
        feature_urls = {
            "http://xml.org/sax/features/external-general-entities",
            "http://xml.org/sax/features/external-parameter-entities",
        }
        if isinstance(node, ast.Name):
            imported = self.imported_names.get(node.id, node.id)
            return imported.rsplit(".", 1)[-1] in feature_names
        if isinstance(node, ast.Attribute):
            return node.attr in feature_names
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value in feature_urls
        return False

    def _is_html_escaped(self, node: ast.AST) -> bool:
        """Recognizes common HTML-escaping wrappers around a response value."""
        if not isinstance(node, ast.Call):
            return False
        module, method = self._call_target(node.func)
        if module == "django.utils.html" and method == "format_html":
            # format_html échappe les arguments de substitution ; la chaîne
            # de format doit rester statique et contrôlée par le développeur.
            return bool(
                node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            )
        if method != "escape":
            return False
        if module in {"html", "markupsafe", "django.utils.html"}:
            return True
        imported = self.imported_names.get(method, "")
        return imported in {"html.escape", "markupsafe.escape", "django.utils.html.escape"}

    def _contains_unescaped_request_path(self, node: ast.AST) -> bool:
        """Checks tainted expressions while honoring an escaping wrapper around each one."""
        if self._is_html_escaped(node):
            return False
        if isinstance(node, (ast.Name, ast.Attribute, ast.Call)) and self._contains_request_path(node):
            return True
        return any(
            self._contains_unescaped_request_path(child)
            for child in ast.iter_child_nodes(node)
        )

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        func = node.func
        module, method = self._call_target(func)
        self._analyze_instance_method(node)
        self._check_call_crypto_archive(node, func, module, method)
        self._check_call_data_flow_network(node, func, module, method)
        self._check_call_xml_cookie_command(node, func, module, method)
        self._check_call_output_deserialization(node, func, module, method)
        self.generic_visit(node)

def scan_python_file(
    path: Path,
    result: ScanResult,
    external_function_taint_summaries: dict[tuple[str, str], list[dict[str, object]]] | None = None,
) -> None:
    finding_start = len(result.findings)
    try:
        source = path.read_text(encoding="utf-8-sig", errors="replace")
        tree = ast.parse(source, filename=str(path))
        _Visitor(str(path), result, external_function_taint_summaries).visit(tree)
        scan_sensitive_response_exposure(tree, str(path), result)
        scan_access_control(tree, str(path), result)
    except (SyntaxError, UnicodeError, RecursionError, MemoryError) as exc:
        # Un fichier pathologique ne doit ni interrompre le projet ni laisser
        # des résultats partiels qui pourraient être pris pour une analyse complète.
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


def scan_directory(root: Path) -> ScanResult:
    """Analyse un fichier unique ou récursivement un répertoire."""
    result = ScanResult()
    root = Path(root)
    # Refuser explicitement une racine symbolique : elle peut rediriger
    # l'analyse vers un fichier ou un répertoire extérieur au périmètre choisi.
    if root.is_symlink() or not root.exists():
        return result

    directory_scan = root.is_dir()
    paths = [root] if root.is_file() else sorted(root.rglob("*"))
    python_paths = []
    for path in paths:
        if directory_scan and path.is_symlink():
            continue
        if not path.is_file():
            continue
        parts = {part.lower() for part in path.parts}
        if parts.intersection({
            ".git", "node_modules", "venv", ".venv", "__pycache__",
            ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
            ".cache", ".eggs", "build", "dist",
        }):
            continue
        if path.suffix.lower() == ".py":
            python_paths.append(path)
        elif path.suffix.lower() in {".html", ".htm", ".jinja", ".jinja2", ".j2"}:
            scan_template_file(path, result)
        elif (
            path.name.startswith(".env")
            or path.suffix.lower() in {".env", ".yaml", ".yml", ".json"}
        ):
            scan_config_file(path, result)

    # Premier passage : calcule les résumés de fonctions pour chaque module.
    # Deuxième passage : applique ces résumés aux appels importés du projet.
    external_summaries: dict[tuple[str, str], list[dict[str, object]]] = {}
    for python_path in python_paths:
        relative = python_path.relative_to(root) if directory_scan else Path(python_path.name)
        module_name = ".".join(relative.with_suffix("").parts)
        if module_name.endswith(".__init__"):
            module_name = module_name[:-9]
        try:
            tree = ast.parse(
                python_path.read_text(encoding="utf-8-sig", errors="replace"),
                filename=str(python_path),
            )
        except (SyntaxError, UnicodeError, OSError, RecursionError, MemoryError):
            continue
        summary_visitor = _Visitor(str(python_path), ScanResult())
        try:
            summary_visitor.visit(tree)
        except (RecursionError, MemoryError):
            # Le passage de résumé est facultatif : le passage principal
            # signalera proprement PARSE-001 pour ce fichier.
            continue
        for function_name, summaries in summary_visitor.function_taint_summaries.items():
            external_summaries[(module_name, function_name)] = summaries

    for python_path in python_paths:
        scan_python_file(python_path, result, external_summaries)

    # Une limite Flask peut être définie dans un autre module du projet.
    # On vérifie donc l'ensemble des fichiers Python analysés avant de signaler.
    upload_location = None
    has_size_limit = False
    for python_path in python_paths:
        has_upload, limit_declared, upload_line = _flask_upload_size_limit_status(python_path)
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
    return result
