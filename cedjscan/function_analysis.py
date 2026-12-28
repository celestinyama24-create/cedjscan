"""Function-scope isolation and handler-context analysis for the AST visitor."""
from __future__ import annotations

import ast
from copy import deepcopy

from .rule_constants import SEV_MEDIUM
from .taint_analysis import _sql_expression_kind


class _FunctionAnalysisMixin:
    _active_function: ast.FunctionDef | ast.AsyncFunctionDef | None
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
            path_probe = self.__class__(self.filename, type(self.result)())  # type: ignore[call-arg]  # type: ignore[call-arg]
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

            sql_probe = self.__class__(self.filename, type(self.result)())  # type: ignore[call-arg]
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
            path_probe = self.__class__(self.filename, type(self.result)())  # type: ignore[call-arg]
            path_probe.module_aliases = self.module_aliases.copy()
            path_probe.imported_names = self.imported_names.copy()
            path_probe.function_return_summaries = self.function_return_summaries.copy()
            path_probe.untrusted_path_names.add(argument.arg)
            sql_probe = self.__class__(self.filename, type(self.result)())  # type: ignore[call-arg]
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
        direct = self.__class__(self.filename, type(self.result)())  # type: ignore[call-arg]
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
    def _scope_snapshot(self) -> dict[str, object]:
        """Copie les états locaux afin qu'une fonction n'empoisonne pas l'analyse d'une autre."""
        names = (
            "dynamic_sql_names", "dataflow_sources", "dataflow_steps", "dynamic_sql_container_items", "known_sql_container_keys", "module_aliases", "imported_names",
            "static_template_names", "unsafe_template_names",
            "untrusted_path_names", "pathlib_path_names", "upload_file_names",
            "uploaded_files_collection_names", "unsafe_upload_filename_names",
            "untrusted_self_attrs", "dynamic_sql_self_attrs",
            "instance_classes", "instance_aliases", "instance_path_attrs", "instance_sql_attrs",
            "http_client_types", "http_client_attrs",
        )
        return {
            name: deepcopy(getattr(self, name))
            for name in names
        }

    def _restore_scope(self, snapshot: dict[str, object]) -> None:
        for name, value in snapshot.items():
            setattr(self, name, value)

    def _clear_shadowed_names(self, arguments: ast.arguments) -> None:
        """Un paramètre local masque toute variable de même nom du module."""
        names = {
            arg.arg for arg in (
                list(arguments.posonlyargs) + list(arguments.args)
                + list(arguments.kwonlyargs)
                + ([arguments.vararg] if arguments.vararg else [])
                + ([arguments.kwarg] if arguments.kwarg else [])
            )
        }
        for name in names:
            self.dynamic_sql_names.pop(name, None)
            self.dataflow_sources.pop(name, None)
            self.dataflow_steps.pop(name, None)
            self.dynamic_sql_container_items.pop(name, None)
            self.known_sql_container_keys.pop(name, None)
            self.module_aliases.pop(name, None)
            self.imported_names.pop(name, None)
            self.http_client_types.pop(name, None)
            for collection in (
                self.static_template_names, self.unsafe_template_names,
                self.untrusted_path_names, self.pathlib_path_names,
                self.upload_file_names, self.uploaded_files_collection_names,
                self.unsafe_upload_filename_names,
            ):
                collection.discard(name)

    def _is_csrf_exempt_decorator(self, node: ast.AST) -> bool:
        target = node.func if isinstance(node, ast.Call) else node
        if isinstance(target, ast.Name):
            # Ne signaler que le décorateur réellement importé depuis Django ;
            # une fonction locale portant le même nom n'est pas une exemption CSRF.
            imported = self.imported_names.get(target.id)
            return imported is not None and imported.rsplit(".", 1)[-1] == "csrf_exempt"
        return isinstance(target, ast.Attribute) and target.attr == "csrf_exempt"

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        for decorator in node.decorator_list:
            if self._is_csrf_exempt_decorator(decorator):
                self._flag(
                    node, "CSRF-001", SEV_MEDIUM,
                    "Cette vue est exemptée du contrôle CSRF ; vérifier qu'une protection alternative couvre toutes les requêtes qui modifient l'état.",
                    "Éviter csrf_exempt lorsque c'est possible. Sinon, appliquer une authentification adaptée et une protection anti-CSRF ou un mécanisme de jetons approprié.",
                )
            self.visit(decorator)
        for default in list(node.args.defaults) + [
            value for value in node.args.kw_defaults if value is not None
        ]:
            self.visit(default)
        for argument in ast.walk(node.args):
            if isinstance(argument, ast.arg) and argument.annotation is not None:
                self.visit(argument.annotation)
        if node.returns is not None:
            self.visit(node.returns)
        snapshot = self._scope_snapshot()
        self._clear_shadowed_names(node.args)

        # FastAPI request bodies are commonly declared as Pydantic model
        # parameters (for example: payload: ImportRequest). Treat those values
        # as untrusted only inside route handlers, not arbitrary helper methods.
        route_methods = {"get", "post", "put", "patch", "delete", "options", "head", "api_route"}
        is_route_handler = False
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            if (
                isinstance(target, ast.Attribute)
                and target.attr in route_methods
                and isinstance(decorator, ast.Call)
                and decorator.args
                and isinstance(decorator.args[0], ast.Constant)
                and isinstance(decorator.args[0].value, str)
                and decorator.args[0].value.startswith("/")
            ):
                is_route_handler = True
                break
        if is_route_handler:
            for argument in (
                list(node.args.posonlyargs) + list(node.args.args)
                + list(node.args.kwonlyargs)
            ):
                if (
                    isinstance(argument.annotation, ast.Name)
                    and argument.annotation.id in self.pydantic_model_names
                ):
                    self.untrusted_path_names.add(argument.arg)

        previous_function = self._active_function
        self._active_function = node
        try:
            for statement in node.body:
                self.visit(statement)
        finally:
            self._active_function = previous_function
            self._restore_scope(snapshot)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self.visit_FunctionDef(node)  # type: ignore[arg-type]
