"""Function-scope isolation and handler-context analysis for the AST visitor."""
from __future__ import annotations

import ast
from copy import deepcopy

from .rule_constants import SEV_MEDIUM


class _FunctionAnalysisMixin:
    def _scope_snapshot(self) -> dict[str, object]:
        """Copie les états locaux afin qu'une fonction n'empoisonne pas l'analyse d'une autre."""
        names = (
            "dynamic_sql_names", "dynamic_sql_container_items", "known_sql_container_keys", "module_aliases", "imported_names",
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
