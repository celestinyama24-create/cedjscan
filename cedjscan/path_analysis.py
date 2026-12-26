"""Path traversal analysis helpers for the AST visitor."""
from __future__ import annotations

import ast

from .rule_constants import SEV_HIGH


class _PathAnalysisMixin:
    def _is_pathlib_constructor(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Name):
            return self.imported_names.get(node.func.id) == "pathlib.Path"
        return (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "Path"
            and isinstance(node.func.value, ast.Name)
            and self.module_aliases.get(node.func.value.id, node.func.value.id) == "pathlib"
        )

    def _check_untrusted_file_path(self, node: ast.Call, module: str | None, method: str | None) -> None:
        # Les opérations de fichier ci-dessous consomment un chemin ; les répertoires
        # statiques et les chemins provenant d'autres sources ne sont pas signalés.
        is_builtin_open = (
            isinstance(node.func, ast.Name) and module is None and method == "open"
        )
        is_os_open = module == "os" and method == "open"
        is_send_file = (
            module in {"flask", "werkzeug"} and method == "send_file"
        ) or (
            module in {"starlette.responses", "fastapi.responses"} and method == "FileResponse"
        )
        is_async_file_open = (
            (module == "aiofiles" and method == "open")
            or (module == "anyio" and method == "open_file")
        )
        is_pathlib_method = False
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "open", "read_text", "read_bytes", "write_text", "write_bytes"
        }:
            receiver = node.func.value
            if isinstance(receiver, ast.Name):
                is_pathlib_method = receiver.id in self.pathlib_path_names
            elif isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name):
                imported = self.imported_names.get(receiver.func.id)
                is_pathlib_method = imported == "pathlib.Path"
            elif (
                isinstance(receiver, ast.Call)
                and isinstance(receiver.func, ast.Attribute)
                and isinstance(receiver.func.value, ast.Name)
                and self.module_aliases.get(receiver.func.value.id, receiver.func.value.id) == "pathlib"
                and receiver.func.attr == "Path"
            ):
                is_pathlib_method = True
        if not (
            is_builtin_open or is_os_open or is_send_file
            or is_async_file_open or is_pathlib_method
        ):
            return
        expressions = list(node.args[:1])
        if is_send_file or is_async_file_open:
            for keyword in node.keywords:
                if keyword.arg in {"path", "filename", "file"}:
                    expressions.append(keyword.value)
                    break
        if isinstance(node.func, ast.Attribute):
            expressions.append(node.func.value)
        if any(self._contains_request_path(expr) for expr in expressions):
            self._flag(
                node, "PATH-001", SEV_HIGH,
                "Un chemin de fichier dépend directement d'une donnée fournie par une requête web : traversée de répertoires possible.",
                "Valider le nom de fichier, résoudre le chemin avec pathlib.Path.resolve(), puis vérifier qu'il reste dans le répertoire autorisé avant toute lecture ou écriture.",
            )
