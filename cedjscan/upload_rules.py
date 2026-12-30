"""Règles d'analyse des téléversements et limites de taille Flask."""
from __future__ import annotations

import ast
from pathlib import Path


class _UploadRulesMixin:
    def _is_uploaded_files_collection(self, node: ast.AST) -> bool:
        """Repère request.files, y compris lorsqu'une variable en conserve l'alias."""
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and item.id in self.uploaded_files_collection_names:
                return True
            if (
                isinstance(item, ast.Attribute)
                and item.attr in {"files", "FILES"}
                and isinstance(item.value, ast.Name)
                and item.value.id == "request"
            ):
                return True
        return False

    def _contains_uploaded_file(self, node: ast.AST) -> bool:
        """Repère un objet fichier provenant de request.files ou d'un alias local."""
        for item in ast.walk(node):
            if isinstance(item, ast.Name):
                if item.id in self.upload_file_names or item.id in self.uploaded_files_collection_names:
                    return True
            if (
                isinstance(item, ast.Attribute)
                and item.attr in {"files", "FILES"}
                and isinstance(item.value, ast.Name)
                and item.value.id == "request"
            ):
                return True
        return False

    def _is_secure_filename_call(self, node: ast.Call) -> bool:
        if isinstance(node.func, ast.Name):
            imported = self.imported_names.get(node.func.id, "")
            return node.func.id == "secure_filename" or imported.endswith(".secure_filename")
        return isinstance(node.func, ast.Attribute) and node.func.attr == "secure_filename"

    def _contains_unsafe_upload_filename(self, node: ast.AST) -> bool:
        """Repère filename issu d'un upload, sauf s'il est passé par secure_filename()."""
        def visit(item: ast.AST) -> bool:
            if isinstance(item, ast.Call) and self._is_secure_filename_call(item):
                return False
            if isinstance(item, ast.Name) and item.id in self.unsafe_upload_filename_names:
                return True
            if (
                isinstance(item, ast.Attribute)
                and item.attr == "filename"
                and self._contains_uploaded_file(item.value)
            ):
                return True
            return any(visit(child) for child in ast.iter_child_nodes(item))

        return visit(node)



def _flask_upload_size_limit_status(path: Path, tree: ast.AST | None = None) -> tuple[bool, bool, int | None]:
    """Retourne si le fichier contient un upload Flask et une limite applicative."""
    if tree is None:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=str(path))
        except (SyntaxError, UnicodeError, OSError, RecursionError, MemoryError):
            return False, False, None

    has_upload = any(
        isinstance(node, ast.Attribute)
        and node.attr == "files"
        and isinstance(node.value, ast.Name)
        and node.value.id == "request"
        for node in ast.walk(tree)
    )
    def is_disabled(value: ast.AST | None) -> bool:
        return isinstance(value, ast.Constant) and (
            value.value is None
            or isinstance(value.value, bool)
            or (isinstance(value.value, (int, float)) and value.value <= 0)
        )

    limit_declared = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                is_named_setting = isinstance(target, ast.Name) and target.id == "MAX_CONTENT_LENGTH"
                is_config_key = (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.value, ast.Attribute)
                    and target.value.attr == "config"
                    and isinstance(target.slice, ast.Constant)
                    and target.slice.value == "MAX_CONTENT_LENGTH"
                )
                is_attribute_setting = isinstance(target, ast.Attribute) and target.attr == "MAX_CONTENT_LENGTH"
                if is_named_setting or is_config_key or is_attribute_setting:
                    if not is_disabled(value):
                        limit_declared = True
        elif isinstance(node, ast.Call):
            func = node.func
            is_config_update = (
                isinstance(func, ast.Attribute)
                and func.attr == "update"
                and isinstance(func.value, ast.Attribute)
                and func.value.attr == "config"
            )
            if is_config_update:
                for keyword in node.keywords:
                    if keyword.arg == "MAX_CONTENT_LENGTH" and not is_disabled(keyword.value):
                        limit_declared = True
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == "MAX_CONTENT_LENGTH"
                    and not is_disabled(value)
                ):
                    limit_declared = True

    upload_nodes = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and node.attr == "files"
        and isinstance(node.value, ast.Name)
        and node.value.id == "request"
    ]
    first_line = min((getattr(node, "lineno", 1) for node in upload_nodes), default=1)
    return has_upload, limit_declared, first_line if has_upload else None



