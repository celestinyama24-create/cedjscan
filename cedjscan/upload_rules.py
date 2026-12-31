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



def _has_flask_upload(tree: ast.AST) -> bool:
    return any(
        isinstance(node, ast.Attribute)
        and node.attr == "files"
        and isinstance(node.value, ast.Name)
        and node.value.id == "request"
        for node in ast.walk(tree)
    )


def _is_disabled_upload_limit(value: ast.AST | None) -> bool:
    return isinstance(value, ast.Constant) and (
        value.value is None
        or isinstance(value.value, bool)
        or (isinstance(value.value, (int, float)) and value.value <= 0)
    )


def _is_upload_limit_target(target: ast.AST) -> bool:
    return (
        isinstance(target, ast.Name) and target.id == "MAX_CONTENT_LENGTH"
    ) or (
        isinstance(target, ast.Subscript)
        and isinstance(target.value, ast.Attribute)
        and target.value.attr == "config"
        and isinstance(target.slice, ast.Constant)
        and target.slice.value == "MAX_CONTENT_LENGTH"
    ) or (
        isinstance(target, ast.Attribute) and target.attr == "MAX_CONTENT_LENGTH"
    )


def _assignment_declares_upload_limit(node: ast.Assign | ast.AnnAssign) -> bool:
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    return any(
        _is_upload_limit_target(target) and not _is_disabled_upload_limit(node.value)
        for target in targets
    )


def _call_declares_upload_limit(node: ast.Call) -> bool:
    func = node.func
    is_config_update = (
        isinstance(func, ast.Attribute)
        and func.attr == "update"
        and isinstance(func.value, ast.Attribute)
        and func.value.attr == "config"
    )
    if not is_config_update:
        return False
    return any(
        keyword.arg == "MAX_CONTENT_LENGTH"
        and not _is_disabled_upload_limit(keyword.value)
        for keyword in node.keywords
    )


def _dict_declares_upload_limit(node: ast.Dict) -> bool:
    return any(
        isinstance(key, ast.Constant)
        and key.value == "MAX_CONTENT_LENGTH"
        and not _is_disabled_upload_limit(value)
        for key, value in zip(node.keys, node.values)
    )


def _declares_upload_limit(node: ast.AST) -> bool:
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        return _assignment_declares_upload_limit(node)
    if isinstance(node, ast.Call):
        return _call_declares_upload_limit(node)
    if isinstance(node, ast.Dict):
        return _dict_declares_upload_limit(node)
    return False


def _first_upload_line(tree: ast.AST) -> int:
    lines = [
        getattr(node, "lineno", 1)
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and node.attr == "files"
        and isinstance(node.value, ast.Name)
        and node.value.id == "request"
    ]
    return min(lines, default=1)


def _flask_upload_size_limit_status(
    path: Path, tree: ast.AST | None = None
) -> tuple[bool, bool, int | None]:
    """Retourne si le fichier contient un upload Flask et une limite applicative."""
    if tree is None:
        try:
            tree = ast.parse(
                path.read_text(encoding="utf-8", errors="replace"),
                filename=str(path),
            )
        except (SyntaxError, UnicodeError, OSError, RecursionError, MemoryError):
            return False, False, None

    has_upload = _has_flask_upload(tree)
    limit_declared = any(_declares_upload_limit(node) for node in ast.walk(tree))
    first_line = _first_upload_line(tree)
    return has_upload, limit_declared, first_line if has_upload else None
