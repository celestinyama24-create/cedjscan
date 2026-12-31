"""Helpers transversaux du visiteur AST CEDJSCAN."""
from __future__ import annotations

import ast

from .rule_registry import get_rule_registry


class _VisitorSupportMixin:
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
        registry = get_rule_registry()
        format_argument = registry.html_format_argument(module, method)
        if format_argument is not None:
            # format_html échappe les arguments de substitution ; la chaîne
            # de format doit rester statique et contrôlée par le développeur.
            return bool(
                len(node.args) > format_argument
                and isinstance(node.args[format_argument], ast.Constant)
                and isinstance(node.args[format_argument].value, str)
            )
        if registry.is_html_escape(module, method):
            return True
        imported = self.imported_names.get(method or "", "")
        imported_module, separator, imported_method = imported.rpartition(".")
        return bool(separator and registry.is_html_escape(imported_module, imported_method))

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

