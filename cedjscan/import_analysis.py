"""Import resolution and HTTP client identification for the AST visitor."""
from __future__ import annotations

import ast


class _ImportAnalysisMixin:
    def visit_Import(self, node: ast.Import) -> None:  # noqa: N802
        for alias in node.names:
            self.module_aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:  # noqa: N802
        module = node.module or ""
        for alias in node.names:
            self.imported_names[alias.asname or alias.name] = f"{module}.{alias.name}".strip(".")
        self.generic_visit(node)

    def _call_target(self, func: ast.AST) -> tuple[str | None, str | None]:
        if isinstance(func, ast.Name):
            imported = self.imported_names.get(func.id)
            if imported:
                module, _, member = imported.rpartition(".")
                return module, member
            return None, func.id
        if isinstance(func, ast.Attribute):
            dotted = ast.unparse(func.value)
            parts = dotted.split(".")
            root = parts[0]
            if root in self.imported_names:
                module = self.imported_names[root]
                if len(parts) > 1:
                    module += "." + ".".join(parts[1:])
                return module, func.attr
            mapped_root = self.module_aliases.get(root, root)
            module = mapped_root if mapped_root == dotted else mapped_root + (
                "." + ".".join(parts[1:]) if len(parts) > 1 else ""
            )
            return module, func.attr
        return None, None

    def _http_client_type(self, expression: ast.AST) -> str | None:
        """Retourne le type d'un client HTTP créé via une API reconnue."""
        if not isinstance(expression, ast.Call):
            return None
        module, method = self._call_target(expression.func)
        supported = {
            ("requests", "Session"),
            ("httpx", "Client"), ("httpx", "AsyncClient"),
            ("aiohttp", "ClientSession"),
            ("urllib3", "PoolManager"),
        }
        if (module, method) in supported:
            return f"{module}.{method}"
        return None
