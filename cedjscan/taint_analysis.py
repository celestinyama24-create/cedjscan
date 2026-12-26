"""Helpers for request-input and dynamic-SQL taint analysis."""
from __future__ import annotations

import ast
from typing import Optional

def _sql_expression_kind(node: ast.AST) -> Optional[str]:
    """Classifie les constructions SQL dynamiques les plus courantes."""
    if isinstance(node, ast.JoinedStr):
        return "f-string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return "concaténation/formatage"
    # str.format()/format_map() produisent aussi une chaîne SQL dynamique.
    # Exiger au moins une valeur évite de signaler un formatage sans donnée.
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"format", "format_map"}
        and (node.args or node.keywords)
    ):
        return "concaténation/formatage"
    return None


class _TaintAnalysisMixin:
    def _contains_request_path(self, node: ast.AST, _seen: set[str] | None = None) -> bool:
        """Repère une donnée de requête directe, propagée ou retournée par un helper local."""
        request_fields = {"args", "form", "values", "GET", "POST", "FILES", "json", "body", "data", "headers", "COOKIES", "query", "query_params", "params", "match_info"}
        seen = set() if _seen is None else _seen
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and item.id in self.untrusted_path_names:
                return True
            if isinstance(item, ast.Attribute) and item.attr in self.untrusted_self_attrs and isinstance(item.value, ast.Name) and item.value.id in {"self", "cls"}:
                return True
            if isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name):
                canonical = self._canonical_instance(item.value.id)
                if item.attr in self.instance_path_attrs.get(canonical, set()):
                    return True
            if isinstance(item, ast.Attribute) and item.attr in request_fields and isinstance(item.value, ast.Name):
                request_name = item.value.id
                imported_request = self.imported_names.get(request_name)
                if request_name == "request" or imported_request == "flask.request":
                    return True
            if isinstance(item, ast.Call) and isinstance(item.func, ast.Name):
                target = item.func.id
                if target in seen:
                    continue
                for summary in self.function_return_summaries.get(target, []):
                    if not summary["path_tainted"]:
                        continue
                    index = summary["index"]
                    if index is None:
                        return True
                    argument = item.args[index] if index < len(item.args) else None
                    if argument is None:
                        argument = next((kw.value for kw in item.keywords if kw.arg == summary["name"]), None)
                    if argument is not None and self._contains_request_path(argument, seen | {target}):
                        return True
        return False

    def _container_sql_items(self, node: ast.AST) -> dict[str | int, str]:
        """Extrait les éléments SQL dynamiques d'un dict ou d'une séquence littérale."""
        items: dict[str | int, str] = {}
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, (str, int)):
                    kind = self._dynamic_sql_kind(value)
                    if kind:
                        items[key.value] = kind
        elif isinstance(node, (ast.List, ast.Tuple)):
            for index, value in enumerate(node.elts):
                kind = self._dynamic_sql_kind(value)
                if kind:
                    items[index] = kind
        elif isinstance(node, ast.Name):
            items = self.dynamic_sql_container_items.get(node.id, {}).copy()
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            for summary in self.function_return_summaries.get(node.func.id, []):
                returned_items = summary.get("container_items", {})
                if summary.get("container_passthrough"):
                    index = summary.get("index")
                    parameter_name = summary.get("name")
                    argument = node.args[index] if isinstance(index, int) and index < len(node.args) else None
                    if argument is None and parameter_name:
                        argument = next((kw.value for kw in node.keywords if kw.arg == parameter_name), None)
                    if argument is not None:
                        items.update(self._container_sql_items(argument))
                    continue
                if not returned_items:
                    continue
                index = summary.get("index")
                parameter_name = summary.get("name")
                argument = node.args[index] if isinstance(index, int) and index < len(node.args) else None
                if argument is None and parameter_name:
                    argument = next((kw.value for kw in node.keywords if kw.arg == parameter_name), None)
                if argument is None or isinstance(argument, ast.Constant):
                    continue
                if isinstance(argument, (ast.Dict, ast.List, ast.Tuple)) and not self._container_sql_items(argument):
                    continue
                if summary.get("sql_constructed"):
                    # The summarized parameter is the source of this return.
                    # At the call site, an unknown variable/expression may carry
                    # user input even when it is not already tainted in this scope.
                    items.update(returned_items)
                    continue
                if self._contains_dynamic_sql(argument):
                    items.update(returned_items)
        return items

    def _constant_container_key(self, node: ast.AST) -> str | int | None:
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            key = node.slice
            if isinstance(key, ast.Constant) and isinstance(key.value, (str, int)):
                return key.value
        return None

    def _sql_container_item_kind(self, node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Subscript):
            key = node.slice
            if isinstance(key, ast.Constant) and isinstance(key.value, (str, int)):
                if isinstance(node.value, ast.Name):
                    return self.dynamic_sql_container_items.get(node.value.id, {}).get(key.value)
                if isinstance(node.value, ast.Call):
                    return self._container_sql_items(node.value).get(key.value)
        return None

    def _contains_dynamic_sql(self, node: ast.AST, _seen: set[str] | None = None) -> bool:
        """Repère du SQL dynamique, y compris les valeurs retournées par un helper."""
        if _sql_expression_kind(node) is not None:
            return True
        if self._sql_container_item_kind(node):
            return True
        seen = set() if _seen is None else _seen
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and item.id in self.dynamic_sql_names:
                return True
            if isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name) and item.value.id in {"self", "cls"} and item.attr in self.dynamic_sql_self_attrs:
                return True
            if isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name):
                canonical = self._canonical_instance(item.value.id)
                if item.attr in self.instance_sql_attrs.get(canonical, {}):
                    return True
            if isinstance(item, ast.Call) and isinstance(item.func, ast.Name):
                target = item.func.id
                if target in seen:
                    continue
                for summary in self.function_return_summaries.get(target, []):
                    if not summary["sql_tainted"]:
                        continue
                    index = summary["index"]
                    if index is None:
                        return True
                    argument = item.args[index] if index < len(item.args) else None
                    if argument is None:
                        argument = next((kw.value for kw in item.keywords if kw.arg == summary["name"]), None)
                    if argument is None or isinstance(argument, ast.Constant):
                        continue
                    if isinstance(argument, (ast.Dict, ast.List, ast.Tuple)) and not self._container_sql_items(argument):
                        continue
                    if summary.get("sql_constructed"):
                        return True
                    if self._contains_dynamic_sql(argument, seen | {target}):
                        return True
        return False

    def _dynamic_sql_kind(self, node: ast.AST) -> Optional[str]:
        container_kind = self._sql_container_item_kind(node)
        if container_kind:
            return container_kind
        if isinstance(node, ast.Name) and node.id in self.dynamic_sql_names:
            return self.dynamic_sql_names[node.id]
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in {"self", "cls"} and node.attr in self.dynamic_sql_self_attrs:
            return self.dynamic_sql_self_attrs[node.attr]
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            canonical = self._canonical_instance(node.value.id)
            instance_kind = self.instance_sql_attrs.get(canonical, {}).get(node.attr)
            if instance_kind:
                return instance_kind

        # Preserve the most specific construction type when an f-string is
        # nested inside a larger concatenation (including loop accumulators).
        if any(isinstance(item, ast.JoinedStr) for item in ast.walk(node)):
            return "f-string"

        # Appending a literal fragment to a known static query is not itself
        # dynamic SQL. Keep the exclusion for parameterized query builders.
        if (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Add)
            and isinstance(node.left, ast.Name)
            and node.left.id not in self.dynamic_sql_names
            and isinstance(node.right, ast.Constant)
            and isinstance(node.right.value, str)
            and not self._contains_dynamic_sql(node.left)
            and not self._contains_dynamic_sql(node.right)
        ):
            return None

        kind = _sql_expression_kind(node)
        if kind:
            return kind
        for item in ast.walk(node):
            if isinstance(item, ast.Call) and isinstance(item.func, ast.Name):
                for summary in self.function_return_summaries.get(item.func.id, []):
                    if not summary["sql_tainted"] or not summary.get("sql_constructed"):
                        continue
                    index = summary["index"]
                    if index is None:
                        return summary.get("sql_kind", "concaténation/formatage")
                    argument = item.args[index] if index < len(item.args) else None
                    if argument is None:
                        argument = next((kw.value for kw in item.keywords if kw.arg == summary["name"]), None)
                    if argument is None or isinstance(argument, ast.Constant):
                        continue
                    if isinstance(argument, (ast.Dict, ast.List, ast.Tuple)) and not self._container_sql_items(argument):
                        continue
                    return summary.get("sql_kind", "concaténation/formatage")
        return "concaténation/formatage" if self._contains_dynamic_sql(node) else None
