"""Helpers for request-input and dynamic-SQL taint analysis."""
from __future__ import annotations

import ast
from typing import Optional

from .flow_rules import FLOW_RULES


def _sql_expression_kind(node: ast.AST) -> Optional[str]:
    """Classifie les constructions SQL dynamiques les plus courantes."""
    if isinstance(node, ast.JoinedStr):
        return "f-string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return "concaténation/formatage"
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"format", "format_map"}
        and (node.args or node.keywords)
    ):
        return "concaténation/formatage"
    return None


def _summary_argument(call: ast.Call, summary: dict[str, object]) -> ast.AST | None:
    index = summary.get("index")
    argument = call.args[index] if isinstance(index, int) and index < len(call.args) else None
    if argument is None:
        name = summary.get("name")
        if isinstance(name, str):
            argument = next((keyword.value for keyword in call.keywords if keyword.arg == name), None)
    return argument


class _TaintAnalysisMixin:
    def _request_attribute_is_tainted(
        self, item: ast.AST, request_fields: frozenset[str]
    ) -> bool:
        if not isinstance(item, ast.Attribute) or not isinstance(item.value, ast.Name):
            return False
        name = item.value.id
        if item.attr in self.untrusted_self_attrs and name in {"self", "cls"}:
            return True
        canonical = self._canonical_instance(name)
        if item.attr in self.instance_path_attrs.get(canonical, set()):
            return True
        imported_request = self.imported_names.get(name)
        return item.attr in request_fields and (
            name == "request" or imported_request == "flask.request"
        )

    def _request_helper_call_is_tainted(
        self, item: ast.AST, seen: set[str]
    ) -> bool:
        if not isinstance(item, ast.Call) or not isinstance(item.func, ast.Name):
            return False
        target = item.func.id
        if target in seen:
            return False
        for summary in self.function_return_summaries.get(target, []):
            if not summary["path_tainted"]:
                continue
            index = summary["index"]
            if index is None:
                return True
            argument = _summary_argument(item, summary)
            if argument is not None and self._contains_request_path(argument, seen | {target}):
                return True
        return False

    def _contains_request_path(
        self, node: ast.AST, _seen: set[str] | None = None
    ) -> bool:
        """Repère une donnée de requête directe, propagée ou retournée par un helper local."""
        request_fields = FLOW_RULES.all_request_fields
        seen = set() if _seen is None else _seen
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and item.id in self.untrusted_path_names:
                return True
            if self._request_attribute_is_tainted(item, request_fields):
                return True
            if self._request_helper_call_is_tainted(item, seen):
                return True
        return False

    def _literal_sql_container_items(self, node: ast.AST) -> dict[str | int, str] | None:
        items: dict[str | int, str] = {}
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, (str, int)):
                    kind = self._dynamic_sql_kind(value)
                    if kind:
                        items[key.value] = kind
            return items
        if isinstance(node, (ast.List, ast.Tuple)):
            for index, value in enumerate(node.elts):
                kind = self._dynamic_sql_kind(value)
                if kind:
                    items[index] = kind
            return items
        return None

    def _returned_container_sql_items(self, call: ast.Call) -> dict[str | int, str]:
        items: dict[str | int, str] = {}
        if not isinstance(call.func, ast.Name):
            return items
        for summary in self.function_return_summaries.get(call.func.id, []):
            returned_items = summary.get("container_items", {})
            passthrough = bool(summary.get("container_passthrough"))
            if not returned_items and not passthrough:
                continue
            argument = _summary_argument(call, summary)
            if passthrough:
                if argument is not None:
                    items.update(self._container_sql_items(argument))
                continue
            if argument is None or isinstance(argument, ast.Constant):
                continue
            if (
                isinstance(argument, (ast.Dict, ast.List, ast.Tuple))
                and not self._container_sql_items(argument)
            ):
                continue
            if summary.get("sql_constructed") or self._contains_dynamic_sql(argument):
                items.update(returned_items)
        return items

    def _container_sql_items(self, node: ast.AST) -> dict[str | int, str]:
        """Extrait les éléments SQL dynamiques d'un dict ou d'une séquence littérale."""
        literal_items = self._literal_sql_container_items(node)
        if literal_items is not None:
            return literal_items
        if isinstance(node, ast.Name):
            return self.dynamic_sql_container_items.get(node.id, {}).copy()
        if isinstance(node, ast.Call):
            return self._returned_container_sql_items(node)
        return {}

    def _constant_container_key(self, node: ast.AST) -> str | int | None:
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            key = node.slice
            if isinstance(key, ast.Constant) and isinstance(key.value, (str, int)):
                return key.value
        return None

    def _sql_container_item_kind(self, node: ast.AST) -> Optional[str]:
        if not isinstance(node, ast.Subscript):
            return None
        key = node.slice
        if not isinstance(key, ast.Constant) or not isinstance(key.value, (str, int)):
            return None
        if isinstance(node.value, ast.Name):
            return self.dynamic_sql_container_items.get(node.value.id, {}).get(key.value)
        if isinstance(node.value, ast.Call):
            return self._container_sql_items(node.value).get(key.value)
        return None

    def _sql_attribute_is_tainted(self, item: ast.AST) -> bool:
        if not isinstance(item, ast.Attribute) or not isinstance(item.value, ast.Name):
            return False
        name = item.value.id
        if name in {"self", "cls"} and item.attr in self.dynamic_sql_self_attrs:
            return True
        canonical = self._canonical_instance(name)
        return item.attr in self.instance_sql_attrs.get(canonical, {})

    def _dynamic_sql_helper_call_is_tainted(
        self, item: ast.AST, seen: set[str]
    ) -> bool:
        if not isinstance(item, ast.Call) or not isinstance(item.func, ast.Name):
            return False
        target = item.func.id
        if target in seen:
            return False
        for summary in self.function_return_summaries.get(target, []):
            if not summary["sql_tainted"]:
                continue
            index = summary["index"]
            if index is None:
                return True
            argument = _summary_argument(item, summary)
            if argument is None or isinstance(argument, ast.Constant):
                continue
            if (
                isinstance(argument, (ast.Dict, ast.List, ast.Tuple))
                and not self._container_sql_items(argument)
            ):
                continue
            if summary.get("sql_constructed"):
                return True
            if self._contains_dynamic_sql(argument, seen | {target}):
                return True
        return False

    def _contains_dynamic_sql(
        self, node: ast.AST, _seen: set[str] | None = None
    ) -> bool:
        """Repère du SQL dynamique, y compris les valeurs retournées par un helper."""
        if _sql_expression_kind(node) is not None or self._sql_container_item_kind(node):
            return True
        seen = set() if _seen is None else _seen
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and item.id in self.dynamic_sql_names:
                return True
            if self._sql_attribute_is_tainted(item):
                return True
            if self._dynamic_sql_helper_call_is_tainted(item, seen):
                return True
        return False

    def _known_dynamic_sql_kind(self, node: ast.AST) -> Optional[str]:
        container_kind = self._sql_container_item_kind(node)
        if container_kind:
            return container_kind
        if isinstance(node, ast.Name):
            return self.dynamic_sql_names.get(node.id)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id in {"self", "cls"}:
                self_kind = self.dynamic_sql_self_attrs.get(node.attr)
                if self_kind:
                    return self_kind
            canonical = self._canonical_instance(node.value.id)
            return self.instance_sql_attrs.get(canonical, {}).get(node.attr)
        return None

    def _is_static_sql_append(self, node: ast.AST) -> bool:
        return (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Add)
            and isinstance(node.left, ast.Name)
            and node.left.id not in self.dynamic_sql_names
            and isinstance(node.right, ast.Constant)
            and isinstance(node.right.value, str)
            and not self._contains_dynamic_sql(node.left)
            and not self._contains_dynamic_sql(node.right)
        )

    def _summarized_dynamic_sql_kind(self, node: ast.AST) -> Optional[str]:
        for item in ast.walk(node):
            if not isinstance(item, ast.Call) or not isinstance(item.func, ast.Name):
                continue
            for summary in self.function_return_summaries.get(item.func.id, []):
                if not summary["sql_tainted"] or not summary.get("sql_constructed"):
                    continue
                index = summary["index"]
                if index is None:
                    return summary.get("sql_kind", "concaténation/formatage")
                argument = _summary_argument(item, summary)
                if argument is None or isinstance(argument, ast.Constant):
                    continue
                if (
                    isinstance(argument, (ast.Dict, ast.List, ast.Tuple))
                    and not self._container_sql_items(argument)
                ):
                    continue
                return summary.get("sql_kind", "concaténation/formatage")
        return None

    def _dynamic_sql_kind(self, node: ast.AST) -> Optional[str]:
        known_kind = self._known_dynamic_sql_kind(node)
        if known_kind:
            return known_kind
        if any(isinstance(item, ast.JoinedStr) for item in ast.walk(node)):
            return "f-string"
        if self._is_static_sql_append(node):
            return None
        expression_kind = _sql_expression_kind(node)
        if expression_kind:
            return expression_kind
        summarized_kind = self._summarized_dynamic_sql_kind(node)
        if summarized_kind:
            return summarized_kind
        return "concaténation/formatage" if self._contains_dynamic_sql(node) else None
