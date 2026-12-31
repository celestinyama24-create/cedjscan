"""Conservative, function-local access-control candidate checks.

This is deliberately not a general IDOR proof. It only reports straight-line
functions where a request-derived identifier selects an ORM object that is
returned or mutated, without a recognized owner scope or explicit permission
check in the same function.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field


_ID_SUFFIXES = ("_id", "_pk")
_OWNER_KEYS = {
    "owner", "owner_id", "user", "user_id", "created_by",
    "account_id", "tenant_id",
}
_AUTH_CALLS = {
    "has_perm", "has_permission", "check_permission", "authorize",
    "ensure_access", "can_access", "is_authorized",
}
_LOOKUP_METHODS = {"get", "get_or_404", "first", "first_or_404"}
_MUTATION_METHODS = {"save", "delete", "update", "bulk_update"}
_QUERY_BUILDER_METHODS = {"filter", "filter_by", "where", "join", "outerjoin", "order_by", "limit", "offset"}


def _name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    return None


def _contains_request_input(node: ast.AST, tainted_names: set[str]) -> bool:
    for item in ast.walk(node):
        if isinstance(item, ast.Name) and item.id in tainted_names:
            return True
        if isinstance(item, ast.Attribute) and item.attr in {
            "args", "form", "values", "GET", "POST", "query_params",
            "view_args", "params", "data",
        } and isinstance(item.value, ast.Name) and item.value.id == "request":
            return True
        if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute):
            if item.func.attr in {"get", "getlist"} and any(
                isinstance(child, ast.Attribute)
                and child.attr in {"args", "form", "GET", "POST", "query_params", "view_args"}
                for child in ast.walk(item.func.value)
            ):
                return True
    return False


def _attribute_path(node: ast.AST) -> tuple[str, ...] | None:
    """Return a simple dotted name for a Name/Attribute expression."""
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        parent = _attribute_path(node.value)
        return (*parent, node.attr) if parent else None
    return None


def _is_authenticated_principal(value: ast.AST) -> bool:
    """Accept only explicit references to the current request principal."""
    path = _attribute_path(value)
    if not path:
        return False
    # owner=request.user, owner_id=request.user.id,
    # owner_id=current_user.id, and self.request.user are recognized.
    if path[-1:] in {("id",), ("pk",)}:
        path = path[:-1]
    return path in {
        ("current_user",),
        ("request", "user"),
        ("self", "request", "user"),
        ("flask_login", "current_user"),
    }


def _is_owner_scoped(call: ast.AST) -> bool:
    # Also recognize a positional SQLite-style owner predicate when its matching
    # placeholder is bound to the current authenticated principal.
    for item in ast.walk(call):
        if not (
            isinstance(item, ast.Call)
            and isinstance(item.func, ast.Attribute)
            and item.func.attr == "execute"
            and len(item.args) >= 2
            and isinstance(item.args[0], ast.Constant)
            and isinstance(item.args[0].value, str)
            and isinstance(item.args[1], (ast.Tuple, ast.List))
        ):
            continue
        sql = item.args[0].value
        parameters = item.args[1].elts
        for match in re.finditer(
            r"\b(?:owner|owner_id|user|user_id|created_by|account_id|tenant_id)\s*=\s*\?",
            sql,
            re.IGNORECASE,
        ):
            parameter_index = sql[:match.start()].count("?")
            if parameter_index < len(parameters) and _is_authenticated_principal(parameters[parameter_index]):
                return True

    for item in ast.walk(call):
        if not isinstance(item, ast.Call):
            continue
        if any(
            keyword.arg in _OWNER_KEYS
            and keyword.value is not None
            and _is_authenticated_principal(keyword.value)
            for keyword in item.keywords
        ):
            return True
        if any(
            keyword.arg in {"is_public", "public"}
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in item.keywords
        ):
            return True
    return False


def _raw_sql_row_lookup(node: ast.Call) -> bool:
    """Recognize a narrow parameterized SELECT ... WHERE id=? row lookup."""
    if not (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in {"fetchone"}
        and isinstance(node.func.value, ast.Call)
        and isinstance(node.func.value.func, ast.Attribute)
        and node.func.value.func.attr == "execute"
        and node.func.value.args
    ):
        return False
    query = node.func.value.args[0]
    if not isinstance(query, ast.Constant) or not isinstance(query.value, str):
        return False
    sql = query.value
    return bool(
        re.search(r"\bselect\b[\s\S]*\bfrom\b[\s\S]*\bwhere\b", sql, re.IGNORECASE)
        and re.search(r"\b(?:id|pk|[a-z_]+_id)\s*=\s*\?", sql, re.IGNORECASE)
    )


def _filter_by_delete_call(node: ast.Call) -> bool:
    """Recognize direct ORM filter(...).delete() and filter_by(...).delete() sinks."""
    if not (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "delete"
        and isinstance(node.func.value, ast.Call)
        and isinstance(node.func.value.func, ast.Attribute)
        and node.func.value.func.attr in {"filter", "filter_by"}
    ):
        return False
    query_expression = node.func.value.func.value
    return any(
        isinstance(item, ast.Attribute) and item.attr in {"query", "objects"}
        for item in ast.walk(query_expression)
    )


def _is_explicit_public_route(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Suppress IDOR candidates only for an explicitly public endpoint marker."""
    public_markers = {"public_route", "public_endpoint", "allow_public_access"}
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if isinstance(target, ast.Name) and target.id in public_markers:
            return True
        if isinstance(target, ast.Attribute) and target.attr in public_markers:
            return True
    return False


def _lookup_call(node: ast.Call) -> bool:
    if _raw_sql_row_lookup(node):
        return True
    if isinstance(node.func, ast.Name):
        return node.func.id == "get_object_or_404"
    if not isinstance(node.func, ast.Attribute) or node.func.attr not in _LOOKUP_METHODS:
        return False
    # Flask-SQLAlchemy exposes these two ORM lookup helpers directly on db.
    # Keep the exception narrow: request.args.get()/dict.get() must never
    # become an ORM lookup merely because their method is named "get".
    if (
        isinstance(node.func.value, ast.Name)
        and node.func.value.id == "db"
        and node.func.attr in {"get_or_404", "first_or_404"}
    ):
        return True
    # Other supported lookups must be visibly rooted in a common
    # Django/SQLAlchemy manager or query object.
    return any(
        isinstance(item, ast.Attribute) and item.attr in {"query", "objects"}
        for item in ast.walk(node.func.value)
    )


def _query_manager_expression(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and node.attr in {"query", "objects"}


def _query_builder_call(node: ast.AST, query_names: dict[str, tuple[bool, bool]]) -> bool:
    """Recognize a query-builder expression rooted in an ORM manager or known alias."""
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return False
    if node.func.attr not in _QUERY_BUILDER_METHODS:
        return False
    expression = node.func.value
    if any(isinstance(item, ast.Attribute) and item.attr in {"query", "objects"} for item in ast.walk(expression)):
        return True
    return any(isinstance(item, ast.Name) and item.id in query_names for item in ast.walk(expression))


def _lookup_call_with_query_alias(node: ast.AST, query_names: dict[str, tuple[bool, bool]]) -> bool:
    if isinstance(node, ast.Call) and _lookup_call(node):
        return True
    return bool(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr in _LOOKUP_METHODS and isinstance(node.func.value, ast.Name)
        and node.func.value.id in query_names
    )


def _query_alias_state(expression: ast.AST, query_names: dict[str, tuple[bool, bool]], tainted_names: set[str]) -> tuple[bool, bool]:
    inherited = [query_names[item.id] for item in ast.walk(expression) if isinstance(item, ast.Name) and item.id in query_names]
    return (
        _contains_request_input(expression, tainted_names) or any(state[0] for state in inherited),
        _is_owner_scoped(expression) or any(state[1] for state in inherited),
    )


def _authorization_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and (
        (isinstance(node.func, ast.Attribute) and node.func.attr in _AUTH_CALLS)
        or (isinstance(node.func, ast.Name) and node.func.id in _AUTH_CALLS)
    )


def _terminates_guard_body(statements: list[ast.stmt]) -> bool:
    # The denial branch must terminate before execution can reach the sink.
    for statement in statements:
        if isinstance(statement, (ast.Return, ast.Raise)):
            return True
        if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
            if isinstance(statement.value.func, ast.Name) and statement.value.func.id in {
                "abort", "deny", "forbidden",
            }:
                return True
    return False


def _owner_field_object_name(node: ast.AST) -> str | None:
    if (
        isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Name)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
        and node.slice.value.lower() in _OWNER_KEYS
    ):
        return node.value.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.attr.lower() in _OWNER_KEYS:
        return node.value.id
    return None


def _owner_comparison_guard(item: ast.If) -> bool:
    """Recognize a terminating row-owner inequality guard's control-flow shape."""
    test = item.test
    if not (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.NotEq)
        and len(test.comparators) == 1
        and not item.orelse
        and _terminates_guard_body(item.body)
    ):
        return False
    left, right = test.left, test.comparators[0]
    return bool(
        (_owner_field_object_name(left) and isinstance(right, ast.AST))
        or (_owner_field_object_name(right) and isinstance(left, ast.AST))
    )


def _is_null_existence_guard(item: ast.If) -> bool:
    """Allow a terminating not-found check without treating it as authorization."""
    test = item.test
    return (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Is)
        and len(test.comparators) == 1
        and (
            isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value is None
            or isinstance(test.left, ast.Constant)
            and test.left.value is None
        )
        and _terminates_guard_body(item.body)
        and not item.orelse
    )


def _is_dominating_authorization_guard(item: ast.If) -> bool:
    # Support: if not permission_check(...): return/raise/abort(...)
    # and explicit owner-field comparisons against the authenticated principal.
    test = item.test
    call_guard = (
        isinstance(test, ast.UnaryOp)
        and isinstance(test.op, ast.Not)
        and _authorization_call(test.operand)
    )
    if call_guard:
        return _terminates_guard_body(item.body) and not item.orelse
    if not isinstance(test, ast.Compare) or not _owner_comparison_guard(item):
        return False
    left, right = test.left, test.comparators[0]
    return (
        (_owner_field_object_name(left) is not None and _is_authenticated_principal(right))
        or (_owner_field_object_name(right) is not None and _is_authenticated_principal(left))
    )


def _function_scope_nodes(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.AST]:
    """Return nodes belonging to this function, excluding nested scopes."""
    nodes: list[ast.AST] = []

    class ScopeVisitor(ast.NodeVisitor):
        def visit(self, item: ast.AST):
            if item is not node and isinstance(
                item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
            ):
                return
            nodes.append(item)
            super().visit(item)

    ScopeVisitor().visit(node)
    return nodes


def _function_has_unsupported_control_flow(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for item in _function_scope_nodes(node):
        if isinstance(item, ast.If):
            if not (
                _is_dominating_authorization_guard(item)
                or _owner_comparison_guard(item)
                or _is_null_existence_guard(item)
            ):
                return True
        elif isinstance(item, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.Match, ast.With)):
            return True
    return False


def _function_has_authorization_call(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    # A standalone/custom authorization call is treated as unresolved and suppresses
    # a confident finding. Validated dominating guards are handled explicitly above.
    scope_nodes = _function_scope_nodes(node)
    guarded_calls = {
        id(item.test.operand)
        for item in scope_nodes
        if (
            isinstance(item, ast.If)
            and isinstance(item.test, ast.UnaryOp)
            and isinstance(item.test.op, ast.Not)
            and _is_dominating_authorization_guard(item)
        )
    }
    for item in scope_nodes:
        if _authorization_call(item) and id(item) not in guarded_calls:
            return True
    return False


@dataclass
class _AccessState:
    tainted_names: set[str] = field(default_factory=set)
    object_names: dict[str, ast.Call] = field(default_factory=dict)
    query_names: dict[str, tuple[bool, bool]] = field(default_factory=dict)
    direct_return_sinks: dict[str, int] = field(default_factory=dict)


def _initial_access_state(node: ast.FunctionDef | ast.AsyncFunctionDef) -> _AccessState:
    arguments = (
        list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
    )
    tainted = {
        argument.arg for argument in arguments
        if argument.arg.lower() in {"id", "pk"}
        or argument.arg.lower().endswith(_ID_SUFFIXES)
    }
    return _AccessState(tainted_names=tainted)


def _track_query_assignment(
    value: ast.AST,
    targets: list[ast.Name],
    state: _AccessState,
) -> None:
    if isinstance(value, ast.Call) and _query_builder_call(value, state.query_names):
        alias_state = _query_alias_state(value, state.query_names, state.tainted_names)
        for target in targets:
            state.query_names[target.id] = alias_state
            state.object_names.pop(target.id, None)
        return
    if isinstance(value, ast.Attribute) and _query_manager_expression(value):
        for target in targets:
            state.query_names[target.id] = (False, False)
            state.object_names.pop(target.id, None)
        return
    if isinstance(value, ast.Call) and _lookup_call_with_query_alias(value, state.query_names):
        if (
            isinstance(value.func, ast.Attribute)
            and isinstance(value.func.value, ast.Name)
            and value.func.value.id in state.query_names
        ):
            tainted, owner_scoped = state.query_names[value.func.value.id]
        else:
            tainted, owner_scoped = _query_alias_state(
                value, state.query_names, state.tainted_names
            )
        for target in targets:
            if tainted and not (owner_scoped or _is_owner_scoped(value)):
                state.object_names[target.id] = value
            else:
                state.object_names.pop(target.id, None)
            state.query_names.pop(target.id, None)
        return
    if isinstance(value, ast.Name) and value.id in state.query_names:
        for target in targets:
            state.query_names[target.id] = state.query_names[value.id]
        return
    if isinstance(value, ast.Name) and value.id in state.object_names:
        for target in targets:
            state.object_names[target.id] = state.object_names[value.id]
        return
    for target in targets:
        state.object_names.pop(target.id, None)
        state.query_names.pop(target.id, None)


def _track_assignment(statement: ast.Assign, state: _AccessState) -> None:
    targets = [target for target in statement.targets if isinstance(target, ast.Name)]
    value = statement.value
    _track_query_assignment(value, targets, state)
    for target in targets:
        if _contains_request_input(value, state.tainted_names):
            state.tainted_names.add(target.id)


def _track_annotated_assignment(statement: ast.AnnAssign, state: _AccessState) -> None:
    if not isinstance(statement.target, ast.Name):
        return
    target = statement.target.id
    value = statement.value
    if isinstance(value, ast.Call) and _query_builder_call(value, state.query_names):
        state.query_names[target] = _query_alias_state(
            value, state.query_names, state.tainted_names
        )
    elif isinstance(value, ast.Attribute) and _query_manager_expression(value):
        state.query_names[target] = (False, False)
    elif isinstance(value, ast.Call) and _lookup_call_with_query_alias(value, state.query_names):
        if (
            isinstance(value.func, ast.Attribute)
            and isinstance(value.func.value, ast.Name)
            and value.func.value.id in state.query_names
        ):
            tainted, owner_scoped = state.query_names[value.func.value.id]
        else:
            tainted, owner_scoped = _query_alias_state(
                value, state.query_names, state.tainted_names
            )
        if tainted and not (owner_scoped or _is_owner_scoped(value)):
            state.object_names[target] = value
    elif isinstance(value, ast.Name) and value.id in state.query_names:
        state.query_names[target] = state.query_names[value.id]
    elif value is not None and _contains_request_input(value, state.tainted_names):
        state.tainted_names.add(target)


def _collect_function_state(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> _AccessState:
    state = _initial_access_state(node)
    for statement in node.body:
        if isinstance(statement, ast.Assign):
            _track_assignment(statement, state)
        elif isinstance(statement, ast.AnnAssign):
            _track_annotated_assignment(statement, state)
    return state


def _direct_delete_candidate(statement: ast.stmt) -> ast.AST | None:
    if isinstance(statement, (ast.Expr, ast.Assign)):
        return statement.value
    if isinstance(statement, ast.AnnAssign):
        return statement.value
    return None


def _record_direct_delete_sinks(
    node: ast.FunctionDef | ast.AsyncFunctionDef, state: _AccessState
) -> None:
    for statement in node.body:
        candidate = _direct_delete_candidate(statement)
        if not (
            isinstance(candidate, ast.Call)
            and _filter_by_delete_call(candidate)
            and _contains_request_input(candidate, state.tainted_names)
            and not _is_owner_scoped(candidate)
        ):
            continue
        synthetic = f"__direct_delete_{candidate.lineno}_{candidate.col_offset}"
        state.object_names[synthetic] = candidate
        state.direct_return_sinks[synthetic] = candidate.lineno


def _record_direct_return_sinks(
    node: ast.FunctionDef | ast.AsyncFunctionDef, state: _AccessState
) -> None:
    for statement in node.body:
        if not isinstance(statement, ast.Return) or statement.value is None:
            continue
        for item in ast.walk(statement.value):
            if not (
                isinstance(item, ast.Call)
                and _lookup_call(item)
                and _contains_request_input(item, state.tainted_names)
                and not _is_owner_scoped(item)
            ):
                continue
            synthetic = f"__direct_return_{item.lineno}_{item.col_offset}"
            state.object_names[synthetic] = item
            state.direct_return_sinks[synthetic] = statement.lineno


def _object_returned(item: ast.AST, object_name: str) -> bool:
    return isinstance(item, ast.Return) and item.value is not None and any(
        isinstance(child, ast.Name) and child.id == object_name
        for child in ast.walk(item.value)
    )


def _object_mutated(item: ast.AST, object_name: str) -> bool:
    return (
        isinstance(item, ast.Call)
        and isinstance(item.func, ast.Attribute)
        and item.func.attr in _MUTATION_METHODS
        and isinstance(item.func.value, ast.Name)
        and item.func.value.id == object_name
    )


def _object_attribute_assigned(item: ast.AST, object_name: str) -> bool:
    if isinstance(item, ast.Assign):
        targets = item.targets
    elif isinstance(item, ast.AnnAssign):
        targets = [item.target]
    else:
        return False
    return any(
        isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name)
        and target.value.id == object_name
        for target in targets
    )


def _object_sink_line(
    object_name: str, scope_nodes: list[ast.AST], direct_sinks: dict[str, int]
) -> tuple[bool, int | None]:
    exposed = object_name in direct_sinks
    sink_line = direct_sinks.get(object_name)
    for item in scope_nodes:
        if not (
            _object_returned(item, object_name)
            or _object_mutated(item, object_name)
            or _object_attribute_assigned(item, object_name)
        ):
            continue
        line = getattr(item, "lineno", 0)
        exposed = True
        sink_line = min(sink_line or line, line)
    return exposed, sink_line


def _is_protected_by_guard(
    lookup: ast.Call, sink_line: int | None, object_name: str, guards: list[ast.If]
) -> bool:
    if sink_line is None:
        return False
    for guard in guards:
        if not lookup.lineno < guard.lineno < sink_line:
            continue
        if isinstance(guard.test, ast.Compare):
            owner_name = (
                _owner_field_object_name(guard.test.left)
                or _owner_field_object_name(guard.test.comparators[0])
            )
            if owner_name not in {None, object_name}:
                continue
        return True
    return False


def _function_access_findings(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    filename: str,
) -> list[tuple[int, str, str, str, str]]:
    if (
        _function_has_unsupported_control_flow(node)
        or _function_has_authorization_call(node)
        or _is_explicit_public_route(node)
    ):
        return []
    state = _collect_function_state(node)
    _record_direct_delete_sinks(node, state)
    _record_direct_return_sinks(node, state)
    if not state.object_names:
        return []

    scope_nodes = _function_scope_nodes(node)
    guards = [
        item for item in scope_nodes
        if isinstance(item, ast.If) and _is_dominating_authorization_guard(item)
    ]
    findings = []
    for object_name, lookup in state.object_names.items():
        exposed, sink_line = _object_sink_line(
            object_name, scope_nodes, state.direct_return_sinks
        )
        if exposed and not _is_protected_by_guard(lookup, sink_line, object_name, guards):
            findings.append((
                getattr(lookup, "lineno", getattr(node, "lineno", 0)),
                "IDOR-001",
                "moyenne",
                "Accès à un objet potentiellement contrôlé par l’identifiant fourni, sans contrôle de propriété reconnu dans cette fonction.",
                "Vérifier l’autorisation au niveau de l’objet : limiter la requête au propriétaire/tenant courant ou appliquer un contrôle de permission avant toute lecture ou modification.",
            ))
    return findings



def scan_access_control(tree: ast.Module, filename: str, result) -> None:
    """Append narrowly scoped potential object-level authorization findings."""
    class FunctionCollector(ast.NodeVisitor):
        def __init__(self):
            self.functions = []

        def visit_FunctionDef(self, node):
            self.functions.append(node)
            # Do not analyze nested functions as part of the outer function.
            for statement in node.body:
                if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    self.visit(statement)

        def visit_AsyncFunctionDef(self, node):
            self.visit_FunctionDef(node)

        def visit_Lambda(self, node):
            return

    collector = FunctionCollector()
    collector.visit(tree)
    for function in collector.functions:
        for line, rule, severity, message, fix in _function_access_findings(function, filename):
            result.add(filename, line, rule, severity, message, fix)
