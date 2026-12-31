"""Détection prudente des lignes SQL complètes renvoyées par des routes HTTP.

Cette règle signale un candidat à la fuite de données, pas une vulnérabilité
confirmée : le schéma de la table et la politique de visibilité restent inconnus.
"""
from __future__ import annotations

import ast
import re

from .rule_constants import SEV_MEDIUM


_SELECT_STAR = re.compile(r"\bselect\s+\*\s+from\b", re.IGNORECASE)
_ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "api_route"}


def _is_http_route(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if (
            isinstance(target, ast.Attribute)
            and target.attr in _ROUTE_DECORATORS
            and isinstance(decorator, ast.Call)
            and decorator.args
            and isinstance(decorator.args[0], ast.Constant)
            and isinstance(decorator.args[0].value, str)
            and decorator.args[0].value.startswith("/")
        ):
            return True
    return False


def _sql_text(expression: ast.AST, constants: dict[str, str]) -> str | None:
    if isinstance(expression, ast.Constant) and isinstance(expression.value, str):
        return expression.value
    if isinstance(expression, ast.Name):
        return constants.get(expression.id)
    return None


def _returns_whole_row(expression: ast.AST, row_names: set[str]) -> bool:
    """True uniquement si la ligne entière traverse la valeur retournée."""
    if isinstance(expression, ast.Name):
        return expression.id in row_names
    if isinstance(expression, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
        values = expression.values if isinstance(expression, ast.Dict) else expression.elts
        return any(value is not None and _returns_whole_row(value, row_names) for value in values)
    if isinstance(expression, ast.Call):
        return any(_returns_whole_row(argument, row_names) for argument in expression.args) or any(
            _returns_whole_row(keyword.value, row_names) for keyword in expression.keywords
        )
    # Un accès à une seule colonne n'est pas assimilé à l'exposition de toute la ligne.
    return False


def _track_row_assignment(
    statement: ast.stmt,
    sql_constants: dict[str, str],
    sensitive_row_names: set[str],
    full_row_cursors: set[str],
) -> None:
    if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
        return
    value = statement.value
    targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    named_targets = [target.id for target in targets if isinstance(target, ast.Name)]
    carries_whole_row = _returns_whole_row(value, sensitive_row_names)
    fetches_whole_row = (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Attribute)
        and value.func.attr in {"fetchone", "fetchall"}
        and isinstance(value.func.value, ast.Name)
        and value.func.value.id in full_row_cursors
    )
    for name in named_targets:
        sql_constants.pop(name, None)
        sensitive_row_names.discard(name)
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        for name in named_targets:
            sql_constants[name] = value.value
    if carries_whole_row or fetches_whole_row:
        sensitive_row_names.update(named_targets)


def _track_select_star_cursor(
    statement: ast.stmt,
    sql_constants: dict[str, str],
    full_row_cursors: set[str],
) -> None:
    for call in (item for item in ast.walk(statement) if isinstance(item, ast.Call)):
        if not isinstance(call.func, ast.Attribute) or call.func.attr not in {"execute", "exec_driver_sql"}:
            continue
        receiver = call.func.value
        if not isinstance(receiver, ast.Name) or not call.args:
            continue
        query = _sql_text(call.args[0], sql_constants)
        if query is None:
            continue
        if _SELECT_STAR.search(query):
            full_row_cursors.add(receiver.id)
        else:
            full_row_cursors.discard(receiver.id)


def _report_whole_row_return(
    statement: ast.stmt,
    sensitive_row_names: set[str],
    filename: str,
    result,
    reported_lines: set[int],
) -> None:
    if not isinstance(statement, ast.Return) or statement.value is None:
        return
    if not _returns_whole_row(statement.value, sensitive_row_names):
        return
    line = getattr(statement, "lineno", 0)
    if line in reported_lines:
        return
    reported_lines.add(line)
    result.add(
        filename,
        line,
        "DATA-001",
        SEV_MEDIUM,
        "Une ligne issue de SELECT * semble être renvoyée par une route HTTP ; vérifier qu'aucun champ privé (mot de passe, jeton ou donnée personnelle) n'est exposé.",
        "Remplacer SELECT * par une liste explicite de colonnes publiques, construire une réponse avec schéma/DTO autorisé et appliquer les contrôles d'accès attendus.",
    )


def _scan_route(node: ast.FunctionDef | ast.AsyncFunctionDef, filename: str, result) -> None:
    sql_constants: dict[str, str] = {}
    full_row_cursors: set[str] = set()
    sensitive_row_names: set[str] = set()
    reported_lines: set[int] = set()
    for statement in node.body:
        _track_row_assignment(
            statement, sql_constants, sensitive_row_names, full_row_cursors
        )
        _track_select_star_cursor(statement, sql_constants, full_row_cursors)
        _report_whole_row_return(
            statement, sensitive_row_names, filename, result, reported_lines
        )

def scan_sensitive_response_exposure(tree: ast.Module, filename: str, result) -> None:
    """Repère les retours de lignes SELECT * dans des routes HTTP simples."""
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_http_route(node):
            _scan_route(node, filename, result)
