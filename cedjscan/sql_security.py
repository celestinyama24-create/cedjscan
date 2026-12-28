"""Conservative PostgreSQL/Supabase migration checks."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .result_models import ScanResult
from .rule_constants import SEV_HIGH, SEV_MEDIUM


@dataclass(frozen=True)
class _Statement:
    path: Path
    line: int
    sql: str


@dataclass(frozen=True)
class _Table:
    path: Path
    line: int
    name: str


@dataclass(frozen=True)
class _Function:
    path: Path
    line: int
    name: str
    security_definer: bool
    has_search_path: bool


@dataclass(frozen=True)
class _Grant:
    path: Path
    line: int
    target: str
    privileges: frozenset[str]
    roles: frozenset[str]
    target_kind: str


_IDENTIFIER = r'(?:"[^"]+"|[a-zA-Z_][a-zA-Z0-9_$]*)'
_QUALIFIED = rf'(?:(?P<schema>{_IDENTIFIER})\s*\.\s*)?(?P<name>{_IDENTIFIER})'


def _normalize_identifier(value: str) -> str:
    return value.strip().strip('"').lower()


def _iter_statements(path: Path, source: str) -> list[_Statement]:
    """Split SQL at semicolons outside strings, comments and dollar bodies."""
    statements: list[_Statement] = []
    buffer: list[str] = []
    index = 0
    line = 1
    start_line = 1
    statement_started = False
    single = False
    double = False
    line_comment = False
    block_depth = 0
    dollar_tag: str | None = None

    while index < len(source):
        char = source[index]
        next_two = source[index:index + 2]

        if line_comment:
            if char == "\n":
                buffer.append("\n")
                line += 1
                line_comment = False
            index += 1
            continue

        if block_depth:
            if next_two == "/*":
                block_depth += 1
                index += 2
                continue
            if next_two == "*/":
                block_depth -= 1
                index += 2
                continue
            if char == "\n":
                buffer.append("\n")
                line += 1
            index += 1
            continue

        if dollar_tag is not None:
            if source.startswith(dollar_tag, index):
                buffer.append(dollar_tag)
                index += len(dollar_tag)
                dollar_tag = None
                continue
            buffer.append(char)
            if char == "\n":
                line += 1
            index += 1
            continue

        if single:
            buffer.append(char)
            if char == "'" and index + 1 < len(source) and source[index + 1] == "'":
                buffer.append(source[index + 1])
                index += 2
                continue
            if char == "'":
                single = False
            elif char == "\\" and index + 1 < len(source):
                buffer.append(source[index + 1])
                index += 2
                continue
            if char == "\n":
                line += 1
            index += 1
            continue

        if double:
            buffer.append(char)
            if char == '"' and index + 1 < len(source) and source[index + 1] == '"':
                buffer.append(source[index + 1])
                index += 2
                continue
            if char == '"':
                double = False
            if char == "\n":
                line += 1
            index += 1
            continue

        if next_two == "--":
            line_comment = True
            index += 2
            continue
        if next_two == "/*":
            block_depth = 1
            index += 2
            continue
        if char == "'":
            if not statement_started:
                start_line = line
                statement_started = True
            single = True
            buffer.append(char)
            index += 1
            continue
        if char == '"':
            if not statement_started:
                start_line = line
                statement_started = True
            double = True
            buffer.append(char)
            index += 1
            continue
        if char == "$":
            match = re.match(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$", source[index:])
            if match:
                if not statement_started:
                    start_line = line
                    statement_started = True
                dollar_tag = match.group(0)
                buffer.append(dollar_tag)
                index += len(dollar_tag)
                continue
        if char == ";":
            sql = "".join(buffer).strip()
            if sql:
                statements.append(_Statement(path, start_line, sql))
            buffer = []
            statement_started = False
            index += 1
            continue

        if not statement_started and not char.isspace():
            start_line = line
            statement_started = True
        buffer.append(char)
        if char == "\n":
            line += 1
        index += 1

    tail = "".join(buffer).strip()
    if tail:
        statements.append(_Statement(path, start_line, tail))
    return statements


def _line_in_statement(statement: _Statement, match: re.Match[str]) -> int:
    return statement.line + statement.sql[:match.start()].count("\n")


def _without_literal_bodies(sql: str) -> str:
    """Blank SQL string and dollar-quoted bodies while preserving offsets and lines."""
    output: list[str] = []
    index = 0
    single = False
    dollar_tag: str | None = None
    while index < len(sql):
        if dollar_tag is not None:
            if sql.startswith(dollar_tag, index):
                output.extend(" " for _ in dollar_tag)
                index += len(dollar_tag)
                dollar_tag = None
                continue
            char = sql[index]
            output.append("\n" if char == "\n" else " ")
            index += 1
            continue
        char = sql[index]
        if single:
            if char == "'" and index + 1 < len(sql) and sql[index + 1] == "'":
                output.extend((" ", " "))
                index += 2
                continue
            output.append("\n" if char == "\n" else " ")
            if char == "'":
                single = False
            elif char == "\\" and index + 1 < len(sql):
                output.append("\n" if sql[index + 1] == "\n" else " ")
                index += 2
                continue
            index += 1
            continue
        if char == "'":
            single = True
            output.append(" ")
            index += 1
            continue
        if char == "$":
            match = re.match(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$", sql[index:])
            if match:
                dollar_tag = match.group(0)
                output.extend(" " for _ in dollar_tag)
                index += len(dollar_tag)
                continue
        output.append(char)
        index += 1
    return "".join(output)


def _function_options(sql: str) -> str:
    """Remove a dollar-quoted function body before inspecting function options."""
    opening = re.search(r"\bAS\s+(\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$)", sql, re.IGNORECASE)
    if opening is None:
        return sql
    tag = opening.group(1)
    closing = sql.find(tag, opening.end())
    if closing < 0:
        return sql
    return sql[:opening.start()] + " " + sql[closing + len(tag):]


def _parse_functions(statements: list[_Statement]) -> tuple[list[_Function], set[str]]:
    functions: list[_Function] = []
    altered_search_path: set[str] = set()
    create_pattern = re.compile(
        rf"\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+{_QUALIFIED}\s*\(",
        re.IGNORECASE,
    )
    alter_pattern = re.compile(
        rf"\bALTER\s+FUNCTION\s+{_QUALIFIED}\s*\([\s\S]*?\)\s+SET\s+search_path\b",
        re.IGNORECASE,
    )
    for statement in statements:
        analysis_sql = _without_literal_bodies(_function_options(statement.sql))
        alter = alter_pattern.search(analysis_sql)
        if alter:
            schema = _normalize_identifier(alter.group("schema") or "public")
            name = _normalize_identifier(alter.group("name"))
            altered_search_path.add(f"{schema}.{name}")
            continue

        match = create_pattern.search(analysis_sql)
        if match is None:
            continue
        schema = _normalize_identifier(match.group("schema") or "public")
        name = _normalize_identifier(match.group("name"))
        options = analysis_sql
        functions.append(
            _Function(
                statement.path,
                _line_in_statement(statement, match),
                f"{schema}.{name}",
                bool(re.search(r"\bSECURITY\s+DEFINER\b", options, re.IGNORECASE)),
                bool(re.search(r"\bSET\s+search_path\b", options, re.IGNORECASE)),
            )
        )
    return functions, altered_search_path


def _split_targets(value: str) -> list[str]:
    targets: list[str] = []
    buffer: list[str] = []
    depth = 0
    quoted = False
    index = 0
    while index < len(value):
        char = value[index]
        if char == '"' and (index == 0 or value[index - 1] != "\\"):
            quoted = not quoted
        elif not quoted and char == "(":
            depth += 1
        elif not quoted and char == ")":
            depth = max(0, depth - 1)
        if char == "," and depth == 0 and not quoted:
            targets.append("".join(buffer).strip())
            buffer = []
        else:
            buffer.append(char)
        index += 1
    tail = "".join(buffer).strip()
    if tail:
        targets.append(tail)
    return targets


def _parse_grants(statements: list[_Statement]) -> list[_Grant]:
    grants: list[_Grant] = []
    kinded_pattern = re.compile(
        r"\bGRANT\s+(?P<privileges>[\s\S]+?)\s+ON\s+"
        r"(?P<kind>ALL\s+TABLES|ALL\s+FUNCTIONS|TABLE|FUNCTION)\s+"
        r"(?P<target>[\s\S]+?)\s+TO\s+(?P<roles>[\s\S]+)$",
        re.IGNORECASE,
    )
    plain_pattern = re.compile(
        r"\bGRANT\s+(?P<privileges>[\s\S]+?)\s+ON\s+"
        r"(?P<target>[\s\S]+?)\s+TO\s+(?P<roles>[\s\S]+)$",
        re.IGNORECASE,
    )
    default_pattern = re.compile(
        r"\bALTER\s+DEFAULT\s+PRIVILEGES\s+(?:FOR\s+ROLE\s+[\w\"]+\s+)?"
        r"IN\s+SCHEMA\s+(?P<schema>[\w\"]+)[\s\S]*?\bGRANT\s+"
        r"(?P<privileges>[\s\S]+?)\s+ON\s+(?P<kind>TABLES|FUNCTIONS)\s+"
        r"TO\s+(?P<roles>[\s\S]+)$",
        re.IGNORECASE,
    )
    for statement in statements:
        sql = _without_literal_bodies(statement.sql).strip()
        default = default_pattern.search(sql)
        if default:
            schema = _normalize_identifier(default.group("schema"))
            kind = default.group("kind").upper()
            grants.append(
                _Grant(
                    statement.path,
                    statement.line,
                    f"all {kind.lower()} in schema {schema}",
                    _parse_privileges(default.group("privileges")),
                    _parse_roles(default.group("roles")),
                    "table" if kind == "TABLES" else "function",
                )
            )
            continue

        match = kinded_pattern.search(sql)
        kind = "TABLE"
        if match is not None:
            kind = re.sub(r"\s+", " ", match.group("kind")).upper()
        else:
            match = plain_pattern.search(sql)
        if match is None:
            continue
        target_kind = "function" if "FUNCTION" in kind else "table"
        for target in _split_targets(match.group("target")):
            if kind.startswith("ALL "):
                normalized_target = f"{kind.lower()} {' '.join(target.lower().split())}"
            elif target_kind == "function":
                qualified = re.match(rf"({_QUALIFIED})\s*\(", target, re.IGNORECASE)
                if qualified is None:
                    continue
                name_match = re.match(_QUALIFIED, target, re.IGNORECASE)
                if name_match is None:
                    continue
                schema = _normalize_identifier(name_match.group("schema") or "public")
                name = _normalize_identifier(name_match.group("name"))
                normalized_target = f"{schema}.{name}"
            else:
                qualified = re.match(_QUALIFIED, target, re.IGNORECASE)
                if qualified is None:
                    continue
                schema = _normalize_identifier(qualified.group("schema") or "public")
                name = _normalize_identifier(qualified.group("name"))
                normalized_target = f"{schema}.{name}"
            grants.append(
                _Grant(
                    statement.path,
                    statement.line,
                    normalized_target,
                    _parse_privileges(match.group("privileges")),
                    _parse_roles(match.group("roles")),
                    target_kind,
                )
            )
    return grants


def _parse_privileges(value: str) -> frozenset[str]:
    return frozenset(
        re.sub(r"\s+", " ", item.strip().upper())
        for item in value.split(",")
        if item.strip()
    )


def _parse_roles(value: str) -> frozenset[str]:
    cleaned = re.sub(r"\s+WITH\s+GRANT\s+OPTION\s*$", "", value, flags=re.IGNORECASE)
    return frozenset(
        _normalize_identifier(item.split()[0])
        for item in cleaned.split(",")
        if item.strip()
    )


def _parse_tables_and_rls(
    statements: list[_Statement],
) -> tuple[dict[str, _Table], set[str]]:
    tables: dict[str, _Table] = {}
    rls_enabled: set[str] = set()
    create_pattern = re.compile(
        rf"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{_QUALIFIED}",
        re.IGNORECASE,
    )
    rls_pattern = re.compile(
        rf"\bALTER\s+TABLE\s+(?:ONLY\s+)?{_QUALIFIED}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b",
        re.IGNORECASE,
    )
    for statement in statements:
        analysis_sql = _without_literal_bodies(statement.sql)
        match = create_pattern.search(analysis_sql)
        if match:
            schema = _normalize_identifier(match.group("schema") or "public")
            name = _normalize_identifier(match.group("name"))
            if schema == "public":
                tables.setdefault(
                    f"{schema}.{name}",
                    _Table(statement.path, _line_in_statement(statement, match), f"{schema}.{name}"),
                )
        for rls_match in rls_pattern.finditer(analysis_sql):
            schema = _normalize_identifier(rls_match.group("schema") or "public")
            name = _normalize_identifier(rls_match.group("name"))
            rls_enabled.add(f"{schema}.{name}")
    return tables, rls_enabled


def _policy_findings(statements: list[_Statement], result: ScanResult) -> None:
    policy_pattern = re.compile(
        rf"\bCREATE\s+POLICY\s+(?P<policy>{_IDENTIFIER})\s+ON\s+"
        rf"(?P<schema>{_IDENTIFIER})\s*\.\s*(?P<table>{_IDENTIFIER})",
        re.IGNORECASE,
    )
    open_predicate = re.compile(
        r"\b(?:USING|WITH\s+CHECK)\s*\(\s*\(*\s*TRUE\s*\)*\s*\)",
        re.IGNORECASE,
    )
    for statement in statements:
        analysis_sql = _without_literal_bodies(statement.sql)
        match = policy_pattern.search(analysis_sql)
        if match is None or not open_predicate.search(analysis_sql):
            continue
        options = analysis_sql[match.end():]
        role_match = re.search(
            r"\bTO\s+([\s\S]+?)(?=\bUSING\b|\bWITH\s+CHECK\b|$)",
            options,
            re.IGNORECASE,
        )
        roles = _parse_roles(role_match.group(1)) if role_match else frozenset({"public"})
        if not roles.intersection({"anon", "public"}):
            continue
        table = (
            f"{_normalize_identifier(match.group('schema'))}."
            f"{_normalize_identifier(match.group('table'))}"
        )
        if _has_restrictive_policy(analysis_sql):
            continue
        result.add(
            str(statement.path),
            _line_in_statement(statement, match),
            "DB-002",
            SEV_HIGH,
            f"La politique RLS sur {table} utilise une condition toujours vraie pour {', '.join(sorted(roles))}.",
            "Remplacer TRUE par une condition d'autorisation liée à auth.uid(), au propriétaire ou à l'appartenance ; limiter les rôles et vérifier USING ainsi que WITH CHECK.",
        )


def _has_restrictive_policy(sql: str) -> bool:
    normalized = re.sub(r"\s+", " ", sql).upper()
    return " AS RESTRICTIVE " in f" {normalized} "


def _scan_grants(
    grants: list[_Grant],
    tables: dict[str, _Table],
    rls_enabled: set[str],
    functions: list[_Function],
    result: ScanResult,
) -> None:
    anon_roles = {"anon", "public"}
    write_privileges = {
        "ALL", "ALL PRIVILEGES", "INSERT", "UPDATE", "DELETE",
        "TRUNCATE", "REFERENCES", "TRIGGER",
    }
    table_grants: dict[str, list[_Grant]] = {}
    function_grants: dict[str, list[_Grant]] = {}
    all_public_tables: list[_Grant] = []
    all_public_functions: list[_Grant] = []

    for grant in grants:
        if not grant.roles.intersection(anon_roles):
            continue
        if grant.target_kind == "table":
            if grant.target == "all tables in schema public":
                all_public_tables.append(grant)
            elif grant.target.startswith("public."):
                table_grants.setdefault(grant.target, []).append(grant)
        else:
            if grant.target == "all functions in schema public":
                all_public_functions.append(grant)
            elif grant.target.startswith("public."):
                function_grants.setdefault(grant.target, []).append(grant)

    for table_name, table in tables.items():
        matching = table_grants.get(table_name, []) + all_public_tables
        if not matching:
            continue
        if table_name not in rls_enabled:
            grant = matching[0]
            result.add(
                str(table.path),
                table.line,
                "DB-001",
                SEV_HIGH,
                f"La table {table_name} est créée sans RLS alors qu'un droit explicite anon/public est accordé.",
                "Activer ROW LEVEL SECURITY, créer des politiques minimales liées à l'utilisateur et revoir les privilèges accordés à anon/public.",
            )
        for grant in matching:
            if grant.privileges.intersection(write_privileges):
                if table_name not in rls_enabled or _table_has_open_policy(table_name, result):
                    result.add(
                        str(grant.path),
                        grant.line,
                        "DB-004",
                        SEV_HIGH,
                        f"Des privilèges d'écriture larges sont accordés à anon/public sur {table_name}.",
                        "Retirer les privilèges d'écriture publics ; réserver les opérations nécessaires à authenticated/service_role et les encadrer par RLS.",
                    )
                    break

    for function in functions:
        if not function.security_definer or not function.name.startswith("public."):
            continue
        matching = function_grants.get(function.name, []) + all_public_functions
        if matching:
            grant = matching[0]
            result.add(
                str(grant.path),
                grant.line,
                "DB-005",
                SEV_MEDIUM,
                f"La fonction SECURITY DEFINER {function.name} est explicitement exécutable par anon/public.",
                "Révoquer EXECUTE à PUBLIC/anon si l'exposition n'est pas nécessaire ; sinon vérifier les contrôles d'accès internes, les paramètres et le search_path.",
            )


def _table_has_open_policy(table_name: str, result: ScanResult) -> bool:
    return any(
        finding.rule == "DB-002" and table_name in finding.message
        for finding in result.findings
    )


def scan_sql_files(paths: list[Path], result: ScanResult) -> None:
    """Analyze a set of SQL migrations together to resolve cross-file state."""
    statements: list[_Statement] = []
    for path in sorted(paths):
        try:
            source = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError):
            result.add(
                str(path), 0, "PARSE-001", "Info",
                "Fichier SQL inaccessible ou illisible ; son contenu n'a pas pu être contrôlé.",
                "Vérifier les droits et l'encodage UTF-8, puis relancer l'analyse.",
            )
            continue
        try:
            statements.extend(_iter_statements(path, source))
        except (RecursionError, MemoryError):
            result.add(
                str(path), 0, "PARSE-001", "Info",
                "Fichier SQL trop complexe pour être analysé en toute sécurité.",
                "Réduire les constructions pathologiques et relancer l'analyse.",
            )

    tables, rls_enabled = _parse_tables_and_rls(statements)
    functions, altered_search_path = _parse_functions(statements)
    grants = _parse_grants(statements)

    for function in functions:
        if (
            function.security_definer
            and not function.has_search_path
            and function.name not in altered_search_path
        ):
            result.add(
                str(function.path),
                function.line,
                "DB-003",
                SEV_HIGH,
                f"La fonction SECURITY DEFINER {function.name} ne fixe pas son search_path.",
                "Définir un search_path minimal et non contrôlé (par exemple SET search_path = '') puis qualifier explicitement les objets utilisés.",
            )

    _policy_findings(statements, result)
    _scan_grants(grants, tables, rls_enabled, functions, result)
