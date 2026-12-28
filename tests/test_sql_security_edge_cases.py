from __future__ import annotations

from pathlib import Path

import cedjscan.sql_security as sql_security
from cedjscan.result_models import ScanResult


def _statement(sql: str, line: int = 1) -> sql_security._Statement:
    return sql_security._Statement(Path("migration.sql"), line, sql)


def test_sql_lexer_handles_nested_comments_escaped_quotes_dollar_tags_and_tail():
    source = """-- header
/* outer
   /* nested */ inner
*/
CREATE TABLE public.t (
  value text DEFAULT 'a;''b',
  "col""name" text
);
SELECT 'literal;CREATE POLICY fake ON public.t USING (true)';
DO $body$ BEGIN PERFORM ';'; END; $body$;
-- trailing comment
CREATE TABLE public.last (id int)
"""
    statements = sql_security._iter_statements(Path("migration.sql"), source)
    assert [item.line for item in statements] == [5, 9, 10, 12]
    assert len(statements) == 4
    assert "CREATE POLICY" in statements[1].sql
    assert "CREATE POLICY" not in sql_security._without_literal_bodies(statements[1].sql)


def test_sql_literal_blanker_preserves_lines_and_removes_single_and_dollar_strings():
    source = "GRANT SELECT ON public.items TO anon;\nSELECT 'GRANT ALL';\nDO $tag$ GRANT ALL; $tag$;"
    blanked = sql_security._without_literal_bodies(source)
    assert "GRANT SELECT ON public.items TO anon" in blanked
    assert "GRANT ALL" not in blanked
    assert blanked.count("\n") == source.count("\n")


def test_function_options_handles_absent_and_unterminated_dollar_body():
    plain = "CREATE FUNCTION public.f() RETURNS void SECURITY DEFINER"
    unterminated = "CREATE FUNCTION public.f() AS $body$ SELECT 1"
    assert sql_security._function_options(plain) == plain
    assert sql_security._function_options(unterminated) == unterminated


def test_function_parser_handles_alter_path_and_quoted_function_names():
    statements = [
        _statement(
            "CREATE FUNCTION public.needs_path() RETURNS void LANGUAGE sql "
            "SECURITY DEFINER AS $$ SELECT 1 $$;",
            2,
        ),
        _statement(
            'ALTER FUNCTION public.needs_path() SET search_path = "";',
            8,
        ),
        _statement(
            'CREATE FUNCTION "public"."safe_rpc"() RETURNS void LANGUAGE sql '
            'SECURITY DEFINER SET search_path = "" AS $$ SELECT 1 $$;',
            12,
        ),
        _statement(
            "CREATE FUNCTION private.private_rpc() RETURNS void LANGUAGE sql "
            "SECURITY DEFINER SET search_path = '' AS $$ SELECT 1 $$;",
            20,
        ),
    ]
    functions, altered = sql_security._parse_functions(statements)
    assert altered == {"public.needs_path"}
    assert functions[0].name == "public.needs_path"
    assert not functions[0].has_search_path
    assert functions[1].has_search_path
    assert functions[2].name == "private.private_rpc"
    assert functions[2].has_search_path


def test_grant_parser_handles_plain_tables_multiple_targets_and_all_functions():
    statements = [
        _statement("GRANT SELECT ON public.first_table, public.second_table TO anon;"),
        _statement("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO PUBLIC;"),
        _statement("GRANT INSERT ON public.write_table TO anon WITH GRANT OPTION;"),
        _statement(
            "ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public "
            "GRANT EXECUTE ON FUNCTIONS TO anon;"
        ),
    ]
    grants = sql_security._parse_grants(statements)
    targets = {(grant.target, grant.target_kind) for grant in grants}
    assert ("public.first_table", "table") in targets
    assert ("public.second_table", "table") in targets
    assert ("all functions in schema public", "function") in targets
    assert ("public.write_table", "table") in targets
    assert any(grant.target == "all functions in schema public" for grant in grants)
    assert sql_security._parse_roles("anon, authenticated WITH GRANT OPTION") == {
        "anon", "authenticated"
    }


def test_target_splitter_keeps_function_signature_commas_and_quoted_commas():
    targets = sql_security._split_targets(
        'public.rpc(uuid, text), public."table,with,commas"'
    )
    assert targets == ["public.rpc(uuid, text)", 'public."table,with,commas"']


def test_table_parser_supports_if_not_exists_only_and_private_scope():
    statements = [
        _statement("CREATE TABLE IF NOT EXISTS public.items (id int);", 1),
        _statement("ALTER TABLE ONLY public.items ENABLE ROW LEVEL SECURITY;", 8),
        _statement("CREATE TABLE private.internal (id int);", 10),
    ]
    tables, rls = sql_security._parse_tables_and_rls(statements)
    assert set(tables) == {"public.items"}
    assert rls == {"public.items"}


def test_schema_wide_function_grant_exposes_only_public_security_definer_functions():
    grants = [
        sql_security._Grant(
            Path("grants.sql"), 3, "all functions in schema public",
            frozenset({"EXECUTE"}), frozenset({"anon"}), "function"
        )
    ]
    functions = [
        sql_security._Function(Path("functions.sql"), 1, "public.rpc_a", True, True),
        sql_security._Function(Path("functions.sql"), 2, "private.rpc_b", True, True),
        sql_security._Function(Path("functions.sql"), 3, "public.rpc_c", False, True),
    ]
    result = ScanResult()
    sql_security._scan_grants(grants, {}, set(), functions, result)
    assert [(item.rule, item.line) for item in result.findings] == [("DB-005", 3)]


def test_rls_enabled_table_with_write_grant_but_no_open_policy_is_not_flagged():
    grants = [
        sql_security._Grant(
            Path("grants.sql"), 4, "public.items",
            frozenset({"INSERT", "UPDATE"}), frozenset({"anon"}), "table"
        )
    ]
    tables = {
        "public.items": sql_security._Table(Path("schema.sql"), 1, "public.items")
    }
    result = ScanResult()
    sql_security._scan_grants(grants, tables, {"public.items"}, [], result)
    assert not result.findings


def test_ungranted_public_table_and_private_function_are_not_exposed():
    result = ScanResult()
    sql_security._scan_grants(
        [],
        {"public.internal": sql_security._Table(Path("schema.sql"), 1, "public.internal")},
        set(),
        [sql_security._Function(Path("functions.sql"), 1, "private.internal", True, False)],
        result,
    )
    assert not result.findings


def test_sql_statement_with_literal_keywords_is_not_interpreted_as_policy_or_grant(tmp_path):
    target = tmp_path / "literal.sql"
    target.write_text(
        "CREATE TABLE public.notes (id int);\n"
        "SELECT 'GRANT ALL ON public.notes TO anon';\n"
        "SELECT 'CREATE POLICY open ON public.notes USING (true)';\n",
        encoding="utf-8",
    )
    result = ScanResult()
    sql_security.scan_sql_files([target], result)
    assert not [item for item in result.findings if item.rule in {"DB-001", "DB-002", "DB-003", "DB-004", "DB-005"}]


def test_sql_lexer_unterminated_comment_and_string_do_not_crash():
    statements = sql_security._iter_statements(
        Path("broken.sql"),
        "CREATE TABLE public.good (id int); /* unterminated\n"
        "SELECT 'unfinished",
    )
    assert len(statements) == 1


def test_sql_parser_recursion_failure_becomes_parse_finding(tmp_path, monkeypatch):
    target = tmp_path / "complex.sql"
    target.write_text("CREATE TABLE public.example (id int);", encoding="utf-8")

    def fail(_path, _source):
        raise MemoryError("synthetic pathological input")

    monkeypatch.setattr(sql_security, "_iter_statements", fail)
    result = ScanResult()
    sql_security.scan_sql_files([target], result)
    assert any(item.rule == "PARSE-001" for item in result.findings)
