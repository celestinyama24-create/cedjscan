from __future__ import annotations

import time
from pathlib import Path

from cedjscan.scanner import scan_directory


FIXTURES = Path(__file__).parent / "fixtures" / "sql_security"
DB_RULES = {"DB-001", "DB-002", "DB-003", "DB-004", "DB-005"}


def _rules(filename: str) -> set[str]:
    return {
        finding.rule
        for finding in scan_directory(FIXTURES / filename).findings
        if finding.rule in DB_RULES
    }


def test_eight_labelled_vulnerable_sql_cases_are_detected():
    expected = {
        "vulnerable_01_no_rls_select.sql": {"DB-001"},
        "vulnerable_02_no_rls_all.sql": {"DB-001", "DB-004"},
        "vulnerable_03_policy_using_true.sql": {"DB-002"},
        "vulnerable_04_policy_check_true.sql": {"DB-002"},
        "vulnerable_05_definer_no_path.sql": {"DB-003"},
        "vulnerable_06_definer_exposed.sql": {"DB-003", "DB-005"},
        "vulnerable_07_open_write_policy.sql": {"DB-002", "DB-004"},
        "vulnerable_08_no_rls_write.sql": {"DB-001", "DB-004"},
    }
    for filename, rules in expected.items():
        assert rules <= _rules(filename), filename


def test_eight_labelled_safe_sql_cases_have_no_database_findings():
    for index in range(1, 9):
        filename = f"safe_{index:02d}_"
        matches = list(FIXTURES.glob(filename + "*.sql"))
        assert len(matches) == 1
        assert not _rules(matches[0].name), matches[0].name


def test_cross_file_rls_and_search_path_are_resolved(tmp_path):
    (tmp_path / "01_create.sql").write_text(
        "CREATE TABLE public.accounts (id uuid primary key);\n"
        "CREATE FUNCTION public.safe_rpc() RETURNS void LANGUAGE sql "
        "SECURITY DEFINER AS $$ SELECT 1 $$;\n",
        encoding="utf-8",
    )
    (tmp_path / "02_hardening.sql").write_text(
        "ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;\n"
        "ALTER FUNCTION public.safe_rpc() SET search_path = '';\n"
        "GRANT SELECT ON public.accounts TO anon;\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path)
    assert not [item for item in result.findings if item.rule in DB_RULES]


def test_schema_wide_and_default_privileges_are_applied_to_public_tables(tmp_path):
    target = tmp_path / "grants.sql"
    target.write_text(
        "CREATE TABLE public.open_a (id int);\n"
        "CREATE TABLE public.open_b (id int);\n"
        "GRANT SELECT ON ALL TABLES IN SCHEMA public TO anon;\n",
        encoding="utf-8",
    )
    rules = {item.rule for item in scan_directory(target).findings}
    assert "DB-001" in rules

    target.write_text(
        "CREATE TABLE public.future_open (id int);\n"
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
        "GRANT SELECT ON TABLES TO anon;\n",
        encoding="utf-8",
    )
    assert "DB-001" in {item.rule for item in scan_directory(target).findings}


def test_function_grant_with_comma_separated_signature_is_parsed(tmp_path):
    target = tmp_path / "functions.sql"
    target.write_text(
        "CREATE FUNCTION public.exposed_rpc(user_id uuid, role_name text) "
        "RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = '' "
        "AS $$ SELECT 1 $$;\n"
        "GRANT EXECUTE ON FUNCTION public.exposed_rpc(uuid, text) TO anon;\n",
        encoding="utf-8",
    )
    findings = scan_directory(target).findings
    assert any(item.rule == "DB-005" for item in findings)


def test_restrictive_policy_true_and_sql_comments_are_not_reported(tmp_path):
    target = tmp_path / "safe.sql"
    target.write_text(
        "-- CREATE POLICY fake ON public.fake USING (true);\n"
        "CREATE TABLE public.metrics (id int);\n"
        "ALTER TABLE public.metrics ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY metrics_restrict ON public.metrics AS RESTRICTIVE "
        "FOR SELECT TO anon USING (true);\n"
        "SELECT 'CREATE POLICY fake ON public.metrics USING (true)';\n",
        encoding="utf-8",
    )
    assert not [item for item in scan_directory(target).findings if item.rule == "DB-002"]


def test_policy_using_true_without_role_defaults_to_public(tmp_path):
    target = tmp_path / "policy.sql"
    target.write_text(
        "CREATE TABLE public.notes (id int);\n"
        "ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY open_notes ON public.notes USING (true);\n",
        encoding="utf-8",
    )
    assert "DB-002" in {item.rule for item in scan_directory(target).findings}


def test_sql_migration_scanning_is_deterministic_and_handles_83_files(tmp_path):
    for index in range(83):
        (tmp_path / f"migration_{index:03d}.sql").write_text(
            f"CREATE TABLE public.table_{index} (id uuid primary key);\\n",
            encoding="utf-8",
        )
    started = time.perf_counter()
    first = scan_directory(tmp_path)
    elapsed = time.perf_counter() - started
    second = scan_directory(tmp_path)
    assert elapsed < 10.0
    assert first.to_dict() == second.to_dict()


def test_sql_file_unreadable_becomes_parse_finding(tmp_path, monkeypatch):
    target = tmp_path / "unreadable.sql"
    target.write_text("CREATE TABLE public.example (id int);", encoding="utf-8")
    original = Path.read_text

    def unreadable(path, *args, **kwargs):
        if path == target:
            raise OSError("permission denied")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", unreadable)
    findings = scan_directory(target).findings
    assert any(item.rule == "PARSE-001" for item in findings)
