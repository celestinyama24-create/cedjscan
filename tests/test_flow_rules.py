"""Contract tests for the YAML-driven security flow catalogue."""
from __future__ import annotations

import ast
import copy
from importlib.resources import files

import pytest
import yaml

from cedjscan.flow_rules import FLOW_RULES, parse_flow_rules
from cedjscan.result_models import ScanResult
from cedjscan.scanner import _Visitor, scan_directory


def test_yaml_catalogue_covers_four_frameworks_and_three_rule_families():
    assert set(FLOW_RULES.request_fields_by_framework) == {
        "django", "flask", "fastapi", "aiohttp"
    }
    assert FLOW_RULES.all_request_fields == frozenset({
        "args", "form", "values", "GET", "POST", "FILES", "json",
        "body", "data", "headers", "COOKIES", "query", "query_params",
        "params", "match_info",
    })
    assert FLOW_RULES.sql_sinks == frozenset({
        "execute", "executemany", "executescript", "exec_driver_sql",
        "raw", "extra", "query_db", "execute_query", "run_query",
    })
    assert FLOW_RULES.http_methods_for("requests")["request"] == 1
    assert FLOW_RULES.http_methods_for("aiohttp")["get"] == 0
    assert ("aiohttp", "ClientSession") in FLOW_RULES.http_client_factories
    assert ("html", "escape") in FLOW_RULES.html_escapers
    assert ("django.utils.html", "format_html") in FLOW_RULES.html_formatters


@pytest.mark.parametrize(
    ("framework", "field"),
    [
        ("django", "GET"),
        ("flask", "args"),
        ("fastapi", "query_params"),
        ("aiohttp", "query"),
    ],
)
def test_framework_request_sources_remain_tainted(framework, field):
    visitor = _Visitor("sample.py", ScanResult())
    visitor.imported_names = {"request": f"{framework}.request"}
    expression = ast.parse(f"request.{field}.get('value')", mode="eval").body
    assert field in FLOW_RULES.request_fields_by_framework[framework]
    assert visitor._contains_request_path(expression)


def test_sql_sink_catalogue_drives_legacy_public_constant():
    from cedjscan.scanner import SQL_SINKS

    assert SQL_SINKS == set(FLOW_RULES.sql_sinks)


def test_http_sink_argument_positions_cover_legacy_apis():
    assert FLOW_RULES.http_methods_for("requests")["request"] == 1
    assert FLOW_RULES.http_methods_for("urllib3")["urlopen"] == 1
    assert FLOW_RULES.http_methods_for("http.client")["HTTPSConnection"] == 0
    assert FLOW_RULES.http_methods_for("socket")["create_connection"] == 0
    assert FLOW_RULES.http_sink_keywords == frozenset({"url", "uri", "host"})


def test_html_sanitizers_are_resolved_from_the_catalogue():
    visitor = _Visitor("sample.py", ScanResult())
    visitor.imported_names = {"escape": "html.escape"}
    escaped = ast.parse("escape(value)", mode="eval").body
    assert visitor._is_html_escaped(escaped)
    formatter = ast.parse("format_html('<p>{}</p>', value)", mode="eval").body
    visitor.imported_names = {"format_html": "django.utils.html.format_html"}
    assert visitor._is_html_escaped(formatter)
    dynamic_formatter = ast.parse("format_html(template, value)", mode="eval").body
    assert not visitor._is_html_escaped(dynamic_formatter)


def test_catalogue_rejects_missing_frameworks_and_invalid_sink_positions():
    with pytest.raises(ValueError, match="frameworks"):
        parse_flow_rules({"version": 1, "frameworks": {}})



@pytest.mark.parametrize(
    ("source", "framework"),
    [
        (
            "import requests\\ndef view(request):\\n    return requests.get(request.GET.get('url'))\\n",
            "django",
        ),
        (
            "from flask import request\\nimport requests\\ndef view():\\n    return requests.get(request.args.get('url'))\\n",
            "flask",
        ),
        (
            "import httpx\\nasync def endpoint(request):\\n    return await httpx.get(request.query_params.get('url'))\\n",
            "fastapi",
        ),
        (
            "import aiohttp\\nasync def handler(request):\\n    return await aiohttp.ClientSession().get(request.query.get('url'))\\n",
            "aiohttp",
        ),
    ],
)
def test_yaml_framework_sources_keep_ssrf_detection(tmp_path, source, framework):
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    result = scan_directory(tmp_path, use_cache=False, workers=1)
    assert "SSRF-001" in {finding.rule for finding in result.findings}, framework


def test_catalogue_rejects_invalid_http_argument_positions():
    source = files("cedjscan").joinpath("rules/flow_rules.yaml").read_text(encoding="utf-8")
    raw = yaml.safe_load(source)
    raw["ssrf"]["sinks"]["requests"]["get"] = -1
    with pytest.raises(ValueError, match="arguments HTTP invalides"):
        parse_flow_rules(raw)


def test_catalogue_is_packaged_as_a_runtime_resource():
    assert files("cedjscan").joinpath("rules/flow_rules.yaml").is_file()
