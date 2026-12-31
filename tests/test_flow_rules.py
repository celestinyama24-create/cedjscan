"""Tests for the framework-aware YAML security flow catalogue."""
from __future__ import annotations

import ast
import copy
from importlib.resources import files

import pytest
import yaml

from cedjscan.flow_rules import FLOW_RULES, parse_flow_rules
from cedjscan.result_models import ScanResult
from cedjscan.scanner import _Visitor, scan_directory


def test_catalogue_covers_four_frameworks_and_three_rule_families():
    assert set(FLOW_RULES.request_fields_by_framework) == {"django", "flask", "fastapi", "aiohttp"}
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
    assert FLOW_RULES.http_methods_for("urllib3")["urlopen"] == 1
    assert FLOW_RULES.http_sink_keywords == frozenset({"url", "uri", "host"})
    assert ("aiohttp", "ClientSession") in FLOW_RULES.http_client_factories
    assert ("html", "escape") in FLOW_RULES.html_escapers
    assert ("django.utils.html", "format_html") in FLOW_RULES.html_formatters


@pytest.mark.parametrize(
    ("source", "framework"),
    [
        ("import requests\\ndef view(request):\\n    return requests.get(request.GET.get('url'))\\n", "django"),
        ("from flask import request\\nimport requests\\ndef view():\\n    return requests.get(request.args.get('url'))\\n", "flask"),
        ("import httpx\\nasync def endpoint(request):\\n    return await httpx.get(request.query_params.get('url'))\\n", "fastapi"),
        ("import aiohttp\\nasync def handler(request):\\n    return await aiohttp.ClientSession().get(request.query.get('url'))\\n", "aiohttp"),
    ],
)
def test_yaml_sources_and_http_sinks_preserve_ssrf_findings(tmp_path, source, framework):
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    result = scan_directory(tmp_path, use_cache=False, workers=1)
    assert "SSRF-001" in {finding.rule for finding in result.findings}, framework


def test_request_source_fields_and_sql_sinks_are_used_by_visitor():
    visitor = _Visitor("sample.py", ScanResult())
    visitor.imported_names = {"request": "flask.request"}
    expression = ast.parse("request.args.get('value')", mode="eval").body
    assert visitor._contains_request_path(expression)
    from cedjscan.scanner import SQL_SINKS
    assert SQL_SINKS == set(FLOW_RULES.sql_sinks)


def test_html_sanitizers_are_loaded_from_yaml():
    visitor = _Visitor("sample.py", ScanResult())
    visitor.imported_names = {"escape": "html.escape"}
    assert visitor._is_html_escaped(ast.parse("escape(value)", mode="eval").body)
    visitor.imported_names = {"format_html": "django.utils.html.format_html"}
    assert visitor._is_html_escaped(
        ast.parse("format_html('<p>{}</p>', value)", mode="eval").body
    )
    assert not visitor._is_html_escaped(
        ast.parse("format_html(template, value)", mode="eval").body
    )


def test_catalogue_rejects_missing_frameworks_and_invalid_http_indexes():
    with pytest.raises(ValueError, match="frameworks"):
        parse_flow_rules({"version": 1, "frameworks": {}})
    source = files("cedjscan").joinpath("rules/flow_rules.yaml").read_text(encoding="utf-8")
    raw = yaml.safe_load(source)
    raw["ssrf"]["sinks"]["requests"]["get"] = -1
    with pytest.raises(ValueError, match="arguments HTTP invalides"):
        parse_flow_rules(raw)


def test_catalogue_rejects_duplicate_and_unqualified_names():
    source = files("cedjscan").joinpath("rules/flow_rules.yaml").read_text(encoding="utf-8")
    raw = yaml.safe_load(source)
    raw["xss"]["escapers"].append(raw["xss"]["escapers"][0])
    with pytest.raises(ValueError, match="doublon"):
        parse_flow_rules(raw)
    raw = yaml.safe_load(source)
    raw["xss"]["escapers"] = ["escape"]
    with pytest.raises(ValueError, match="Nom qualifié"):
        parse_flow_rules(raw)


def test_catalogue_resource_is_packaged_and_http_client_factories_are_recognized():
    assert files("cedjscan").joinpath("rules/flow_rules.yaml").is_file()
    visitor = _Visitor("sample.py", ScanResult())
    tree = ast.parse("import aiohttp\nclient = aiohttp.ClientSession()")
    visitor.visit(tree)
    assert visitor.http_client_types.get("client") == "aiohttp.ClientSession"
