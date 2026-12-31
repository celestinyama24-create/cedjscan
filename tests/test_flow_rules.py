"""Tests for the framework-aware YAML security flow catalogue."""
from __future__ import annotations

import ast
import copy

import cedjscan.flow_rules as flow_rules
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
        ("import requests\ndef view(request):\n    return requests.get(request.GET.get('url'))\n", "django"),
        ("from flask import request\nimport requests\ndef view():\n    return requests.get(request.args.get('url'))\n", "flask"),
        ("import httpx\nasync def endpoint(request):\n    return await httpx.get(request.query_params.get('url'))\n", "fastapi"),
        ("import aiohttp\nasync def handler(request):\n    return await aiohttp.ClientSession().get(request.query.get('url'))\n", "aiohttp"),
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


def test_xss_response_sinks_and_unsafe_apis_are_catalogue_driven():
    assert ("django.http", "HttpResponse") in FLOW_RULES.html_response_sinks
    assert ("flask", "Response") in FLOW_RULES.html_response_sinks
    assert ("fastapi.responses", "HTMLResponse") in FLOW_RULES.html_response_sinks
    assert FLOW_RULES.is_unsafe_html_sink(None, "mark_safe")
    assert FLOW_RULES.is_unsafe_html_sink("markupsafe", "Markup")
    assert FLOW_RULES.is_template_string_sink(None, "render_template_string")
    assert FLOW_RULES.is_jinja_environment("jinja2.sandbox", "SandboxedEnvironment")


def test_new_http_sink_can_be_added_in_yaml_without_engine_changes(tmp_path, monkeypatch):
    from cedjscan import call_rules

    source = files("cedjscan").joinpath("rules/flow_rules.yaml").read_text(encoding="utf-8")
    raw = yaml.safe_load(source)
    raw["ssrf"]["sinks"]["custom_http"] = {"fetch": 0}
    custom_catalogue = parse_flow_rules(raw)
    monkeypatch.setattr(call_rules, "FLOW_RULES", custom_catalogue)

    (tmp_path / "app.py").write_text(
        "import custom_http\n"
        "from flask import request\n"
        "def view():\n"
        "    return custom_http.fetch(request.args.get('url'))\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path, use_cache=False, workers=1)
    assert "SSRF-001" in {finding.rule for finding in result.findings}


def test_new_html_sanitizer_can_be_added_in_yaml_without_engine_changes(tmp_path, monkeypatch):
    from cedjscan import visitor_support

    source = files("cedjscan").joinpath("rules/flow_rules.yaml").read_text(encoding="utf-8")
    raw = yaml.safe_load(source)
    raw["xss"]["escapers"].append("custom_escape.escape_html")
    custom_catalogue = parse_flow_rules(raw)
    monkeypatch.setattr(visitor_support, "FLOW_RULES", custom_catalogue)

    (tmp_path / "app.py").write_text(
        "import custom_escape\n"
        "from flask import Response, request\n"
        "def view():\n"
        "    return Response(custom_escape.escape_html(request.args.get('q')))\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path, use_cache=False, workers=1)
    assert "XSS-003" not in {finding.rule for finding in result.findings}


def test_new_framework_html_response_sink_can_be_added_in_yaml(tmp_path, monkeypatch):
    from cedjscan import call_rules

    source = files("cedjscan").joinpath("rules/flow_rules.yaml").read_text(encoding="utf-8")
    raw = yaml.safe_load(source)
    raw["frameworks"]["flask"]["html_response_sinks"].append({
        "module": "custom_web",
        "method": "HTMLResponse",
        "body_index": 0,
        "body_keywords": ["content"],
        "content_type_keywords": ["media_type"],
        "non_html_prefixes": ["text/plain", "application/json"],
    })
    custom_catalogue = parse_flow_rules(raw)
    monkeypatch.setattr(call_rules, "FLOW_RULES", custom_catalogue)

    (tmp_path / "app.py").write_text(
        "import custom_web\n"
        "from flask import request\n"
        "def view():\n"
        "    return custom_web.HTMLResponse(content=request.args.get('q'))\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path, use_cache=False, workers=1)
    assert "XSS-003" in {finding.rule for finding in result.findings}


def test_new_sql_sink_can_be_added_in_yaml_without_engine_changes(tmp_path, monkeypatch):
    from cedjscan import call_rules

    source = files("cedjscan").joinpath("rules/flow_rules.yaml").read_text(encoding="utf-8")
    raw = yaml.safe_load(source)
    raw["sql"]["sinks"].append("execute_custom")
    custom_catalogue = parse_flow_rules(raw)
    monkeypatch.setattr(call_rules, "SQL_SINKS", set(custom_catalogue.sql_sinks))

    (tmp_path / "app.py").write_text(
        "from flask import request\n"
        "def view(cursor):\n"
        "    query = 'SELECT * FROM users WHERE id = ' + request.args.get('id')\n"
        "    cursor.execute_custom(query)\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path, use_cache=False, workers=1)
    assert "SQLI-002" in {finding.rule for finding in result.findings}


def _flow_rule_document():
    return yaml.safe_load(
        files("cedjscan").joinpath("rules/flow_rules.yaml").read_text(encoding="utf-8")
    )


def test_catalogue_parser_rejects_invalid_root_and_source_fields():
    with pytest.raises(ValueError, match="racine"):
        parse_flow_rules(None)

    data = _flow_rule_document()
    data["frameworks"]["flask"]["request_fields"] = "args"
    with pytest.raises(ValueError, match="liste de chaînes"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["frameworks"]["flask"]["request_fields"] = ["args", "args"]
    with pytest.raises(ValueError, match="doublon"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["xss"]["escapers"] = ["not-qualified"]
    with pytest.raises(ValueError, match="Nom qualifié"):
        parse_flow_rules(data)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda sink: sink.update(extra=True), "Clé inconnue"),
        (lambda sink: sink.update(module=None), "module et une méthode"),
        (lambda sink: sink.update(body_index=-1), "body_index"),
        (lambda sink: sink.update(body_keywords="content"), "body_keywords"),
        (lambda sink: sink.update(body_keywords=["content", "content"]), "Doublon"),
        (lambda sink: sink.update(require_html_media_type="yes"), "booléen"),
    ],
)
def test_response_sink_schema_is_validated(change, message):
    data = _flow_rule_document()
    change(data["frameworks"]["flask"]["html_response_sinks"][0])
    with pytest.raises(ValueError, match=message):
        parse_flow_rules(data)


def test_framework_catalogue_rejects_unknown_missing_and_duplicate_entries():
    data = _flow_rule_document()
    data["frameworks"]["flask"]["unknown"] = []
    with pytest.raises(ValueError, match="Clés inconnues"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    del data["frameworks"]["flask"]["request_fields"]
    with pytest.raises(ValueError, match="request_fields manquant"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["frameworks"]["flask"]["html_response_sinks"] = "flask.Response"
    with pytest.raises(ValueError, match="doit être une liste"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["frameworks"]["django"]["html_response_sinks"].append(
        data["frameworks"]["flask"]["html_response_sinks"][0]
    )
    with pytest.raises(ValueError, match="dupliqué"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["frameworks"]["flask"]["html_format_sanitizers"] = {}
    with pytest.raises(ValueError, match="doit être une liste"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["frameworks"]["flask"]["html_format_sanitizers"] = [
        {"module": "custom", "method": "format"}
    ]
    with pytest.raises(ValueError, match="format_arg"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["frameworks"]["flask"]["html_format_sanitizers"] = [
        {"module": "", "method": "format", "format_arg": 0}
    ]
    with pytest.raises(ValueError, match="Module/méthode"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["frameworks"]["flask"]["html_format_sanitizers"] = [
        {"module": "custom", "method": "format", "format_arg": -1}
    ]
    with pytest.raises(ValueError, match="format_arg"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    formatter = data["frameworks"]["django"]["html_format_sanitizers"][0]
    data["frameworks"]["flask"]["html_format_sanitizers"] = [formatter]
    with pytest.raises(ValueError, match="dupliqué"):
        parse_flow_rules(data)


def test_sql_ssrf_and_xss_catalogue_sections_reject_invalid_shapes():
    data = _flow_rule_document()
    data["sql"]["unexpected"] = []
    with pytest.raises(ValueError, match="schéma sql/ssrf"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["xss"]["unexpected"] = []
    with pytest.raises(ValueError, match="schéma xss"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["ssrf"]["sinks"] = []
    with pytest.raises(ValueError, match="ssrf.sinks doit être un objet"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["ssrf"]["sinks"]["custom"] = []
    with pytest.raises(ValueError, match="module HTTP ou méthodes"):
        parse_flow_rules(data)

    data = _flow_rule_document()
    data["ssrf"]["sinks"]["requests"]["get"] = -1
    with pytest.raises(ValueError, match="arguments HTTP invalides"):
        parse_flow_rules(data)


def test_yaml_parse_errors_fail_closed(monkeypatch):
    class InvalidResource:
        def joinpath(self, _name):
            return self

        def read_text(self, encoding="utf-8"):
            return "version: ["

    monkeypatch.setattr(flow_rules, "files", lambda _package: InvalidResource())
    flow_rules.load_flow_rules.cache_clear()
    try:
        with pytest.raises(ValueError, match="catalogue YAML des flux"):
            flow_rules.load_flow_rules()
    finally:
        flow_rules.load_flow_rules.cache_clear()


def test_custom_unsafe_html_sink_is_configurable_without_engine_changes(tmp_path, monkeypatch):
    from cedjscan import call_rules

    raw = _flow_rule_document()
    raw["xss"]["unsafe_sinks"].append("custom_html.mark_as_safe")
    custom_catalogue = parse_flow_rules(raw)
    monkeypatch.setattr(call_rules, "FLOW_RULES", custom_catalogue)

    (tmp_path / "app.py").write_text(
        "import custom_html\n"
        "from flask import request\n"
        "def view():\n"
        "    return custom_html.mark_as_safe(request.args.get('q'))\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path, use_cache=False, workers=1)
    assert "XSS-001" in {finding.rule for finding in result.findings}, [
        (finding.rule, finding.message) for finding in result.findings
    ]



def _base_rules_document():
    source = files("cedjscan").joinpath("rules/flow_rules.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(source)


def test_flow_rule_low_level_validators_reject_invalid_shapes():
    with pytest.raises(ValueError, match="doit être un objet"):
        flow_rules._mapping([], "test")
    with pytest.raises(ValueError, match="doit être un objet"):
        flow_rules._mapping({1: "value"}, "test")
    with pytest.raises(ValueError, match="liste de chaînes"):
        flow_rules._string_set("not-a-list", "test")
    with pytest.raises(ValueError, match="liste de chaînes"):
        flow_rules._string_set([""], "test")
    with pytest.raises(ValueError, match="doublon"):
        flow_rules._string_set(["same", "same"], "test")
    with pytest.raises(ValueError, match="Nom qualifié"):
        flow_rules._qualified_names(["escape"], "test")


@pytest.mark.parametrize(
    ("sink", "message"),
    [
        ({"module": "x", "method": "Y", "unexpected": True}, "Clé inconnue"),
        ({"module": "", "method": "Y"}, "module et une méthode"),
        ({"module": "x", "method": ""}, "module et une méthode"),
        ({"module": "x", "method": "Y", "body_index": True}, "body_index"),
        ({"module": "x", "method": "Y", "body_index": -1}, "body_index"),
        ({"module": "x", "method": "Y", "body_keywords": "content"}, "body_keywords"),
        ({"module": "x", "method": "Y", "body_keywords": ["content", "content"]}, "Doublon"),
        ({"module": "x", "method": "Y", "require_html_media_type": "yes"}, "booléen"),
    ],
)
def test_html_response_sink_schema_rejects_invalid_entries(sink, message):
    with pytest.raises(ValueError, match=message):
        flow_rules._parse_response_sink(sink, "test")


def test_flow_rule_root_and_framework_schema_errors():
    document = _base_rules_document()
    document["version"] = True
    with pytest.raises(ValueError, match="version 1"):
        parse_flow_rules(document)
    document = _base_rules_document()
    document["unexpected"] = True
    with pytest.raises(ValueError, match="racine"):
        parse_flow_rules(document)
    document = _base_rules_document()
    document["frameworks"].pop("aiohttp")
    with pytest.raises(ValueError, match="frameworks"):
        parse_flow_rules(document)
    document = _base_rules_document()
    document["frameworks"]["flask"].pop("request_fields")
    with pytest.raises(ValueError, match="request_fields manquant"):
        parse_flow_rules(document)
    document = _base_rules_document()
    document["frameworks"]["flask"]["unknown"] = []
    with pytest.raises(ValueError, match="Clés inconnues"):
        parse_flow_rules(document)


def test_flow_rule_framework_html_sink_and_formatter_validation():
    document = _base_rules_document()
    document["frameworks"]["flask"]["html_response_sinks"] = {}
    with pytest.raises(ValueError, match="doit être une liste"):
        parse_flow_rules(document)
    document = _base_rules_document()
    duplicate = copy.deepcopy(document["frameworks"]["flask"]["html_response_sinks"][0])
    document["frameworks"]["django"]["html_response_sinks"].append(duplicate)
    with pytest.raises(ValueError, match="dupliqué"):
        parse_flow_rules(document)
    document = _base_rules_document()
    document["frameworks"]["django"]["html_format_sanitizers"] = {}
    with pytest.raises(ValueError, match="doit être une liste"):
        parse_flow_rules(document)
    document = _base_rules_document()
    document["frameworks"]["django"]["html_format_sanitizers"][0]["format_arg"] = True
    with pytest.raises(ValueError, match="format_arg"):
        parse_flow_rules(document)
    document = _base_rules_document()
    duplicate = copy.deepcopy(document["frameworks"]["django"]["html_format_sanitizers"][0])
    document["frameworks"]["flask"]["html_format_sanitizers"] = [duplicate]
    with pytest.raises(ValueError, match="dupliqué"):
        parse_flow_rules(document)


def test_flow_rule_sql_ssrf_and_xss_sections_reject_invalid_schemas():
    document = _base_rules_document()
    document["sql"]["extra"] = []
    with pytest.raises(ValueError, match="schéma sql/ssrf"):
        parse_flow_rules(document)
    document = _base_rules_document()
    document["xss"]["extra"] = []
    with pytest.raises(ValueError, match="schéma xss"):
        parse_flow_rules(document)
    document = _base_rules_document()
    document["ssrf"]["sinks"] = []
    with pytest.raises(ValueError, match="ssrf.sinks"):
        parse_flow_rules(document)
    document = _base_rules_document()
    document["ssrf"]["sinks"][""] = {"get": 0}
    with pytest.raises(ValueError, match="module HTTP"):
        parse_flow_rules(document)
    document = _base_rules_document()
    document["ssrf"]["sinks"]["requests"]["get"] = True
    with pytest.raises(ValueError, match="arguments HTTP"):
        parse_flow_rules(document)


def test_flow_rule_loader_reports_invalid_packaged_yaml(monkeypatch):
    class BrokenResource:
        def joinpath(self, _name):
            return self

        def read_text(self, encoding="utf-8"):
            return "version: [broken"

    monkeypatch.setattr(flow_rules, "files", lambda _package: BrokenResource())
    flow_rules.load_flow_rules.cache_clear()
    with pytest.raises(ValueError, match="Impossible de lire"):
        flow_rules.load_flow_rules()
    flow_rules.load_flow_rules.cache_clear()
