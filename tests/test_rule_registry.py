"""Validation and compatibility tests for the packaged YAML rule registry."""
from __future__ import annotations

import copy
from importlib.resources import files

import pytest
import yaml

from cedjscan.rule_registry import (
    RuleRegistryError,
    _mapping,
    _method_indexes,
    _pair_entries,
    _parse_registry,
    _parse_response_sink,
    _strings,
    get_rule_registry,
    load_rule_registry,
)


def _document():
    return yaml.safe_load(
        files("cedjscan").joinpath("rules/dataflow_rules.yaml").read_text(encoding="utf-8")
    )


def test_default_registry_contains_sources_sinks_and_sanitizers_for_all_frameworks():
    registry = get_rule_registry()
    assert registry.request_fields == frozenset({
        "args", "form", "values", "data", "json", "headers",
        "GET", "POST", "FILES", "COOKIES", "body",
        "query_params", "params", "query", "match_info",
    })
    assert registry.sql_sinks == frozenset({
        "execute", "executemany", "executescript", "exec_driver_sql",
        "raw", "extra", "query_db", "execute_query", "run_query",
    })
    assert registry.http_sinks[("requests", "request")].url_index == 1
    assert registry.http_sinks[("aiohttp", "get")].url_index == 0
    assert registry.http_client_factories[("aiohttp", "ClientSession")] == "aiohttp.ClientSession"
    assert registry.http_client_sinks[("urllib3.PoolManager", "request")].url_index == 1
    assert registry.is_html_escape("html", "escape")
    assert registry.is_html_escape("django.utils.html", "escape")
    assert registry.html_format_argument("django.utils.html", "format_html") == 0
    assert registry.is_unsafe_html_sink(None, "mark_safe")
    assert registry.is_unsafe_html_sink("markupsafe", "Markup")
    assert registry.is_template_string_sink(None, "render_template_string")
    assert registry.is_jinja_environment("jinja2.sandbox", "SandboxedEnvironment")


def test_registry_predicates_reject_unknown_module_and_method():
    registry = get_rule_registry()
    assert not registry.is_html_escape("unknown", "escape")
    assert not registry.is_unsafe_html_sink("unknown", "Markup")
    assert not registry.is_template_string_sink("jinja2", "render_template")
    assert not registry.is_jinja_environment("unknown", "Environment")
    assert registry.html_format_argument("unknown", "format_html") is None
    assert not registry.is_html_escape("html", None)


def test_registry_is_loaded_from_packaged_yaml_and_supports_explicit_path(tmp_path):
    source = files("cedjscan").joinpath("rules/dataflow_rules.yaml")
    target = tmp_path / "custom-rules.yaml"
    target.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    loaded = load_rule_registry(target)
    assert loaded.request_fields == get_rule_registry().request_fields
    assert load_rule_registry(target) == loaded


@pytest.mark.parametrize("document", [None, [], "not a mapping", {1: "bad"}])
def test_registry_rejects_non_mapping_roots(document):
    with pytest.raises(RuleRegistryError):
        _parse_registry(document)


def test_registry_rejects_unknown_root_keys_and_unsupported_version():
    document = _document()
    document["unexpected"] = True
    with pytest.raises(RuleRegistryError, match="racine"):
        _parse_registry(document)
    document = _document()
    document["version"] = 2
    with pytest.raises(RuleRegistryError, match="Version"):
        _parse_registry(document)


def test_registry_rejects_invalid_framework_sections_and_unknown_framework_keys():
    document = _document()
    document["frameworks"] = []
    with pytest.raises(RuleRegistryError, match="frameworks"):
        _parse_registry(document)
    document = _document()
    document["frameworks"]["flask"]["unknown"] = []
    with pytest.raises(RuleRegistryError, match="Clés inconnues"):
        _parse_registry(document)
    document = _document()
    document["frameworks"]["flask"]["request_fields"] = "args"
    with pytest.raises(RuleRegistryError, match="liste de chaînes"):
        _parse_registry(document)


def test_registry_rejects_duplicate_framework_response_sinks_and_formatters():
    document = _document()
    duplicate = copy.deepcopy(document["frameworks"]["flask"]["html_response_sinks"][0])
    document["frameworks"]["flask"]["html_response_sinks"].append(duplicate)
    with pytest.raises(RuleRegistryError, match="dupliqué"):
        _parse_registry(document)
    document = _document()
    duplicate = copy.deepcopy(document["frameworks"]["django"]["html_format_sanitizers"][0])
    document["frameworks"]["flask"]["html_format_sanitizers"] = [duplicate]
    with pytest.raises(RuleRegistryError, match="dupliqué"):
        _parse_registry(document)


def test_registry_rejects_invalid_framework_html_sanitizer_specs():
    document = _document()
    document["frameworks"]["django"]["html_format_sanitizers"] = {}
    with pytest.raises(RuleRegistryError, match="doit être une liste"):
        _parse_registry(document)
    document = _document()
    document["frameworks"]["django"]["html_format_sanitizers"][0]["format_arg"] = True
    with pytest.raises(RuleRegistryError, match="format_arg"):
        _parse_registry(document)
    document = _document()
    document["frameworks"]["django"]["html_escape_sanitizers"] = [
        {"module": "django.utils.html"}
    ]
    with pytest.raises(RuleRegistryError, match="exige exactement"):
        _parse_registry(document)


def test_registry_rejects_invalid_library_sections_and_unknown_keys():
    document = _document()
    document["libraries"] = []
    with pytest.raises(RuleRegistryError, match="libraries"):
        _parse_registry(document)
    document = _document()
    document["libraries"]["unknown"] = []
    with pytest.raises(RuleRegistryError, match="Clés inconnues"):
        _parse_registry(document)


def test_registry_rejects_invalid_http_sinks_and_duplicate_methods():
    document = _document()
    document["libraries"]["http_sinks"] = {}
    with pytest.raises(RuleRegistryError, match="liste"):
        _parse_registry(document)
    document = _document()
    document["libraries"]["http_sinks"][0]["methods"]["get"] = -1
    with pytest.raises(RuleRegistryError, match="Index d'argument"):
        _parse_registry(document)
    document = _document()
    document["libraries"]["http_sinks"].append(copy.deepcopy(document["libraries"]["http_sinks"][0]))
    with pytest.raises(RuleRegistryError, match="dupliqué"):
        _parse_registry(document)


def test_registry_rejects_invalid_http_factories_and_client_sinks():
    document = _document()
    document["libraries"]["http_client_factories"] = [
        {"module": "httpx", "method": "Client"}
    ]
    with pytest.raises(RuleRegistryError, match="client_type"):
        _parse_registry(document)
    document = _document()
    document["libraries"]["http_client_factories"].append(
        copy.deepcopy(document["libraries"]["http_client_factories"][0])
    )
    with pytest.raises(RuleRegistryError, match="dupliquée"):
        _parse_registry(document)
    document = _document()
    document["libraries"]["http_client_sinks"][0]["methods"]["get"] = True
    with pytest.raises(RuleRegistryError, match="Index d'argument"):
        _parse_registry(document)


def test_registry_rejects_invalid_library_html_and_jinja_rules():
    document = _document()
    document["libraries"]["html_escape_sanitizers"] = [{"module": "html"}]
    with pytest.raises(RuleRegistryError, match="exige exactement"):
        _parse_registry(document)
    document = _document()
    document["libraries"]["unsafe_html_sinks"] = "mark_safe"
    with pytest.raises(RuleRegistryError, match="doit être une liste"):
        _parse_registry(document)
    document = _document()
    document["libraries"]["jinja_environments"] = [
        {"module": "jinja2", "methods": []}
    ]
    with pytest.raises(RuleRegistryError, match="ne peut pas être vide"):
        _parse_registry(document)
    document = _document()
    document["libraries"]["jinja_environments"].append(
        copy.deepcopy(document["libraries"]["jinja_environments"][0])
    )
    with pytest.raises(RuleRegistryError, match="dupliqué"):
        _parse_registry(document)


def test_registry_low_level_validators_cover_valid_and_invalid_shapes():
    assert _mapping({"key": 1}, "test") == {"key": 1}
    with pytest.raises(RuleRegistryError):
        _mapping([], "test")
    with pytest.raises(RuleRegistryError):
        _mapping({1: "value"}, "test")
    assert _strings(["a"], "test") == ("a",)
    assert _strings([], "test", allow_empty=True) == ()
    with pytest.raises(RuleRegistryError):
        _strings([], "test")
    with pytest.raises(RuleRegistryError):
        _strings([""], "test")
    assert _pair_entries([{"module": "html", "method": "escape"}], "test")
    with pytest.raises(RuleRegistryError):
        _pair_entries({}, "test")
    with pytest.raises(RuleRegistryError):
        _pair_entries([{"module": "html"}], "test")
    with pytest.raises(RuleRegistryError):
        _pair_entries(
            [{"module": "html", "method": "escape"}, {"module": "html", "method": "escape"}],
            "test",
        )
    assert _method_indexes({"get": 0}, "test") == {"get": 0}
    with pytest.raises(RuleRegistryError):
        _method_indexes([], "test")
    with pytest.raises(RuleRegistryError):
        _method_indexes({"get": True}, "test")
    with pytest.raises(RuleRegistryError):
        _method_indexes({"get": -1}, "test")


def test_response_sink_parser_validates_indexes_and_content_type_rules():
    pair, spec = _parse_response_sink(
        {
            "module": "framework.responses",
            "method": "HTMLResponse",
            "body_index": 0,
            "body_keywords": ["content"],
            "content_type_keywords": ["media_type"],
            "non_html_prefixes": ["text/plain"],
            "require_html_media_type": True,
        },
        "test",
    )
    assert pair == ("framework.responses", "HTMLResponse")
    assert spec.require_html_media_type
    with pytest.raises(RuleRegistryError):
        _parse_response_sink({"module": "x", "method": "Y", "unknown": True}, "test")
    with pytest.raises(RuleRegistryError):
        _parse_response_sink({"module": "x", "method": "Y", "body_index": -1}, "test")
    with pytest.raises(RuleRegistryError):
        _parse_response_sink({"module": "x", "method": "Y", "require_html_media_type": "yes"}, "test")


def test_registry_loader_reports_missing_and_malformed_yaml(tmp_path):
    with pytest.raises(RuleRegistryError, match="Impossible de lire"):
        load_rule_registry(tmp_path / "missing.yaml")
    malformed = tmp_path / "broken.yaml"
    malformed.write_text("version: [unterminated", encoding="utf-8")
    with pytest.raises(RuleRegistryError, match="YAML"):
        load_rule_registry(malformed)
