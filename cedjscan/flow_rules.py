"""Validated YAML catalogue for framework-specific security data flows."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any

import yaml


@dataclass(frozen=True)
class HtmlResponseSinkSpec:
    body_index: int
    body_keywords: tuple[str, ...]
    content_type_keywords: tuple[str, ...]
    non_html_prefixes: tuple[str, ...]
    require_html_media_type: bool = False


@dataclass(frozen=True)
class FlowRuleCatalog:
    """Immutable view of framework request sources, security sinks and sanitizers."""

    request_fields_by_framework: dict[str, frozenset[str]]
    sql_sinks: frozenset[str]
    http_sinks: dict[str, dict[str, int]]
    http_sink_keywords: frozenset[str]
    http_client_factories: frozenset[tuple[str, str]]
    html_escapers: frozenset[tuple[str, str]]
    html_formatters: frozenset[tuple[str, str]]
    html_response_sinks: dict[tuple[str, str], HtmlResponseSinkSpec]
    unsafe_html_sinks: frozenset[tuple[str, str]]
    unsafe_html_methods: frozenset[str]
    template_string_methods: frozenset[str]
    jinja_environments: frozenset[tuple[str, str]]

    @property
    def all_request_fields(self) -> frozenset[str]:
        return frozenset(
            field
            for fields in self.request_fields_by_framework.values()
            for field in fields
        )

    def http_methods_for(self, module: str) -> dict[str, int]:
        return self.http_sinks.get(module, {})

    def is_unsafe_html_sink(self, module: str | None, method: str | None) -> bool:
        return bool(
            method
            and (
                method in self.unsafe_html_methods
                or (module or "", method) in self.unsafe_html_sinks
            )
        )

    def is_template_string_sink(self, module: str | None, method: str | None) -> bool:
        return method is not None and method in self.template_string_methods

    def is_jinja_environment(self, module: str | None, method: str | None) -> bool:
        return method is not None and (module or "", method) in self.jinja_environments


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ValueError(f"Catalogue de flux invalide : {label} doit être un objet.")
    return value


def _string_set(value: Any, label: str) -> frozenset[str]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item for item in value
    ):
        raise ValueError(f"Catalogue de flux invalide : {label} doit être une liste de chaînes.")
    if len(value) != len(set(value)):
        raise ValueError(f"Catalogue de flux invalide : doublon dans {label}.")
    return frozenset(value)


def _qualified_names(value: Any, label: str) -> frozenset[tuple[str, str]]:
    names = _string_set(value, label)
    parsed: set[tuple[str, str]] = set()
    for name in names:
        module, separator, member = name.rpartition(".")
        if not separator or not module or not member:
            raise ValueError(f"Nom qualifié invalide dans {label} : {name}.")
        parsed.add((module, member))
    return frozenset(parsed)


def _parse_response_sink(raw: Any, label: str) -> tuple[tuple[str, str], HtmlResponseSinkSpec]:
    item = _mapping(raw, label)
    allowed = {
        "module", "method", "body_index", "body_keywords",
        "content_type_keywords", "non_html_prefixes", "require_html_media_type",
    }
    unknown = set(item) - allowed
    if unknown:
        raise ValueError(f"Clé inconnue dans {label}: {', '.join(sorted(unknown))}.")
    module, method = item.get("module"), item.get("method")
    body_index = item.get("body_index", 0)
    if not isinstance(module, str) or not module or not isinstance(method, str) or not method:
        raise ValueError(f"{label} exige un module et une méthode valides.")
    if isinstance(body_index, bool) or not isinstance(body_index, int) or body_index < 0:
        raise ValueError(f"{label}.body_index doit être un entier positif ou nul.")

    def string_tuple(key: str) -> tuple[str, ...]:
        value = item.get(key, [])
        if not isinstance(value, list) or any(not isinstance(part, str) or not part for part in value):
            raise ValueError(f"{label}.{key} doit être une liste de chaînes.")
        if len(value) != len(set(value)):
            raise ValueError(f"Doublon dans {label}.{key}.")
        return tuple(value)

    require_html = item.get("require_html_media_type", False)
    if not isinstance(require_html, bool):
        raise ValueError(f"{label}.require_html_media_type doit être booléen.")
    return (module, method), HtmlResponseSinkSpec(
        body_index=body_index,
        body_keywords=string_tuple("body_keywords"),
        content_type_keywords=string_tuple("content_type_keywords"),
        non_html_prefixes=string_tuple("non_html_prefixes"),
        require_html_media_type=require_html,
    )


def _parse_framework_formatters(
    framework: str, config: dict[str, Any]
) -> set[tuple[str, str]]:
    raw_formatters = config.get("html_format_sanitizers", [])
    if not isinstance(raw_formatters, list):
        raise ValueError(
            f"frameworks.{framework}.html_format_sanitizers doit être une liste."
        )
    formatters: set[tuple[str, str]] = set()
    for index, raw_formatter in enumerate(raw_formatters):
        formatter = _mapping(
            raw_formatter, f"frameworks.{framework}.html_format_sanitizers[{index}]"
        )
        if set(formatter) != {"module", "method", "format_arg"}:
            raise ValueError(
                "Un assainisseur format doit définir module, method et format_arg."
            )
        module, method, argument = (
            formatter["module"], formatter["method"], formatter["format_arg"]
        )
        if not isinstance(module, str) or not module or not isinstance(method, str) or not method:
            raise ValueError("Module/méthode invalide pour un assainisseur format.")
        if isinstance(argument, bool) or not isinstance(argument, int) or argument < 0:
            raise ValueError("format_arg doit être un entier positif ou nul.")
        pair = (module, method)
        if pair in formatters:
            raise ValueError(f"Assainisseur format dupliqué : {module}.{method}.")
        formatters.add(pair)
    return formatters


def _parse_framework_response_sinks(
    framework: str, config: dict[str, Any]
) -> dict[tuple[str, str], HtmlResponseSinkSpec]:
    raw_sinks = config.get("html_response_sinks", [])
    if not isinstance(raw_sinks, list):
        raise ValueError(f"frameworks.{framework}.html_response_sinks doit être une liste.")
    response_sinks: dict[tuple[str, str], HtmlResponseSinkSpec] = {}
    for index, raw_sink in enumerate(raw_sinks):
        pair, spec = _parse_response_sink(
            raw_sink, f"frameworks.{framework}.html_response_sinks[{index}]"
        )
        if pair in response_sinks:
            raise ValueError(f"Puits de réponse HTML dupliqué : {pair[0]}.{pair[1]}.")
        response_sinks[pair] = spec
    return response_sinks


def _parse_framework_config(
    framework: str, raw: Any
) -> tuple[frozenset[str], dict[tuple[str, str], HtmlResponseSinkSpec], set[tuple[str, str]], set[tuple[str, str]]]:
    config = _mapping(raw, f"frameworks.{framework}")
    allowed = {
        "request_fields", "html_response_sinks",
        "html_escape_sanitizers", "html_format_sanitizers",
    }
    unknown = set(config) - allowed
    if unknown:
        raise ValueError(
            f"Clés inconnues dans frameworks.{framework}: {', '.join(sorted(unknown))}."
        )
    if "request_fields" not in config:
        raise ValueError(f"request_fields manquant pour {framework}.")
    request_fields = _string_set(
        config["request_fields"], f"frameworks.{framework}.request_fields"
    )
    response_sinks = _parse_framework_response_sinks(framework, config)
    escapers = _qualified_names(
        config.get("html_escape_sanitizers", []),
        f"frameworks.{framework}.html_escape_sanitizers",
    )
    formatters = _parse_framework_formatters(framework, config)
    return request_fields, response_sinks, set(escapers), formatters


def _parse_frameworks(
    raw: Any,
) -> tuple[
    dict[str, frozenset[str]],
    dict[tuple[str, str], HtmlResponseSinkSpec],
    set[tuple[str, str]],
    set[tuple[str, str]],
]:
    frameworks = _mapping(raw, "frameworks")
    expected = {"django", "flask", "fastapi", "aiohttp"}
    if set(frameworks) != expected:
        raise ValueError("Catalogue de flux invalide : frameworks incomplets ou inconnus.")
    request_fields: dict[str, frozenset[str]] = {}
    response_sinks: dict[tuple[str, str], HtmlResponseSinkSpec] = {}
    html_escapers: set[tuple[str, str]] = set()
    html_formatters: set[tuple[str, str]] = set()
    for framework, config in frameworks.items():
        fields, sinks, escapers, formatters = _parse_framework_config(framework, config)
        request_fields[framework] = fields
        for pair, spec in sinks.items():
            if pair in response_sinks:
                raise ValueError(f"Puits de réponse HTML dupliqué : {pair[0]}.{pair[1]}.")
            response_sinks[pair] = spec
        html_escapers.update(escapers)
        html_formatters.update(formatters)
    return request_fields, response_sinks, html_escapers, html_formatters


def _parse_http_sinks(raw: Any) -> dict[str, dict[str, int]]:
    raw_http_sinks = _mapping(raw, "ssrf.sinks")
    if not raw_http_sinks:
        raise ValueError("Catalogue de flux invalide : ssrf.sinks doit être un objet.")
    http_sinks: dict[str, dict[str, int]] = {}
    for module, methods in raw_http_sinks.items():
        if not module or not isinstance(methods, dict):
            raise ValueError("Catalogue de flux invalide : module HTTP ou méthodes invalides.")
        if not methods or any(
            not isinstance(method, str)
            or not method
            or isinstance(index, bool)
            or not isinstance(index, int)
            or index < 0
            for method, index in methods.items()
        ):
            raise ValueError(f"Catalogue de flux invalide : arguments HTTP invalides pour {module}.")
        http_sinks[module] = dict(methods)
    return http_sinks


def _parse_xss_rules(
    xss: dict[str, Any],
) -> tuple[
    set[tuple[str, str]], set[tuple[str, str]], frozenset[tuple[str, str]],
    frozenset[str], frozenset[str], frozenset[tuple[str, str]],
]:
    allowed = {
        "escapers", "formatters", "unsafe_sinks", "unsafe_methods",
        "template_methods", "jinja_environments",
    }
    if set(xss) != allowed:
        raise ValueError("Catalogue de flux invalide : schéma xss inattendu.")
    escapers = set(_qualified_names(xss["escapers"], "xss.escapers"))
    formatters = set(_qualified_names(xss["formatters"], "xss.formatters"))
    unsafe_sinks = _qualified_names(xss["unsafe_sinks"], "xss.unsafe_sinks")
    unsafe_methods = _string_set(xss["unsafe_methods"], "xss.unsafe_methods")
    template_methods = _string_set(xss["template_methods"], "xss.template_methods")
    jinja_environments = _qualified_names(
        xss["jinja_environments"], "xss.jinja_environments"
    )
    return escapers, formatters, unsafe_sinks, unsafe_methods, template_methods, jinja_environments


def parse_flow_rules(data: Any) -> FlowRuleCatalog:
    """Validate the supported YAML schema before exposing any rule to the engine."""
    root = _mapping(data, "racine")
    if set(root) != {"version", "frameworks", "sql", "ssrf", "xss"}:
        raise ValueError("Catalogue de flux invalide : la racine exige version, frameworks, sql, ssrf et xss.")
    if isinstance(root["version"], bool) or root["version"] != 1:
        raise ValueError("Catalogue de flux invalide : version 1 attendue.")

    request_fields, response_sinks, html_escapers, html_formatters = _parse_frameworks(
        root["frameworks"]
    )
    sql = _mapping(root["sql"], "sql")
    ssrf = _mapping(root["ssrf"], "ssrf")
    xss = _mapping(root["xss"], "xss")
    if set(sql) != {"sinks"} or set(ssrf) != {"sinks", "sink_keywords", "client_factories"}:
        raise ValueError("Catalogue de flux invalide : schéma sql/ssrf inattendu.")

    http_sinks = _parse_http_sinks(ssrf["sinks"])
    http_sink_keywords = _string_set(ssrf["sink_keywords"], "ssrf.sink_keywords")
    client_factories = _qualified_names(ssrf["client_factories"], "ssrf.client_factories")
    xss_escapers, xss_formatters, unsafe_sinks, unsafe_methods, template_methods, jinja_envs = (
        _parse_xss_rules(xss)
    )
    html_escapers.update(xss_escapers)
    html_formatters.update(xss_formatters)

    return FlowRuleCatalog(
        request_fields_by_framework=request_fields,
        sql_sinks=_string_set(sql["sinks"], "sql.sinks"),
        http_sinks=http_sinks,
        http_sink_keywords=http_sink_keywords,
        http_client_factories=client_factories,
        html_escapers=frozenset(html_escapers),
        html_formatters=frozenset(html_formatters),
        html_response_sinks=response_sinks,
        unsafe_html_sinks=unsafe_sinks,
        unsafe_html_methods=unsafe_methods,
        template_string_methods=template_methods,
        jinja_environments=jinja_envs,
    )


@lru_cache(maxsize=1)
def load_flow_rules() -> FlowRuleCatalog:
    """Load the packaged YAML catalogue once and fail closed on invalid data."""
    source = files("cedjscan").joinpath("rules/flow_rules.yaml").read_text(encoding="utf-8")
    try:
        data = yaml.safe_load(source)
    except yaml.YAMLError as exc:
        raise ValueError(f"Impossible de lire le catalogue YAML des flux : {exc}") from exc
    return parse_flow_rules(data)


FLOW_RULES = load_flow_rules()
