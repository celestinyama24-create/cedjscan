"""Validated YAML catalogue for framework-specific security data flows."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any

import yaml


@dataclass(frozen=True)
class FlowRuleCatalog:
    """Immutable view of request sources, security sinks and sanitizers."""

    request_fields_by_framework: dict[str, frozenset[str]]
    sql_sinks: frozenset[str]
    http_sinks: dict[str, dict[str, int]]
    http_sink_keywords: frozenset[str]
    http_client_factories: frozenset[tuple[str, str]]
    html_escapers: frozenset[tuple[str, str]]
    html_formatters: frozenset[tuple[str, str]]

    @property
    def all_request_fields(self) -> frozenset[str]:
        return frozenset(
            field
            for fields in self.request_fields_by_framework.values()
            for field in fields
        )

    def http_methods_for(self, module: str) -> dict[str, int]:
        return self.http_sinks.get(module, {})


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


def parse_flow_rules(data: Any) -> FlowRuleCatalog:
    """Validate the supported YAML schema before exposing any rule to the engine."""
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("Catalogue de flux invalide : version 1 attendue.")
    frameworks = data.get("frameworks")
    if not isinstance(frameworks, dict) or set(frameworks) != {
        "django", "flask", "fastapi", "aiohttp"
    }:
        raise ValueError("Catalogue de flux invalide : frameworks incomplets ou inconnus.")
    request_fields: dict[str, frozenset[str]] = {}
    for framework, config in frameworks.items():
        if not isinstance(config, dict) or set(config) != {"request_fields"}:
            raise ValueError(f"Configuration invalide pour le framework {framework}.")
        request_fields[framework] = _string_set(
            config["request_fields"], f"frameworks.{framework}.request_fields"
        )

    sql = data.get("sql")
    ssrf = data.get("ssrf")
    xss = data.get("xss")
    if not all(isinstance(section, dict) for section in (sql, ssrf, xss)):
        raise ValueError("Catalogue de flux invalide : sections sql, ssrf et xss obligatoires.")
    if set(sql) != {"sinks"} or set(ssrf) != {"sinks", "sink_keywords", "client_factories"}:
        raise ValueError("Catalogue de flux invalide : schéma sql/ssrf inattendu.")
    if set(xss) != {"escapers", "formatters"}:
        raise ValueError("Catalogue de flux invalide : schéma xss inattendu.")

    sql_sinks = _string_set(sql["sinks"], "sql.sinks")
    raw_http_sinks = ssrf["sinks"]
    if not isinstance(raw_http_sinks, dict) or not raw_http_sinks:
        raise ValueError("Catalogue de flux invalide : ssrf.sinks doit être un objet.")
    http_sinks: dict[str, dict[str, int]] = {}
    for module, methods in raw_http_sinks.items():
        if not isinstance(module, str) or not module or not isinstance(methods, dict):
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

    return FlowRuleCatalog(
        request_fields_by_framework=request_fields,
        sql_sinks=sql_sinks,
        http_sinks=http_sinks,
        http_sink_keywords=_string_set(ssrf["sink_keywords"], "ssrf.sink_keywords"),
        http_client_factories=_qualified_names(
            ssrf["client_factories"], "ssrf.client_factories"
        ),
        html_escapers=_qualified_names(xss["escapers"], "xss.escapers"),
        html_formatters=_qualified_names(xss["formatters"], "xss.formatters"),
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
