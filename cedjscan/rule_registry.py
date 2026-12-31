"""Strict YAML registry for framework request sources, sinks and sanitizers."""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml


class RuleRegistryError(ValueError):
    """Raised when a packaged or custom YAML security rule file is invalid."""


@dataclass(frozen=True)
class HttpSinkSpec:
    url_index: int
    keyword_names: tuple[str, ...] = ("url", "uri", "host")


@dataclass(frozen=True)
class HtmlResponseSinkSpec:
    body_index: int
    body_keywords: tuple[str, ...]
    content_type_keywords: tuple[str, ...]
    non_html_prefixes: tuple[str, ...]
    require_html_media_type: bool = False


@dataclass(frozen=True)
class RuleRegistry:
    request_fields: frozenset[str]
    http_sinks: dict[tuple[str, str], HttpSinkSpec]
    http_client_factories: dict[tuple[str, str], str]
    http_client_sinks: dict[tuple[str, str], HttpSinkSpec]
    sql_sinks: frozenset[str]
    html_escape_sanitizers: frozenset[tuple[str, str]]
    html_format_sanitizers: dict[tuple[str, str], int]
    unsafe_html_sinks: frozenset[tuple[str, str]]
    template_string_sinks: frozenset[tuple[str, str]]
    jinja_environments: frozenset[tuple[str, str]]
    html_response_sinks: dict[tuple[str, str], HtmlResponseSinkSpec]

    @staticmethod
    def _matches(
        configured: frozenset[tuple[str, str]], module: str | None, method: str | None
    ) -> bool:
        return method is not None and (
            (module or "", method) in configured or ("*", method) in configured
        )

    def is_html_escape(self, module: str | None, method: str | None) -> bool:
        return self._matches(self.html_escape_sanitizers, module, method)

    def html_format_argument(self, module: str | None, method: str | None) -> int | None:
        if method is None:
            return None
        return self.html_format_sanitizers.get((module or "", method))

    def is_unsafe_html_sink(self, module: str | None, method: str | None) -> bool:
        return self._matches(self.unsafe_html_sinks, module, method)

    def is_template_string_sink(self, module: str | None, method: str | None) -> bool:
        return self._matches(self.template_string_sinks, module, method)

    def is_jinja_environment(self, module: str | None, method: str | None) -> bool:
        return self._matches(self.jinja_environments, module, method)


_DEFAULT_RULES_PATH = Path(__file__).parent / "rules" / "dataflow_rules.yaml"


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise RuleRegistryError(f"{label} doit être un objet YAML.")
    return value


def _strings(value: Any, label: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        raise RuleRegistryError(f"{label} doit être une liste de chaînes non vides.")
    if len(value) != len(set(value)):
        raise RuleRegistryError(f"Entrée dupliquée dans {label}.")
    if not allow_empty and not value:
        raise RuleRegistryError(f"{label} ne peut pas être vide.")
    return tuple(value)


def _pair_entries(value: Any, label: str) -> frozenset[tuple[str, str]]:
    if not isinstance(value, list):
        raise RuleRegistryError(f"{label} doit être une liste.")
    entries: set[tuple[str, str]] = set()
    for index, raw in enumerate(value):
        item = _mapping(raw, f"{label}[{index}]")
        if set(item) != {"module", "method"}:
            raise RuleRegistryError(
                f"{label}[{index}] exige exactement les clés module et method."
            )
        module = item["module"]
        method = item["method"]
        if (
            not isinstance(module, str) or not module.strip()
            or not isinstance(method, str) or not method.strip()
        ):
            raise RuleRegistryError(f"{label}[{index}] contient un module ou une méthode invalide.")
        pair = (module, method)
        if pair in entries:
            raise RuleRegistryError(f"Entrée dupliquée dans {label}: {module}.{method}.")
        entries.add(pair)
    return frozenset(entries)


def _method_indexes(value: Any, label: str) -> dict[str, int]:
    methods = _mapping(value, label)
    result: dict[str, int] = {}
    for method, argument_index in methods.items():
        if (
            not method.strip()
            or isinstance(argument_index, bool)
            or not isinstance(argument_index, int)
            or argument_index < 0
        ):
            raise RuleRegistryError(f"Index d'argument invalide dans {label}.{method}.")
        result[method] = argument_index
    if not result:
        raise RuleRegistryError(f"{label} ne peut pas être vide.")
    return result


def _parse_response_sink(
    raw: Any, label: str
) -> tuple[tuple[str, str], HtmlResponseSinkSpec]:
    item = _mapping(raw, label)
    allowed = {
        "module", "method", "body_index", "body_keywords",
        "content_type_keywords", "non_html_prefixes", "require_html_media_type",
    }
    unknown = set(item) - allowed
    if unknown:
        raise RuleRegistryError(f"Clé inconnue dans {label}: {', '.join(sorted(unknown))}.")
    module = item.get("module")
    method = item.get("method")
    body_index = item.get("body_index", 0)
    if (
        not isinstance(module, str) or not module.strip()
        or not isinstance(method, str) or not method.strip()
    ):
        raise RuleRegistryError(f"{label} exige un module et une méthode valides.")
    if isinstance(body_index, bool) or not isinstance(body_index, int) or body_index < 0:
        raise RuleRegistryError(f"{label}.body_index doit être un entier positif ou nul.")
    body_keywords = _strings(
        item.get("body_keywords", []), f"{label}.body_keywords", allow_empty=True
    )
    content_keywords = _strings(
        item.get("content_type_keywords", []),
        f"{label}.content_type_keywords", allow_empty=True,
    )
    non_html = _strings(
        item.get("non_html_prefixes", []), f"{label}.non_html_prefixes", allow_empty=True
    )
    require_html = item.get("require_html_media_type", False)
    if not isinstance(require_html, bool):
        raise RuleRegistryError(f"{label}.require_html_media_type doit être booléen.")
    return (module, method), HtmlResponseSinkSpec(
        body_index=body_index,
        body_keywords=body_keywords,
        content_type_keywords=content_keywords,
        non_html_prefixes=non_html,
        require_html_media_type=require_html,
    )


def _parse_registry(document: Any) -> RuleRegistry:
    root = _mapping(document, "racine")
    if set(root) != {"version", "frameworks", "libraries"}:
        raise RuleRegistryError("La racine YAML exige exactement version, frameworks et libraries.")
    if isinstance(root["version"], bool) or root["version"] != 1:
        raise RuleRegistryError(f"Version de règles non prise en charge : {root['version']!r}.")

    frameworks = _mapping(root["frameworks"], "frameworks")
    expected_frameworks = {"django", "flask", "fastapi", "aiohttp"}
    if set(frameworks) != expected_frameworks:
        raise RuleRegistryError("Catalogue de flux invalide : frameworks incomplets ou inconnus.")

    request_fields: set[str] = set()
    response_sinks: dict[tuple[str, str], HtmlResponseSinkSpec] = {}
    escape_sanitizers: set[tuple[str, str]] = set()
    format_sanitizers: dict[tuple[str, str], int] = {}

    for framework, raw in frameworks.items():
        config = _mapping(raw, f"frameworks.{framework}")
        allowed = {
            "request_fields", "html_response_sinks",
            "html_escape_sanitizers", "html_format_sanitizers",
        }
        unknown = set(config) - allowed
        if unknown:
            raise RuleRegistryError(
                f"Clés inconnues dans frameworks.{framework}: {', '.join(sorted(unknown))}."
            )
        if "request_fields" not in config:
            raise RuleRegistryError(f"request_fields manquant pour {framework}.")
        request_fields.update(
            _strings(config["request_fields"], f"frameworks.{framework}.request_fields")
        )
        raw_response_sinks = config.get("html_response_sinks", [])
        if not isinstance(raw_response_sinks, list):
            raise RuleRegistryError(
                f"frameworks.{framework}.html_response_sinks doit être une liste."
            )
        for index, raw_sink in enumerate(raw_response_sinks):
            pair, spec = _parse_response_sink(
                raw_sink, f"frameworks.{framework}.html_response_sinks[{index}]"
            )
            if pair in response_sinks:
                raise RuleRegistryError(
                    f"Puits de réponse HTML dupliqué : {pair[0]}.{pair[1]}."
                )
            response_sinks[pair] = spec

        escape_sanitizers.update(
            _pair_entries(
                config.get("html_escape_sanitizers", []),
                f"frameworks.{framework}.html_escape_sanitizers",
            )
        )
        raw_format = config.get("html_format_sanitizers", [])
        if not isinstance(raw_format, list):
            raise RuleRegistryError(
                f"frameworks.{framework}.html_format_sanitizers doit être une liste."
            )
        for index, raw_sanitizer in enumerate(raw_format):
            item = _mapping(
                raw_sanitizer, f"frameworks.{framework}.html_format_sanitizers[{index}]"
            )
            if set(item) != {"module", "method", "format_arg"}:
                raise RuleRegistryError(
                    "Un assainisseur format doit définir module, method et format_arg."
                )
            module, method, argument = item["module"], item["method"], item["format_arg"]
            if (
                not isinstance(module, str) or not module.strip()
                or not isinstance(method, str) or not method.strip()
            ):
                raise RuleRegistryError("Module/méthode invalide pour un assainisseur format.")
            if isinstance(argument, bool) or not isinstance(argument, int) or argument < 0:
                raise RuleRegistryError("format_arg doit être un entier positif ou nul.")
            pair = (module, method)
            if pair in format_sanitizers:
                raise RuleRegistryError(f"Assainisseur format dupliqué : {module}.{method}.")
            format_sanitizers[pair] = argument

    libraries = _mapping(root["libraries"], "libraries")
    allowed_libraries = {
        "http_sinks", "http_client_factories", "http_client_sinks", "sql_sinks",
        "html_escape_sanitizers", "html_format_sanitizers", "unsafe_html_sinks",
        "template_string_sinks", "jinja_environments",
    }
    unknown_libraries = set(libraries) - allowed_libraries
    if unknown_libraries:
        raise RuleRegistryError(
            f"Clés inconnues dans libraries: {', '.join(sorted(unknown_libraries))}."
        )

    http_sinks: dict[tuple[str, str], HttpSinkSpec] = {}
    raw_http = libraries.get("http_sinks", [])
    if not isinstance(raw_http, list):
        raise RuleRegistryError("libraries.http_sinks doit être une liste.")
    for index, raw in enumerate(raw_http):
        item = _mapping(raw, f"libraries.http_sinks[{index}]")
        if (
            set(item) - {"module", "methods", "keyword_names"}
            or "module" not in item or "methods" not in item
        ):
            raise RuleRegistryError(f"libraries.http_sinks[{index}] exige module et methods.")
        module = item["module"]
        if not isinstance(module, str) or not module.strip():
            raise RuleRegistryError(f"Module HTTP invalide à l'entrée {index}.")
        keyword_names = _strings(
            item.get("keyword_names", ["url", "uri", "host"]),
            f"libraries.http_sinks[{index}].keyword_names",
        )
        for method, argument_index in _method_indexes(
            item["methods"], f"libraries.http_sinks[{index}].methods"
        ).items():
            pair = (module, method)
            if pair in http_sinks:
                raise RuleRegistryError(f"Puits HTTP dupliqué : {module}.{method}.")
            http_sinks[pair] = HttpSinkSpec(argument_index, keyword_names)

    factories: dict[tuple[str, str], str] = {}
    raw_factories = libraries.get("http_client_factories", [])
    if not isinstance(raw_factories, list):
        raise RuleRegistryError("libraries.http_client_factories doit être une liste.")
    for index, raw in enumerate(raw_factories):
        item = _mapping(raw, f"libraries.http_client_factories[{index}]")
        if set(item) != {"module", "method", "client_type"}:
            raise RuleRegistryError(
                "Une fabrique de client exige module, method et client_type."
            )
        module, method, client_type = item["module"], item["method"], item["client_type"]
        if not all(
            isinstance(value, str) and value.strip()
            for value in (module, method, client_type)
        ):
            raise RuleRegistryError("Fabrique de client HTTP invalide.")
        pair = (module, method)
        if pair in factories:
            raise RuleRegistryError(f"Fabrique HTTP dupliquée : {module}.{method}.")
        factories[pair] = client_type

    client_sinks: dict[tuple[str, str], HttpSinkSpec] = {}
    raw_client_sinks = libraries.get("http_client_sinks", [])
    if not isinstance(raw_client_sinks, list):
        raise RuleRegistryError("libraries.http_client_sinks doit être une liste.")
    for index, raw in enumerate(raw_client_sinks):
        item = _mapping(raw, f"libraries.http_client_sinks[{index}]")
        if set(item) != {"client_type", "methods"}:
            raise RuleRegistryError("Un groupe de puits client exige client_type et methods.")
        client_type = item["client_type"]
        if not isinstance(client_type, str) or not client_type.strip():
            raise RuleRegistryError("Type de client HTTP invalide.")
        for method, argument_index in _method_indexes(
            item["methods"], f"libraries.http_client_sinks[{index}].methods"
        ).items():
            pair = (client_type, method)
            if pair in client_sinks:
                raise RuleRegistryError(f"Puits client HTTP dupliqué : {client_type}.{method}.")
            client_sinks[pair] = HttpSinkSpec(argument_index)

    sql_sinks = frozenset(_strings(libraries.get("sql_sinks", []), "libraries.sql_sinks"))
    escape_sanitizers.update(
        _pair_entries(
            libraries.get("html_escape_sanitizers", []),
            "libraries.html_escape_sanitizers",
        )
    )

    raw_library_formats = libraries.get("html_format_sanitizers", [])
    if not isinstance(raw_library_formats, list):
        raise RuleRegistryError("libraries.html_format_sanitizers doit être une liste.")
    for index, raw in enumerate(raw_library_formats):
        item = _mapping(raw, f"libraries.html_format_sanitizers[{index}]")
        if set(item) != {"module", "method", "format_arg"}:
            raise RuleRegistryError(
                "Un assainisseur format exige module, method et format_arg."
            )
        module, method, argument = item["module"], item["method"], item["format_arg"]
        if (
            not isinstance(module, str) or not module.strip()
            or not isinstance(method, str) or not method.strip()
        ):
            raise RuleRegistryError("Module/méthode invalide pour un assainisseur format.")
        if isinstance(argument, bool) or not isinstance(argument, int) or argument < 0:
            raise RuleRegistryError("format_arg doit être un entier positif ou nul.")
        pair = (module, method)
        if pair in format_sanitizers:
            raise RuleRegistryError(f"Assainisseur format dupliqué : {module}.{method}.")
        format_sanitizers[pair] = argument

    unsafe_sinks = _pair_entries(
        libraries.get("unsafe_html_sinks", []), "libraries.unsafe_html_sinks"
    )
    template_sinks = _pair_entries(
        libraries.get("template_string_sinks", []), "libraries.template_string_sinks"
    )

    jinja_environments: set[tuple[str, str]] = set()
    raw_jinja = libraries.get("jinja_environments", [])
    if not isinstance(raw_jinja, list):
        raise RuleRegistryError("libraries.jinja_environments doit être une liste.")
    for index, raw in enumerate(raw_jinja):
        item = _mapping(raw, f"libraries.jinja_environments[{index}]")
        if set(item) != {"module", "methods"}:
            raise RuleRegistryError("Un environnement Jinja exige module et methods.")
        module = item["module"]
        if not isinstance(module, str) or not module.strip():
            raise RuleRegistryError("Module Jinja invalide.")
        for method in _strings(
            item["methods"], f"libraries.jinja_environments[{index}].methods"
        ):
            pair = (module, method)
            if pair in jinja_environments:
                raise RuleRegistryError(f"Environnement Jinja dupliqué : {module}.{method}.")
            jinja_environments.add(pair)

    return RuleRegistry(
        request_fields=frozenset(request_fields),
        http_sinks=http_sinks,
        http_client_factories=factories,
        http_client_sinks=client_sinks,
        sql_sinks=sql_sinks,
        html_escape_sanitizers=frozenset(escape_sanitizers),
        html_format_sanitizers=format_sanitizers,
        unsafe_html_sinks=unsafe_sinks,
        template_string_sinks=template_sinks,
        jinja_environments=frozenset(jinja_environments),
        html_response_sinks=response_sinks,
    )


def load_rule_registry(path: str | Path) -> RuleRegistry:
    """Load and validate YAML rules without evaluating any code."""
    rule_path = Path(path)
    try:
        document = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise RuleRegistryError(
            f"Impossible de lire le fichier de règles {rule_path}: {exc}"
        ) from exc
    except yaml.YAMLError as exc:
        raise RuleRegistryError(f"YAML de règles invalide ({rule_path}): {exc}") from exc
    return _parse_registry(document)


@lru_cache(maxsize=8)
def get_rule_registry(path: str | None = None) -> RuleRegistry:
    """Return the packaged registry or a validated custom YAML registry."""
    configured = path or os.environ.get("CEDJSCAN_RULES_FILE")
    rule_path = Path(configured) if configured else _DEFAULT_RULES_PATH
    return load_rule_registry(rule_path)
