"""Rule handlers used by the AST visitor's call dispatcher."""

from __future__ import annotations

import ast
import re

from .flow_rules import FLOW_RULES
from .rule_constants import SECRET_NAMES, SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SQL_SINKS


class _CallRulesMixin:
    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        module, method = self._call_target(func)
        self._analyze_instance_method(node)
        self._check_call_crypto_archive(node, func, module, method)
        self._check_call_data_flow_network(node, func, module, method)
        self._check_call_xml_cookie_command(node, func, module, method)
        self._check_call_output_deserialization(node, func, module, method)
        self.generic_visit(node)

    def _is_gravatar_hash_compatibility_use(self, node: ast.Call) -> bool:
        """Recognize an MD5 digest used specifically as a Gravatar image identifier."""
        function = getattr(self, "_active_function", None)
        if function is None:
            return False

        digest_names: set[str] = set()
        for statement in function.body:
            value = (
                statement.value
                if isinstance(statement, (ast.Assign, ast.AnnAssign))
                else None
            )
            if value is None or not any(item is node for item in ast.walk(value)):
                continue
            targets = (
                statement.targets if isinstance(statement, ast.Assign)
                else [statement.target]
            )
            digest_names.update(
                target.id for target in targets if isinstance(target, ast.Name)
            )

        if not digest_names:
            return False

        for item in ast.walk(function):
            if not isinstance(item, ast.JoinedStr):
                continue
            literal = "".join(
                value.value for value in item.values
                if isinstance(value, ast.Constant) and isinstance(value.value, str)
            )
            if "gravatar.com/avatar/" not in literal:
                continue
            if any(
                isinstance(value, ast.FormattedValue)
                and isinstance(value.value, ast.Name)
                and value.value.id in digest_names
                for value in item.values
            ):
                return True
        return False

    def _check_call_crypto_archive(
        self, node: ast.Call, func: ast.AST, module: str | None, method: str | None
    ) -> None:
        self._check_insecure_random(node, module, method)
        self._check_weak_hash(node, module, method)
        self._check_legacy_tls(node, module, method)
        self._check_jwt_verification(node, module, method)
        self._check_unsigned_jwt(node, module, method)
        self._check_tar_extraction(node, func, module, method)

    def _check_insecure_random(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if (
            self._security_sensitive_assignment
            and module == "random"
            and method in {
                "random", "randint", "randrange", "choice",
                "choices", "getrandbits", "uniform",
            }
        ):
            self._flag(
                node, "CRYPTO-002", SEV_HIGH,
                f"random.{method}() est utilisé pour produire une valeur liée à la sécurité ; le générateur n'est pas cryptographiquement sûr.",
                "Utiliser secrets.token_urlsafe(), secrets.token_bytes(), secrets.randbelow() ou os.urandom() selon le besoin.",
            )

    def _check_weak_hash(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if module != "hashlib" or method not in {"md5", "sha1"}:
            return
        used_for_security = next(
            (keyword.value for keyword in node.keywords if keyword.arg == "usedforsecurity"),
            None,
        )
        explicitly_non_security = (
            isinstance(used_for_security, ast.Constant)
            and used_for_security.value is False
        )
        if explicitly_non_security or self._is_gravatar_hash_compatibility_use(node):
            return
        self._flag(
            node, "CRYPTO-001", SEV_MEDIUM,
            f"Utilisation de hashlib.{method} : cet algorithme n'est pas adapté à un usage cryptographique de sécurité.",
            "Pour les empreintes de sécurité, préférer SHA-256 ou SHA-3. Pour les mots de passe, utiliser une fonction dédiée comme Argon2id, scrypt ou PBKDF2.",
        )

    def _is_legacy_ssl_protocol(self, argument: ast.AST) -> bool:
        legacy_protocols = {
            "PROTOCOL_SSLv2", "PROTOCOL_SSLv3",
            "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1",
        }
        if isinstance(argument, ast.Attribute) and argument.attr in legacy_protocols:
            return (
                isinstance(argument.value, ast.Name)
                and self.module_aliases.get(argument.value.id, argument.value.id) == "ssl"
            )
        if isinstance(argument, ast.Name):
            return self.imported_names.get(argument.id) in {
                f"ssl.{protocol}" for protocol in legacy_protocols
            }
        return False

    def _check_legacy_tls(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if module != "ssl" or method != "SSLContext":
            return
        if any(self._is_legacy_ssl_protocol(argument) for argument in node.args[:1]):
            self._flag(
                node, "TLS-003", SEV_HIGH,
                "Création d'un contexte avec une version SSL/TLS obsolète et vulnérable.",
                "Utiliser ssl.create_default_context() ou ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) et définir une version minimale moderne si nécessaire.",
            )

    def _jwt_verification_disabled(self, node: ast.Call) -> bool:
        verify_disabled = any(
            keyword.arg == "verify"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is False
            for keyword in node.keywords
        )
        options = next(
            (keyword.value for keyword in node.keywords if keyword.arg == "options"),
            None,
        )
        if not isinstance(options, ast.Dict):
            return verify_disabled
        return verify_disabled or any(
            isinstance(key, ast.Constant)
            and key.value == "verify_signature"
            and isinstance(value, ast.Constant)
            and value.value is False
            for key, value in zip(options.keys, options.values)
        )

    def _check_jwt_verification(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if module == "jwt" and method == "decode" and self._jwt_verification_disabled(node):
            self._flag(
                node, "JWT-001", SEV_CRITICAL,
                "Le décodage JWT désactive explicitement la vérification de signature.",
                "Ne jamais désactiver verify_signature pour un jeton non fiable ; vérifier la signature avec une liste d'algorithmes autorisés et une clé de confiance.",
            )

    def _jwt_uses_none_algorithm(self, node: ast.Call) -> bool:
        for keyword in node.keywords:
            if keyword.arg not in {"algorithm", "algorithms"}:
                continue
            value = keyword.value
            candidates = value.elts if isinstance(value, (ast.List, ast.Tuple)) else [value]
            if any(
                isinstance(candidate, ast.Constant)
                and isinstance(candidate.value, str)
                and candidate.value.lower() == "none"
                for candidate in candidates
            ):
                return True
        return False

    def _check_unsigned_jwt(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if module != "jwt" or method not in {"encode", "decode"}:
            return
        if self._jwt_uses_none_algorithm(node):
            self._flag(
                node, "JWT-002", SEV_HIGH,
                "L'algorithme JWT non signé « none » est explicitement configuré.",
                "Refuser l'algorithme none et imposer un algorithme de signature fort et explicitement autorisé, par exemple HS256 ou RS256 selon votre gestion des clés.",
            )

    def _is_tar_extraction(
        self, func: ast.AST, module: str | None, method: str | None
    ) -> bool:
        if module == "tarfile" and method in {"extract", "extractall"}:
            return True
        if not isinstance(func, ast.Attribute) or func.attr not in {"extract", "extractall"}:
            return False
        if isinstance(func.value, ast.Name):
            return func.value.id in self.tar_archive_names
        if isinstance(func.value, ast.Call):
            return self._call_target(func.value.func) == ("tarfile", "open")
        return False

    def _check_tar_extraction(
        self, node: ast.Call, func: ast.AST, module: str | None, method: str | None
    ) -> None:
        if not self._is_tar_extraction(func, module, method):
            return
        extraction_filter = next(
            (keyword.value for keyword in node.keywords if keyword.arg == "filter"),
            None,
        )
        safe_filter = (
            isinstance(extraction_filter, ast.Constant)
            and extraction_filter.value == "data"
        )
        if not safe_filter:
            self._flag(
                node, "ARCHIVE-001", SEV_HIGH,
                "Extraction TAR sans filtre de sécurité explicite : des chemins ou liens malveillants peuvent écrire hors du dossier cible sur les versions Python concernées.",
                "Utiliser extractall(..., filter='data') ou extract(..., filter='data') et valider séparément la destination d'extraction.",
            )

    def _update_dynamic_sql_mapping(
        self, node: ast.Call, container_name: str
    ) -> None:
        updated_keys: set[str | int] = set()
        items = self.dynamic_sql_container_items.setdefault(container_name, {})
        if node.args:
            source = node.args[0]
            if isinstance(source, ast.Dict):
                self._merge_literal_sql_mapping(source, items, updated_keys)
            elif isinstance(source, ast.Name):
                self._merge_named_sql_mapping(source.id, items, updated_keys)
        self._merge_keyword_sql_mapping(node, items, updated_keys)
        if updated_keys:
            self.known_sql_container_keys.setdefault(container_name, set()).update(updated_keys)

    def _merge_literal_sql_mapping(
        self,
        source: ast.Dict,
        items: dict[str | int, str],
        updated_keys: set[str | int],
    ) -> None:
        for key_node, value in zip(source.keys, source.values):
            if not isinstance(key_node, ast.Constant) or not isinstance(key_node.value, (str, int)):
                continue
            key = key_node.value
            updated_keys.add(key)
            kind = self._dynamic_sql_kind(value)
            if kind:
                items[key] = kind
            else:
                items.pop(key, None)

    def _merge_named_sql_mapping(
        self,
        source_name: str,
        items: dict[str | int, str],
        updated_keys: set[str | int],
    ) -> None:
        source_keys = self.known_sql_container_keys.get(source_name, set())
        updated_keys.update(source_keys)
        source_items = self.dynamic_sql_container_items.get(source_name, {})
        for key in updated_keys:
            kind = source_items.get(key)
            if kind:
                items[key] = kind
            else:
                items.pop(key, None)

    def _merge_keyword_sql_mapping(
        self,
        node: ast.Call,
        items: dict[str | int, str],
        updated_keys: set[str | int],
    ) -> None:
        for keyword in node.keywords:
            if keyword.arg is None:
                continue
            updated_keys.add(keyword.arg)
            kind = self._dynamic_sql_kind(keyword.value)
            if kind:
                items[keyword.arg] = kind
            else:
                items.pop(keyword.arg, None)

    def _setdefault_dynamic_sql_mapping(
        self, node: ast.Call, container_name: str
    ) -> None:
        if not node.args:
            return
        key_node = node.args[0]
        if not isinstance(key_node, ast.Constant) or not isinstance(key_node.value, (str, int)):
            return
        key = key_node.value
        known_keys = self.known_sql_container_keys.setdefault(container_name, set())
        if key in known_keys:
            return
        known_keys.add(key)
        if len(node.args) < 2:
            return
        kind = self._dynamic_sql_kind(node.args[1])
        if kind:
            self.dynamic_sql_container_items.setdefault(container_name, {})[key] = kind

    def _track_dynamic_sql_container_mutation(
        self, node: ast.Call, func: ast.AST
    ) -> None:
        if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
            return
        container_name = func.value.id
        if func.attr == "update":
            self._update_dynamic_sql_mapping(node, container_name)
        elif func.attr == "setdefault":
            self._setdefault_dynamic_sql_mapping(node, container_name)

    def _propagate_function_taint(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        imported = self.external_function_taint_summaries.get((module or "", method or ""), [])
        local = self.function_taint_summaries.get(method or "", []) if module is None else []
        for summary in [*local, *imported]:
            index = summary["index"]
            argument = node.args[index] if index < len(node.args) else None
            if argument is None:
                argument = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == summary["name"]),
                    None,
                )
            if argument is None:
                continue
            if self._contains_request_path(argument):
                for finding in summary["path_findings"]:
                    self._flag(node, finding.rule, finding.severity, finding.message, finding.fix)
            if self._contains_dynamic_sql(argument):
                for finding in summary["sql_findings"]:
                    self._flag(node, finding.rule, finding.severity, finding.message, finding.fix)

    def _direct_http_destination(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> tuple[bool, ast.AST | None]:
        index = FLOW_RULES.http_methods_for(module or "").get(method or "")
        if index is None:
            return False, None
        return True, node.args[index] if len(node.args) > index else None

    def _named_client_http_destination(
        self, node: ast.Call, func: ast.AST, method: str | None
    ) -> tuple[bool, ast.AST | None]:
        if not isinstance(func, ast.Attribute):
            return False, None
        if isinstance(func.value, ast.Name) and func.value.id in self.http_client_types:
            client_type = self.http_client_types[func.value.id]
        elif (
            isinstance(func.value, ast.Attribute)
            and ast.unparse(func.value) in self.http_client_attrs
        ):
            client_type = self.http_client_attrs[ast.unparse(func.value)]
        else:
            return False, None
        index = FLOW_RULES.http_methods_for(client_type.rpartition(".")[0]).get(method or "")
        return (True, node.args[index] if len(node.args) > index else None) if index is not None else (False, None)

    def _factory_client_http_destination(
        self, node: ast.Call, func: ast.AST, method: str | None
    ) -> tuple[bool, ast.AST | None]:
        if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Call):
            return False, None
        receiver_module, receiver_method = self._call_target(func.value.func)
        factory = (receiver_module or "", receiver_method or "")
        if factory not in FLOW_RULES.http_client_factories:
            return False, None
        index = FLOW_RULES.http_methods_for(receiver_module or "").get(method or "")
        return (True, node.args[index] if len(node.args) > index else None) if index is not None else (False, None)

    def _http_sink_destination(
        self, node: ast.Call, func: ast.AST, module: str | None, method: str | None
    ) -> tuple[bool, ast.AST | None]:
        is_sink, destination = self._direct_http_destination(node, module, method)
        if is_sink:
            return is_sink, destination
        is_sink, destination = self._named_client_http_destination(node, func, method)
        if is_sink:
            return is_sink, destination
        return self._factory_client_http_destination(node, func, method)

    def _check_ssrf_sink(
        self, node: ast.Call, func: ast.AST, module: str | None, method: str | None
    ) -> None:
        is_sink, destination = self._http_sink_destination(node, func, module, method)
        if not is_sink:
            return
        for keyword in node.keywords:
            if keyword.arg in FLOW_RULES.http_sink_keywords:
                destination = keyword.value
                break
        if destination is None or not self._contains_request_path(destination):
            return
        self._flag(
            node, "SSRF-001", SEV_HIGH,
            "Une URL contrôlée par une donnée de requête est transmise à un client HTTP ; une requête vers un service interne ou une adresse non prévue est possible.",
            "Appliquer une liste d'hôtes autorisés, valider le schéma et l'adresse résolue, bloquer les plages privées/métadonnées selon le besoin et contrôler les redirections.",
        )

    @staticmethod
    def _is_redirect_api(module: str | None, method: str | None) -> bool:
        return (
            module in {"flask", "django.shortcuts"} and method == "redirect"
        ) or (
            module == "django.http" and method == "HttpResponseRedirect"
        ) or (
            module in {"starlette.responses", "fastapi.responses"}
            and method == "RedirectResponse"
        )

    @staticmethod
    def _redirect_destination(node: ast.Call) -> ast.AST | None:
        destination = node.args[0] if node.args else None
        for keyword in node.keywords:
            if keyword.arg in {"location", "url"}:
                destination = keyword.value
                break
        return destination

    def _check_open_redirect(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if not self._is_redirect_api(module, method):
            return
        destination = self._redirect_destination(node)
        if destination is None:
            return
        local_route_builder = (
            isinstance(destination, ast.Call)
            and self._call_target(destination.func) in {
                ("flask", "url_for"), ("django.urls", "reverse")
            }
        )
        if (
            local_route_builder
            or not self._contains_request_path(destination)
            or self._has_safe_redirect_validation(destination)
        ):
            return
        self._flag(
            node, "REDIR-001", SEV_MEDIUM,
            "La destination d'une redirection dépend d'une donnée de requête ; un contrôle du seul netloc ne valide pas le schéma et peut laisser passer une destination dangereuse.",
            "Pour une redirection relative, vérifier que scheme et netloc sont tous deux vides après parsing ; sinon, n'accepter que http/https et des hôtes explicitement autorisés avant la redirection.",
        )

    def _check_call_data_flow_network(
        self, node: ast.Call, func: ast.AST, module: str | None, method: str | None
    ) -> None:
        self._track_dynamic_sql_container_mutation(node, func)
        self._propagate_function_taint(node, module, method)
        self._check_untrusted_file_path(node, module, method)
        self._check_ssrf_sink(node, func, module, method)
        self._check_open_redirect(node, module, method)


    @staticmethod
    def _redirect_refers_to_destination(
        destination: ast.AST, expression: ast.AST
    ) -> bool:
        if isinstance(destination, ast.Name):
            return any(
                isinstance(item, ast.Name) and item.id == destination.id
                for item in ast.walk(expression)
            )
        target = ast.dump(destination, include_attributes=False)
        return any(
            ast.dump(item, include_attributes=False) == target
            for item in ast.walk(expression)
        )

    @staticmethod
    def _redirect_branch_rejects(
        statements: list[ast.stmt], destination_name: str | None
    ) -> bool:
        for statement in statements:
            if isinstance(statement, (ast.Return, ast.Raise)):
                return True
            if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
                func = statement.value.func
                if isinstance(func, ast.Name) and func.id in {"abort", "deny", "forbidden"}:
                    return True
            if destination_name and isinstance(statement, ast.Assign):
                if any(
                    isinstance(target, ast.Name) and target.id == destination_name
                    for target in statement.targets
                ):
                    return True
        return False

    def _redirect_safe_helper_guard(
        self, statement: ast.If, destination: ast.AST, destination_name: str | None
    ) -> bool:
        for call in (item for item in ast.walk(statement.test) if isinstance(item, ast.Call)):
            module, name = self._call_target(call.func)
            safe_helper = (
                name == "url_has_allowed_host_and_scheme"
                and module in {"django.utils.http", None}
            )
            if not safe_helper or not self._redirect_refers_to_destination(destination, call):
                continue
            negated = (
                isinstance(statement.test, ast.UnaryOp)
                and isinstance(statement.test.op, ast.Not)
            )
            if negated and self._redirect_branch_rejects(statement.body, destination_name):
                return True
        return False

    def _redirect_relative_only_guard(
        self, statement: ast.If, destination: ast.AST, destination_name: str | None
    ) -> bool:
        test_attributes = {
            item.attr for item in ast.walk(statement.test)
            if isinstance(item, ast.Attribute)
        }
        return (
            isinstance(statement.test, ast.BoolOp)
            and isinstance(statement.test.op, ast.Or)
            and {"scheme", "netloc"} <= test_attributes
            and self._redirect_refers_to_destination(destination, statement.test)
            and self._redirect_branch_rejects(statement.body, destination_name)
        )

    def _redirect_allowlist_comparison_guard(
        self, statement: ast.If, destination: ast.AST, destination_name: str | None
    ) -> bool:
        for comparison in (
            item for item in ast.walk(statement.test) if isinstance(item, ast.Compare)
        ):
            if not self._redirect_refers_to_destination(destination, comparison):
                continue
            sides = [comparison.left, *comparison.comparators]
            host_expression = next(
                (
                    side for side in sides
                    if isinstance(side, ast.Attribute)
                    and side.attr in {"hostname", "netloc"}
                ),
                None,
            )
            if host_expression is None:
                continue
            other_sides = [side for side in sides if side is not host_expression]
            has_allowlist = any(
                (
                    isinstance(side, ast.Name)
                    and any(token in side.id.lower() for token in ("allowed", "trusted", "host"))
                )
                or (
                    isinstance(side, ast.Call)
                    and isinstance(side.func, ast.Attribute)
                    and side.func.attr == "get_host"
                )
                for side in other_sides
            )
            rejects = any(isinstance(op, (ast.NotIn, ast.NotEq)) for op in comparison.ops)
            if (
                has_allowlist and rejects
                and self._redirect_branch_rejects(statement.body, destination_name)
            ):
                return True
        return False

    def _has_safe_redirect_validation(self, destination: ast.AST) -> bool:
        """Recognize rejecting allowlist or relative-only guards for redirects."""
        function = getattr(self, "_active_function", None)
        if function is None:
            return False
        destination_name = destination.id if isinstance(destination, ast.Name) else None
        for statement in function.body:
            if not isinstance(statement, ast.If):
                continue
            if self._redirect_safe_helper_guard(statement, destination, destination_name):
                return True
            if self._redirect_relative_only_guard(statement, destination, destination_name):
                return True
            if self._redirect_allowlist_comparison_guard(
                statement, destination, destination_name
            ):
                return True
        return False


    def _check_xml_external_entities(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if method == "setFeature" and len(node.args) >= 2:
            feature, enabled = node.args[0], node.args[1]
            if (
                self._is_external_entity_feature(feature)
                and isinstance(enabled, ast.Constant)
                and enabled.value is True
            ):
                self._flag(
                    node, "XXE-001", SEV_HIGH,
                    "Le parseur XML active les entités externes SAX ; un document XML non fiable peut provoquer une lecture de ressources locales ou des requêtes externes.",
                    "Désactiver les entités externes et utiliser un parseur durci, par exemple defusedxml, pour traiter les documents non fiables.",
                )
        if method not in {"XMLParser", "XMLPullParser"} or module not in {"lxml.etree", "etree"}:
            return
        dangerous_options = {"resolve_entities", "load_dtd"}
        if any(
            keyword.arg in dangerous_options
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        ):
            self._flag(
                node, "XXE-001", SEV_HIGH,
                "Le parseur lxml active explicitement la résolution d'entités ou le chargement des DTD ; un XML non fiable peut accéder à des ressources locales ou externes.",
                "Désactiver resolve_entities et load_dtd, activer no_network et utiliser defusedxml lorsque c'est possible.",
            )

    def _cookie_dict_for_name(self, name: str) -> ast.Dict | None:
        function = getattr(self, "_active_function", None)
        if function is None:
            return None
        for statement in function.body:
            if isinstance(statement, ast.Assign):
                names = {
                    target.id for target in statement.targets if isinstance(target, ast.Name)
                }
                if name in names and isinstance(statement.value, ast.Dict):
                    return statement.value
            if (
                isinstance(statement, ast.AnnAssign)
                and isinstance(statement.target, ast.Name)
                and statement.target.id == name
                and isinstance(statement.value, ast.Dict)
            ):
                return statement.value
        return None

    def _cookie_option_expression(
        self, expression: ast.AST, option: str, seen: set[str] | None = None
    ) -> ast.AST | None:
        visited = set() if seen is None else seen
        if isinstance(expression, ast.Dict):
            for key, value in zip(expression.keys, expression.values):
                if isinstance(key, ast.Constant) and key.value == option:
                    return value
            return None
        if not isinstance(expression, ast.Name) or expression.id in visited:
            return None
        dictionary = self._cookie_dict_for_name(expression.id)
        if dictionary is None:
            return None
        return self._cookie_option_expression(dictionary, option, visited | {expression.id})

    def _cookie_options(
        self, node: ast.Call
    ) -> tuple[ast.AST | None, dict[str, ast.AST]]:
        cookie_key = node.args[0] if node.args else None
        option_values: dict[str, ast.AST] = {}
        for keyword in node.keywords:
            if keyword.arg in {"key", "name"}:
                cookie_key = keyword.value
            elif keyword.arg is not None:
                option_values[keyword.arg] = keyword.value
            else:
                for option in ("secure", "httponly", "samesite"):
                    resolved = self._cookie_option_expression(keyword.value, option)
                    if resolved is not None:
                        option_values[option] = resolved
        return cookie_key, option_values

    @staticmethod
    def _is_sensitive_cookie(cookie_key: ast.AST | None) -> bool:
        if isinstance(cookie_key, ast.Constant) and isinstance(cookie_key.value, str):
            cookie_name = cookie_key.value.lower()
            return any(
                marker in cookie_name
                for marker in (
                    "session", "auth", "token", "userid", "user_id",
                    "jwt", "admin", "access", "refresh",
                )
            )
        if isinstance(cookie_key, ast.Attribute):
            return cookie_key.attr.upper() in {"SESSION_COOKIE_NAME", "SESSION_COOKIE"}
        if isinstance(cookie_key, ast.Name):
            return any(
                marker in cookie_key.id.lower()
                for marker in ("session", "auth", "token", "jwt", "access", "refresh")
            )
        return False

    def _check_cookie_attributes(self, node: ast.Call, method: str | None) -> None:
        if method != "set_cookie":
            return
        cookie_key, options = self._cookie_options(node)
        secure_value = options.get("secure")
        httponly_value = options.get("httponly")
        samesite_value = options.get("samesite")
        secure = isinstance(secure_value, ast.Constant) and secure_value.value is True
        httponly = isinstance(httponly_value, ast.Constant) and httponly_value.value is True
        samesite_none = (
            isinstance(samesite_value, ast.Constant)
            and isinstance(samesite_value.value, str)
            and samesite_value.value.lower() == "none"
        )
        if not self._is_sensitive_cookie(cookie_key):
            return
        cookie_name = ast.unparse(cookie_key) if cookie_key is not None else "inconnu"
        if samesite_none and not secure:
            self._flag(
                node, "COOKIE-002", SEV_MEDIUM,
                f"Le cookie sensible « {cookie_name} » utilise SameSite=None sans Secure.",
                "Définir secure=True lorsque SameSite=None est nécessaire ; sinon préférer SameSite=Lax ou Strict.",
            )
        if secure and httponly:
            return
        missing = []
        if not secure:
            missing.append("Secure")
        if not httponly:
            missing.append("HttpOnly")
        self._flag(
            node, "COOKIE-001", SEV_MEDIUM,
            f"Le cookie sensible « {cookie_name} » ne définit pas explicitement les attributs {' et '.join(missing)}.",
            "Définir secure=True et httponly=True pour les cookies d'authentification, puis choisir un SameSite adapté (Lax ou Strict lorsque possible).",
        )

    def _check_uploaded_file_save(self, node: ast.Call, func: ast.AST) -> None:
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "save"
            and self._contains_uploaded_file(func.value)
            and node.args
            and self._contains_unsafe_upload_filename(node.args[0])
        ):
            self._flag(
                node, "UPLOAD-001", SEV_HIGH,
                "Un fichier téléversé est enregistré avec un nom fourni par l'utilisateur sans assainissement détecté.",
                "Appliquer werkzeug.utils.secure_filename() au nom, générer si possible un nom de stockage côté serveur et vérifier que le chemin final reste dans le répertoire autorisé.",
            )

    def _sql_sink_argument(self, node: ast.Call) -> ast.AST | None:
        if node.args:
            return node.args[0]
        return next(
            (
                keyword.value for keyword in node.keywords
                if keyword.arg in {"sql", "query", "statement", "operation", "raw_query"}
            ),
            None,
        )

    def _check_sql_sink(self, node: ast.Call, method: str | None) -> None:
        if method not in SQL_SINKS:
            return
        argument = self._sql_sink_argument(node)
        kind = self._dynamic_sql_kind(argument) if argument is not None else None
        if kind == "f-string":
            self._flag(
                node, "SQLI-001", SEV_CRITICAL,
                "Requête SQL construite avec une f-string : injection SQL possible.",
                'Utiliser une requête paramétrée : cursor.execute("... WHERE id = %s", (valeur,)).',
            )
        elif kind == "concaténation/formatage":
            self._flag(
                node, "SQLI-002", SEV_CRITICAL,
                "Requête SQL construite par concaténation/formatage : injection SQL possible.",
                "Utiliser des paramètres de requête au lieu de concaténer la valeur.",
            )

    def _check_os_system(self, node: ast.Call, module: str | None, method: str | None) -> None:
        if module != "os" or method != "system":
            return
        command = node.args[0] if node.args else None
        if isinstance(command, ast.Constant) and isinstance(command.value, str):
            return
        self._flag(
            node, "CMD-001", SEV_CRITICAL,
            "os.system() exécute une commande shell dynamique : risque d'injection de commandes.",
            "Préférer subprocess.run([...], shell=False) avec une liste d'arguments.",
        )

    def _check_subprocess_shell(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if module != "subprocess" or method not in {
            "run", "Popen", "call", "check_call", "check_output"
        }:
            return
        shell_enabled = any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        )
        command = node.args[0] if node.args else next(
            (keyword.value for keyword in node.keywords if keyword.arg == "args"),
            None,
        )
        if not shell_enabled or (
            isinstance(command, ast.Constant) and isinstance(command.value, str)
        ):
            return
        self._flag(
            node, "CMD-002", SEV_HIGH,
            "subprocess avec shell=True et commande dynamique : injection de commandes possible.",
            "Garder shell=False et passer les arguments sous forme de liste.",
        )

    def _check_shell_apis(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if not (
            (module == "os" and method == "popen")
            or (module == "asyncio" and method == "create_subprocess_shell")
        ):
            return
        api_name = "os.popen()" if module == "os" else "asyncio.create_subprocess_shell()"
        self._flag(
            node, "CMD-003", SEV_HIGH,
            f"{api_name} lance une commande via un shell : risque d'injection de commandes.",
            "Éviter les API qui invoquent un shell ; préférer subprocess avec une liste d'arguments et shell=False.",
        )

    def _check_call_xml_cookie_command(
        self, node: ast.Call, func: ast.AST, module: str | None, method: str | None
    ) -> None:
        self._check_xml_external_entities(node, module, method)
        self._check_cookie_attributes(node, method)
        self._check_uploaded_file_save(node, func)
        self._check_sql_sink(node, method)
        self._check_os_system(node, module, method)
        self._check_subprocess_shell(node, module, method)
        self._check_shell_apis(node, module, method)


    def _check_html_response_sink(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        spec = FLOW_RULES.html_response_sinks.get((module or "", method or ""))
        if spec is None:
            return
        body = node.args[spec.body_index] if len(node.args) > spec.body_index else None
        for keyword in node.keywords:
            if keyword.arg in spec.body_keywords:
                body = keyword.value
                break
        response_type = next(
            (
                keyword.value for keyword in node.keywords
                if keyword.arg in spec.content_type_keywords
            ),
            None,
        )
        media_type = (
            response_type.value.lower()
            if isinstance(response_type, ast.Constant)
            and isinstance(response_type.value, str)
            else None
        )
        explicit_non_html = media_type is not None and any(
            media_type.startswith(prefix.lower()) for prefix in spec.non_html_prefixes
        )
        explicit_html = media_type is not None and media_type.startswith("text/html")
        if (
            body is not None
            and (not spec.require_html_media_type or explicit_html)
            and self._contains_unescaped_request_path(body)
            and not explicit_non_html
        ):
            self._flag(
                node, "XSS-003", SEV_HIGH,
                "Une donnée contrôlée par une requête est renvoyée directement dans une réponse susceptible d'être interprétée comme du HTML (XSS réfléchie).",
                "Échapper le contenu avec html.escape() ou markupsafe.escape(), ou utiliser un template avec échappement automatique ; définir un type de contenu non HTML si la réponse n'est pas destinée à afficher du HTML.",
            )

    def _check_unsafe_html_sink(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if not FLOW_RULES.is_unsafe_html_sink(module, method):
            return
        if method == "mark_safe":
            message = "mark_safe() désactive l'échappement automatique : XSS possible si le contenu est dynamique."
            fix = "Échapper les données ; utiliser format_html() lorsque c'est adapté."
        elif method == "Markup":
            message = "Markup() marque le contenu comme HTML sûr et désactive son échappement ; une donnée non fiable peut provoquer une XSS."
            fix = "Ne pas envelopper de données non fiables dans Markup(). Utiliser markupsafe.escape() ou laisser l'échappement automatique actif."
        else:
            message = "Cette API désactive l'échappement HTML et peut exposer une donnée non fiable à une XSS."
            fix = "Échapper les données avant de les marquer comme HTML sûr."
        self._flag(node, "XSS-001", SEV_HIGH, message, fix)

    def _check_template_string_sink(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if not FLOW_RULES.is_template_string_sink(module, method):
            return
        template = node.args[0] if node.args else None
        is_static = (
            isinstance(template, ast.Constant) and isinstance(template.value, str)
        ) or (
            isinstance(template, ast.Name) and template.id in self.static_template_names
        )
        has_safe_filter = (
            isinstance(template, ast.Constant)
            and isinstance(template.value, str)
            and re.search(r"\|\s*safe\b", template.value) is not None
        )
        if isinstance(template, ast.Name) and template.id in self.static_template_names:
            has_safe_filter = template.id in self.unsafe_template_names
        if is_static and not has_safe_filter:
            return
        message = (
            "Filtre |safe dans un modèle : contenu potentiellement non échappé (XSS)."
            if has_safe_filter else
            "Modèle de render_template_string() construit dynamiquement : injection de template (SSTI) possible."
        )
        self._flag(
            node, "XSS-002", SEV_HIGH, message,
            "Utiliser render_template() avec un fichier de template statique ; ne jamais construire le modèle à partir de données non fiables ni désactiver l'échappement.",
        )

    def _check_jinja_autoescape(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if not FLOW_RULES.is_jinja_environment(module, method):
            return
        autoescape = next(
            (keyword.value for keyword in node.keywords if keyword.arg == "autoescape"),
            None,
        )
        if isinstance(autoescape, ast.Constant) and autoescape.value is False:
            self._flag(
                node, "XSS-010", SEV_MEDIUM,
                "L'environnement Jinja2 désactive explicitement l'auto-échappement HTML.",
                "Activer autoescape=True ou utiliser select_autoescape pour les templates HTML/XML.",
            )

    def _check_yaml_deserialization(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if module != "yaml" or method not in {"load", "load_all", "unsafe_load", "unsafe_load_all"}:
            return
        safe_loaders = {("yaml", "SafeLoader"), ("yaml", "CSafeLoader")}
        safe = any(
            keyword.arg == "Loader" and self._call_target(keyword.value) in safe_loaders
            for keyword in node.keywords
        )
        if method in {"unsafe_load", "unsafe_load_all"} or not safe:
            self._flag(
                node, "DESER-001", SEV_HIGH,
                "Chargement YAML avec un chargeur non sûr ou sans Loader sûr : un document malveillant peut provoquer une désérialisation dangereuse.",
                "Utiliser yaml.safe_load() ou yaml.load(..., Loader=yaml.SafeLoader).",
            )

    def _check_tempfile_mktemp(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if module == "tempfile" and method == "mktemp":
            self._flag(
                node, "TMP-001", SEV_MEDIUM,
                "tempfile.mktemp() crée un nom temporaire sans réserver le fichier : une course peut permettre une substitution ou un accès à un fichier inattendu.",
                "Utiliser tempfile.mkstemp() ou tempfile.NamedTemporaryFile() afin de créer le fichier de manière atomique.",
            )

    def _check_pickle_deserializer(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        unsafe_deserializers = {
            "pickle": {"load", "loads"},
            "marshal": {"load", "loads"},
            "dill": {"load", "loads"},
            "cloudpickle": {"load", "loads"},
            "joblib": {"load"},
            "shelve": {"open"},
            "jsonpickle": {"decode"},
        }
        if module not in unsafe_deserializers or method not in unsafe_deserializers[module]:
            return
        api = f"{module}.{method}()"
        self._flag(
            node, "DESER-002", SEV_HIGH,
            f"{api} charge un format de sérialisation non sûr : un fichier ou flux malveillant peut provoquer l'exécution de code.",
            "Ne charger que des données provenant d'une source de confiance ; préférer JSON ou un format de données sans exécution d'objets.",
        )

    def _check_torch_deserialization(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if module != "torch" or method != "load":
            return
        weights_only = next(
            (keyword.value for keyword in node.keywords if keyword.arg == "weights_only"),
            None,
        )
        if isinstance(weights_only, ast.Constant) and weights_only.value is True:
            return
        self._flag(
            node, "DESER-002", SEV_HIGH,
            "torch.load() peut désérialiser des objets Python et exécuter du code lorsque weights_only n'est pas activé explicitement.",
            "Utiliser torch.load(..., weights_only=True) lorsque le format du modèle le permet et ne charger que des fichiers de confiance.",
        )

    def _check_numpy_deserialization(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if module != "numpy" or method != "load":
            return
        allow_pickle = next(
            (keyword.value for keyword in node.keywords if keyword.arg == "allow_pickle"),
            None,
        )
        if isinstance(allow_pickle, ast.Constant) and allow_pickle.value is True:
            self._flag(
                node, "DESER-002", SEV_HIGH,
                "numpy.load(..., allow_pickle=True) active le chargement d'objets pickle non sûrs.",
                "Utiliser allow_pickle=False et ne charger que des tableaux provenant de sources de confiance.",
            )

    def _check_hardcoded_secret_keyword(self, node: ast.Call, keyword: ast.keyword) -> None:
        value = keyword.value
        if (
            keyword.arg and SECRET_NAMES.fullmatch(keyword.arg)
            and isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and len(value.value) >= 4
            and not re.match(r"https?://", value.value)
        ):
            self._flag(
                node, "SEC-001", SEV_CRITICAL,
                f"Secret codé en dur dans l'argument « {keyword.arg} ».",
                "Déplacer le secret dans une variable d'environnement.",
            )

    def _check_tls_verify_keyword(self, node: ast.Call, keyword: ast.keyword) -> None:
        if keyword.arg == "verify" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
            self._flag(
                node, "TLS-001", SEV_HIGH,
                "verify=False désactive la vérification du certificat TLS.",
                "Garder verify=True et configurer correctement les certificats si nécessaire.",
            )

    def _is_flask_config_update(self, func: ast.AST) -> bool:
        return (
            isinstance(func, ast.Attribute)
            and func.attr == "update"
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == "config"
        )

    def _check_debug_keyword(
        self, node: ast.Call, keyword: ast.keyword, func: ast.AST, method: str | None
    ) -> None:
        if (
            keyword.arg in {"debug", "DEBUG"}
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            and (method == "run" or self._is_flask_config_update(func))
        ):
            self._flag(
                node, "CFG-001", SEV_MEDIUM,
                "Le mode debug est explicitement activé ; cela peut exposer des informations sensibles si cette configuration est utilisée en production.",
                "Désactiver DEBUG dans les paramètres de production et vérifier la configuration effective au déploiement.",
            )

    def _check_call_keywords(
        self, node: ast.Call, func: ast.AST, method: str | None
    ) -> None:
        for keyword in node.keywords:
            self._check_hardcoded_secret_keyword(node, keyword)
            self._check_tls_verify_keyword(node, keyword)
            self._check_debug_keyword(node, keyword, func, method)

    def _check_unverified_ssl_context(
        self, node: ast.Call, module: str | None, method: str | None
    ) -> None:
        if module == "ssl" and method == "_create_unverified_context":
            self._flag(
                node, "TLS-002", SEV_HIGH,
                "Création d'un contexte SSL sans vérification des certificats : l'identité du serveur distant n'est pas authentifiée.",
                "Utiliser ssl.create_default_context() et conserver la vérification des certificats et des noms d'hôte.",
            )

    def _check_dynamic_eval_exec(
        self, node: ast.Call, func: ast.AST, module: str | None, method: str | None
    ) -> None:
        if module is None and isinstance(func, ast.Name) and method in {"eval", "exec"}:
            self._flag(
                node, "EVAL-001" if method == "eval" else "EVAL-002", SEV_HIGH,
                f"Utilisation de {method}() : exécution de code potentiellement arbitraire.",
                "Supprimer eval/exec ; utiliser ast.literal_eval() pour les données simples.",
            )

    def _check_call_output_deserialization(
        self, node: ast.Call, func: ast.AST, module: str | None, method: str | None
    ) -> None:
        self._check_html_response_sink(node, module, method)
        self._check_unsafe_html_sink(node, module, method)
        self._check_template_string_sink(node, module, method)
        self._check_jinja_autoescape(node, module, method)
        self._check_yaml_deserialization(node, module, method)
        self._check_tempfile_mktemp(node, module, method)
        self._check_pickle_deserializer(node, module, method)
        self._check_torch_deserialization(node, module, method)
        self._check_numpy_deserialization(node, module, method)
        self._check_call_keywords(node, func, method)
        self._check_unverified_ssl_context(node, module, method)
        self._check_dynamic_eval_exec(node, func, module, method)
