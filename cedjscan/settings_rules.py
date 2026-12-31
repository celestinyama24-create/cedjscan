"""Règles de sécurité des paramètres, secrets et configuration Python."""
from __future__ import annotations

import ast
import re

from .rule_constants import SECRET_NAMES, SEV_CRITICAL, SEV_MEDIUM
from .secret_detection import PLACEHOLDER, _usable_candidate


class _SettingsRulesMixin:
    @staticmethod
    def _usable_secret_literal(value: ast.AST) -> bool:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return False
        secret = value.value.strip()
        if len(secret) < 4 or re.match(r"https?://", secret, re.IGNORECASE):
            return False
        if PLACEHOLDER.fullmatch(secret):
            return False
        if len(secret) >= 32 and not _usable_candidate(secret):
            return False
        return True

    @classmethod
    def _environment_lookup(cls, func: ast.AST) -> bool:
        return (
            isinstance(func, ast.Attribute)
            and func.attr == "get"
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == "environ"
            and isinstance(func.value.value, ast.Name)
            and func.value.value.id == "os"
        ) or (
            isinstance(func, ast.Attribute)
            and func.attr == "getenv"
            and isinstance(func.value, ast.Name)
            and func.value.id == "os"
        )

    @classmethod
    def _environment_secret_fallback(cls, value: ast.Call) -> ast.Constant | None:
        if not cls._environment_lookup(value.func):
            return None
        fallback = value.args[1] if len(value.args) >= 2 else None
        if fallback is None:
            fallback = next(
                (keyword.value for keyword in value.keywords if keyword.arg in {"default", "fallback"}),
                None,
            )
        return fallback if cls._usable_secret_literal(fallback) else None

    @classmethod
    def _secret_fallback_value(cls, value: ast.AST) -> ast.Constant | None:
        """Return only a literal fallback in common environment-secret idioms."""
        if isinstance(value, ast.BoolOp) and isinstance(value.op, ast.Or):
            candidate = value.values[-1] if value.values else None
            return candidate if cls._usable_secret_literal(candidate) else None
        if isinstance(value, ast.Call):
            return cls._environment_secret_fallback(value)
        return None

    def _check_secret_assignment(self, target: ast.AST, value: ast.AST, node: ast.AST) -> None:
        name = target.id if isinstance(target, ast.Name) else (
            target.attr if isinstance(target, ast.Attribute) else (
                target.slice.value if isinstance(target, ast.Subscript)
                and isinstance(target.slice, ast.Constant)
                and isinstance(target.slice.value, str) else None
            )
        )
        if not name or not SECRET_NAMES.fullmatch(name):
            return

        secret_value = value if self._usable_secret_literal(value) else self._secret_fallback_value(value)
        if secret_value is not None:
            self._flag(
                node, "SEC-001", SEV_CRITICAL,
                f"Secret codé en dur ou valeur de secours codée en dur dans « {name} ».",
                "Retirer la valeur littérale de secours et exiger une variable d'environnement ou un gestionnaire de secrets configuré au déploiement.",
            )

    @staticmethod
    def _django_setting_name(target: ast.AST) -> str | None:
        if isinstance(target, ast.Name):
            return target.id
        if isinstance(target, ast.Attribute):
            return target.attr
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            return target.value
        if (
            isinstance(target, ast.Subscript)
            and isinstance(target.slice, ast.Constant)
            and isinstance(target.slice.value, str)
        ):
            return target.slice.value
        return None

    def _check_django_boolean_setting(
        self, name: str, value: ast.AST, node: ast.AST
    ) -> bool:
        if name not in {"SECURE_SSL_REDIRECT", "SECURE_CONTENT_TYPE_NOSNIFF"}:
            return False
        if isinstance(value, ast.Constant) and value.value is False:
            self._flag(
                node, "CFG-002", SEV_MEDIUM,
                f"Le paramètre Django {name} est explicitement désactivé.",
                "Activer ce paramètre en production afin de renforcer le transport HTTPS et les en-têtes de sécurité.",
            )
        return True

    def _check_django_hsts_setting(self, value: ast.AST, node: ast.AST) -> None:
        hsts_value = None
        if isinstance(value, ast.Constant):
            hsts_value = value.value
        elif (
            isinstance(value, ast.UnaryOp)
            and isinstance(value.op, ast.USub)
            and isinstance(value.operand, ast.Constant)
            and isinstance(value.operand.value, int)
            and not isinstance(value.operand.value, bool)
        ):
            hsts_value = -value.operand.value
        if isinstance(hsts_value, int) and not isinstance(hsts_value, bool) and hsts_value <= 0:
            self._flag(
                node, "CFG-002", SEV_MEDIUM,
                "SECURE_HSTS_SECONDS est nul ou négatif : le navigateur ne reçoit pas de politique HSTS effective.",
                "Configurer une durée HSTS positive après avoir confirmé que tout le site fonctionne en HTTPS.",
            )

    def _check_django_allowed_hosts(self, value: ast.AST, node: ast.AST) -> None:
        if not isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            return
        wildcard = any(
            isinstance(item, ast.Constant) and item.value == "*"
            for item in value.elts
        )
        if wildcard:
            self._flag(
                node, "CFG-002", SEV_MEDIUM,
                "ALLOWED_HOSTS autorise tous les hôtes avec le joker « * ».",
                "Définir explicitement les noms d'hôte attendus dans ALLOWED_HOSTS.",
            )

    def _check_django_string_setting(
        self, name: str, expected: str, message: str, recommendation: str, node: ast.AST, value: ast.AST
    ) -> None:
        if (
            name == expected
            and isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and value.value.strip().lower() == (
                "unsafe-url" if expected == "SECURE_REFERRER_POLICY" else "unsafe-none"
            )
        ):
            self._flag(node, "CFG-003", SEV_MEDIUM, message, recommendation)

    def _check_django_security_setting(
        self, target: ast.AST, value: ast.AST, node: ast.AST
    ) -> None:
        """Flag explicitly unsafe Django deployment settings."""
        name = self._django_setting_name(target)
        if not name:
            return
        if self._check_django_boolean_setting(name, value, node):
            return
        if name == "SECURE_HSTS_SECONDS":
            self._check_django_hsts_setting(value, node)
            return
        if name == "ALLOWED_HOSTS":
            self._check_django_allowed_hosts(value, node)
            return
        self._check_django_string_setting(
            name,
            "SECURE_REFERRER_POLICY",
            "SECURE_REFERRER_POLICY utilise « unsafe-url » et peut transmettre l'URL complète à des sites tiers.",
            "Préférer une politique limitant les informations du référent, par exemple strict-origin-when-cross-origin ou no-referrer.",
            node,
            value,
        )
        self._check_django_string_setting(
            name,
            "SECURE_CROSS_ORIGIN_OPENER_POLICY",
            "SECURE_CROSS_ORIGIN_OPENER_POLICY utilise « unsafe-none » et désactive l'isolation des contextes de navigation.",
            "Conserver same-origin lorsque l'application le permet, ou choisir une politique COOP adaptée après vérification des flux inter-fenêtres.",
            node,
            value,
        )

    def _check_django_cookie_setting(
        self, target: ast.AST, value: ast.AST, node: ast.AST
    ) -> None:
        """Detect Django session/CSRF cookies explicitly sent without Secure."""
        name = None
        if isinstance(target, ast.Name):
            name = target.id
        elif isinstance(target, ast.Attribute):
            name = target.attr
        elif isinstance(target, ast.Constant) and isinstance(target.value, str):
            name = target.value
        elif (
            isinstance(target, ast.Subscript)
            and isinstance(target.slice, ast.Constant)
            and isinstance(target.slice.value, str)
        ):
            name = target.slice.value
        if (
            name == "SESSION_COOKIE_HTTPONLY"
            and isinstance(value, ast.Constant)
            and value.value is False
        ):
            self._flag(
                node, "COOKIE-004", SEV_MEDIUM,
                "Le cookie de session Django est explicitement configuré sans l'attribut HttpOnly.",
                "Activer SESSION_COOKIE_HTTPONLY en production pour empêcher l'accès direct au cookie de session depuis JavaScript.",
            )
        if (
            name in {"SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE"}
            and isinstance(value, ast.Constant)
            and value.value is False
        ):
            cookie_type = "session" if name == "SESSION_COOKIE_SECURE" else "CSRF"
            self._flag(
                node, "COOKIE-003", SEV_MEDIUM,
                f"Le cookie Django {cookie_type} est explicitement configuré sans l'attribut Secure.",
                "Activer " + name + " en production et servir l'application exclusivement en HTTPS.",
            )

    def _check_debug_assignment(self, target: ast.AST, value: ast.AST, node: ast.AST) -> None:
        """Repère les paramètres DEBUG explicitement activés dans le code."""
        if not isinstance(value, ast.Constant) or value.value is not True:
            return
        name = None
        if isinstance(target, ast.Name):
            name = target.id
        elif isinstance(target, ast.Attribute):
            name = target.attr
        elif isinstance(target, ast.Constant) and isinstance(target.value, str):
            name = target.value
        elif (
            isinstance(target, ast.Subscript)
            and isinstance(target.slice, ast.Constant)
            and isinstance(target.slice.value, str)
        ):
            name = target.slice.value
        if name == "DEBUG":
            self._flag(
                node, "CFG-001", SEV_MEDIUM,
                "Le paramètre DEBUG est explicitement activé ; cela peut exposer des informations sensibles si cette configuration est utilisée en production.",
                "Désactiver DEBUG dans les paramètres de production et vérifier que la configuration de déploiement remplace bien les valeurs de développement.",
            )

    def _check_secret_mapping_entry(self, key: ast.AST, value: ast.AST, node: ast.AST) -> None:
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
            return
        name = key.value
        if not SECRET_NAMES.fullmatch(name) or not isinstance(value, ast.Constant):
            return
        secret_value = value.value
        if isinstance(secret_value, str) and self._usable_secret_literal(value):
            self._flag(
                node, "SEC-001", SEV_CRITICAL,
                f"Secret codé en dur dans la clé de dictionnaire « {name} ».",
                "Déplacer le secret dans une variable d'environnement (os.environ / python-dotenv).",
            )

    @staticmethod
    def _security_sensitive_target(target: ast.AST) -> bool:
        name = target.id if isinstance(target, ast.Name) else (
            target.attr if isinstance(target, ast.Attribute) else ""
        )
        return bool(re.search(
            r"(?:secret|token|password|passwd|session|csrf|api[_-]?key|private[_-]?key|signing[_-]?key|nonce)",
            name,
            re.IGNORECASE,
        ))
