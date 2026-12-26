"""Branch-sensitive control-flow analysis for the AST visitor."""
from __future__ import annotations

import ast

from .rule_constants import SEV_MEDIUM


class _ControlFlowAnalysisMixin:
    def _uses_client_upload_mime(self, node: ast.AST) -> bool:
        """Repère une décision conditionnelle fondée sur le MIME déclaré par le client."""
        for item in ast.walk(node):
            if (
                isinstance(item, ast.Attribute)
                and item.attr in {"content_type", "mimetype"}
                and self._contains_uploaded_file(item.value)
            ):
                return True
        return False

    def visit_If(self, node: ast.If) -> None:  # noqa: N802
        """Analyse les branches séparément puis fusionne les états de façon conservative."""
        self.visit(node.test)
        if self._uses_client_upload_mime(node.test):
            self._flag(
                node, "UPLOAD-002", SEV_MEDIUM,
                "Une condition utilise le type MIME déclaré par le client, qui ne prouve pas le format réel du fichier.",
                "Vérifier le contenu réel (signature binaire) indépendamment du MIME client, appliquer une liste d'autorisations et stocker le fichier hors du répertoire public.",
            )

        baseline = self._scope_snapshot()
        for statement in node.body:
            self.visit(statement)
        body_state = self._scope_snapshot()

        self._restore_scope(baseline)
        for statement in node.orelse:
            self.visit(statement)
        else_state = self._scope_snapshot()

        for name in baseline:
            before = baseline[name]
            body = body_state[name]
            otherwise = else_state[name]
            if name == "instance_path_attrs":
                merged_path_attrs: dict[str, set[str]] = {}
                for branch in (body, otherwise):
                    for instance, attrs in branch.items():
                        merged_path_attrs.setdefault(instance, set()).update(attrs)
                self.instance_path_attrs = merged_path_attrs
                continue
            if name == "instance_sql_attrs":
                merged_sql_attrs: dict[str, dict[str, str]] = {}
                for branch in (body, otherwise):
                    for instance, attrs in branch.items():
                        target_attrs = merged_sql_attrs.setdefault(instance, {})
                        for attribute, kind in attrs.items():
                            previous = target_attrs.get(attribute)
                            target_attrs[attribute] = (
                                "f-string"
                                if "f-string" in {previous, kind}
                                else "concaténation/formatage"
                            )
                self.instance_sql_attrs = merged_sql_attrs
                continue
            if isinstance(before, set):
                if name == "static_template_names":
                    # Un modèle n'est statique après la condition que s'il l'est
                    # dans les deux chemins d'exécution.
                    merged = body.intersection(otherwise)
                else:
                    # Une source non fiable dans un seul chemin suffit à conserver
                    # le marquage après la condition.
                    merged = body.union(otherwise)
                setattr(self, name, merged)
            elif isinstance(before, dict):
                merged = dict(before)
                for branch in (body, otherwise):
                    for key, value in branch.items():
                        if key not in merged:
                            merged[key] = value
                        elif (
                            name != "dynamic_sql_names"
                            and key not in before
                            and merged[key] != value
                        ):
                            # Alias ambigus créés différemment selon la branche :
                            # ne pas leur attribuer arbitrairement une origine.
                            # Pour SQL, deux constructions différentes restent
                            # toutes deux dynamiques : conserver le signal.
                            merged.pop(key, None)
                setattr(self, name, merged)
