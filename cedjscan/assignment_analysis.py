"""Assignment and state propagation analysis for the AST visitor."""
from __future__ import annotations

import ast
import re

from .config_rules import _has_database_url_credentials
from .rule_constants import SEV_CRITICAL


class _AssignmentAnalysisMixin:
    _security_sensitive_assignment: bool
    def visit_Constant(self, node: ast.Constant) -> None:  # noqa: N802
        if isinstance(node.value, str) and _has_database_url_credentials(node.value):
            self._flag(
                node, "SEC-002", SEV_CRITICAL,
                "Identifiants intégrés en clair dans une URL de base de données.",
                "Retirer les identifiants de l'URL codée en dur et les charger depuis une variable d'environnement ou un gestionnaire de secrets.",
            )
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:  # noqa: N802
        for key, value in zip(node.keys, node.values):
            if key is not None:
                self._check_secret_mapping_entry(key, value, node)
                self._check_debug_assignment(key, value, node)
                self._check_django_security_setting(key, value, node)
                self._check_django_cookie_setting(key, value, node)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        value_container_items = self._container_sql_items(node.value)
        kind = None if isinstance(node.value, (ast.Dict, ast.List, ast.Tuple)) or value_container_items else self._dynamic_sql_kind(node.value)
        is_untrusted_path = self._contains_request_path(node.value)
        is_tainted_pathlib_path = is_untrusted_path and self._is_pathlib_constructor(node.value)
        is_upload_file = self._contains_uploaded_file(node.value)
        is_uploaded_files_collection = self._is_uploaded_files_collection(node.value)
        is_unsafe_upload_filename = self._contains_unsafe_upload_filename(node.value)
        for target in node.targets:
            if isinstance(target, (ast.Name, ast.Attribute)):
                self._store_dataflow_binding(target, node.value, node.lineno, is_untrusted_path)
            if isinstance(target, ast.Subscript):
                container = target.value
                key = self._constant_container_key(target)
                if isinstance(container, ast.Name) and key is not None:
                    items = self.dynamic_sql_container_items.setdefault(container.id, {})
                    if kind:
                        items[key] = kind
                    else:
                        items.pop(key, None)
                    self.known_sql_container_keys.setdefault(container.id, set()).add(key)
            if isinstance(target, ast.Name):
                if isinstance(node.value, ast.Name) and (
                    node.value.id in self.class_methods or node.value.id in self.class_aliases
                ):
                    self.class_aliases[target.id] = self.class_aliases.get(node.value.id, node.value.id)
                else:
                    self.class_aliases.pop(target.id, None)
                if isinstance(node.value, ast.Name) and node.value.id in self.instance_classes:
                    canonical = self._canonical_instance(node.value.id)
                    self.instance_aliases[target.id] = canonical
                    self.instance_classes[target.id] = self.instance_classes[canonical]
                    self.instance_path_attrs[target.id] = self.instance_path_attrs.get(canonical, set()).copy()
                    self.instance_sql_attrs[target.id] = self.instance_sql_attrs.get(canonical, {}).copy()
                elif isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id in self.class_methods:
                    class_name = node.value.func.id
                    path_attrs, sql_attrs = self._constructor_taint(node.value, class_name)
                    self.instance_classes[target.id] = class_name
                    self.instance_aliases.pop(target.id, None)
                    self.instance_path_attrs[target.id] = path_attrs
                    self.instance_sql_attrs[target.id] = sql_attrs
                else:
                    self.instance_classes.pop(target.id, None)
                    self.instance_aliases.pop(target.id, None)
                    self.instance_path_attrs.pop(target.id, None)
                    self.instance_sql_attrs.pop(target.id, None)
                client_type = self._http_client_type(node.value)
                if client_type:
                    self.http_client_types[target.id] = client_type
                elif isinstance(node.value, ast.Name) and node.value.id in self.http_client_types:
                    self.http_client_types[target.id] = self.http_client_types[node.value.id]
                elif isinstance(node.value, ast.Attribute) and ast.unparse(node.value) in self.http_client_attrs:
                    self.http_client_types[target.id] = self.http_client_attrs[ast.unparse(node.value)]
                else:
                    self.http_client_types.pop(target.id, None)
                if kind:
                    self.dynamic_sql_names[target.id] = kind
                else:
                    self.dynamic_sql_names.pop(target.id, None)
                if isinstance(node.value, ast.Dict):
                    self.known_sql_container_keys[target.id] = {
                        key.value for key in node.value.keys
                        if isinstance(key, ast.Constant) and isinstance(key.value, (str, int))
                    }
                elif isinstance(node.value, ast.Name):
                    self.known_sql_container_keys[target.id] = self.known_sql_container_keys.get(node.value.id, set()).copy()
                elif isinstance(node.value, (ast.List, ast.Tuple)):
                    self.known_sql_container_keys[target.id] = set(range(len(node.value.elts)))
                else:
                    self.known_sql_container_keys.pop(target.id, None)
                container_items = value_container_items
                if container_items:
                    self.dynamic_sql_container_items[target.id] = container_items
                else:
                    self.dynamic_sql_container_items.pop(target.id, None)
                if is_untrusted_path:
                    self.untrusted_path_names.add(target.id)
                else:
                    self.untrusted_path_names.discard(target.id)
                if is_tainted_pathlib_path:
                    self.pathlib_path_names.add(target.id)
                else:
                    self.pathlib_path_names.discard(target.id)
                if is_upload_file:
                    self.upload_file_names.add(target.id)
                else:
                    self.upload_file_names.discard(target.id)
                if is_uploaded_files_collection:
                    self.uploaded_files_collection_names.add(target.id)
                else:
                    self.uploaded_files_collection_names.discard(target.id)
                if is_unsafe_upload_filename:
                    self.unsafe_upload_filename_names.add(target.id)
                else:
                    self.unsafe_upload_filename_names.discard(target.id)
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    self.static_template_names.add(target.id)
                    if re.search(r"\|\s*safe\b", node.value.value):
                        self.unsafe_template_names.add(target.id)
                    else:
                        self.unsafe_template_names.discard(target.id)
                else:
                    self.static_template_names.discard(target.id)
                    self.unsafe_template_names.discard(target.id)
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id in {"self", "cls"}:
                if is_untrusted_path:
                    self.untrusted_self_attrs.add(target.attr)
                else:
                    self.untrusted_self_attrs.discard(target.attr)
                if kind:
                    self.dynamic_sql_self_attrs[target.attr] = kind
                else:
                    self.dynamic_sql_self_attrs.pop(target.attr, None)
                client_type = self._http_client_type(node.value)
                if not client_type and isinstance(node.value, ast.Attribute):
                    client_type = self.http_client_attrs.get(ast.unparse(node.value))
                attribute_key = ast.unparse(target)
                if client_type:
                    self.http_client_attrs[attribute_key] = client_type
                else:
                    self.http_client_attrs.pop(attribute_key, None)
            elif (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id not in {"self", "cls"}
            ):
                # Transfère la contamination entre objets connus du même fichier,
                # par exemple destination.url = source.url.
                receiver_name = target.value.id
                canonical = self._canonical_instance(receiver_name)
                if canonical in self.instance_classes:
                    path_attrs = self.instance_path_attrs.setdefault(canonical, set())
                    sql_attrs = self.instance_sql_attrs.setdefault(canonical, {})
                    if is_untrusted_path:
                        path_attrs.add(target.attr)
                    else:
                        path_attrs.discard(target.attr)
                    if kind:
                        sql_attrs[target.attr] = kind
                    else:
                        sql_attrs.pop(target.attr, None)
            self._check_secret_assignment(target, node.value, node)
            self._check_debug_assignment(target, node.value, node)
            self._check_django_security_setting(target, node.value, node)
            self._check_django_cookie_setting(target, node.value, node)
        previous_sensitive = self._security_sensitive_assignment
        self._security_sensitive_assignment = any(
            self._security_sensitive_target(target) for target in node.targets
        )
        self.generic_visit(node)
        self._security_sensitive_assignment = previous_sensitive

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:  # noqa: N802
        previous_sensitive = self._security_sensitive_assignment
        self._security_sensitive_assignment = self._security_sensitive_target(node.target)
        # Couvre les déclarations annotées pour les mêmes flux que les affectations simples.
        if node.value is not None:
            self._check_django_security_setting(node.target, node.value, node)
            self._check_django_cookie_setting(node.target, node.value, node)
            if isinstance(node.target, (ast.Name, ast.Attribute)):
                self._store_dataflow_binding(
                    node.target, node.value, node.lineno, self._contains_request_path(node.value)
                )
            if isinstance(node.target, ast.Name):
                name = node.target.id
                container_items = self._container_sql_items(node.value)
                kind = None if isinstance(node.value, (ast.Dict, ast.List, ast.Tuple)) or container_items else self._dynamic_sql_kind(node.value)
                if kind:
                    self.dynamic_sql_names[name] = kind
                else:
                    self.dynamic_sql_names.pop(name, None)
                if container_items:
                    self.dynamic_sql_container_items[name] = container_items
                else:
                    self.dynamic_sql_container_items.pop(name, None)
                if isinstance(node.value, ast.Dict):
                    self.known_sql_container_keys[name] = {
                        key.value for key in node.value.keys
                        if isinstance(key, ast.Constant) and isinstance(key.value, (str, int))
                    }
                elif isinstance(node.value, ast.Name):
                    self.known_sql_container_keys[name] = self.known_sql_container_keys.get(node.value.id, set()).copy()
                elif isinstance(node.value, (ast.List, ast.Tuple)):
                    self.known_sql_container_keys[name] = set(range(len(node.value.elts)))
                else:
                    self.known_sql_container_keys.pop(name, None)
                if self._contains_request_path(node.value):
                    self.untrusted_path_names.add(name)
                else:
                    self.untrusted_path_names.discard(name)
                if self._contains_request_path(node.value) and self._is_pathlib_constructor(node.value):
                    self.pathlib_path_names.add(name)
                else:
                    self.pathlib_path_names.discard(name)
                if self._contains_uploaded_file(node.value):
                    self.upload_file_names.add(name)
                else:
                    self.upload_file_names.discard(name)
                if self._is_uploaded_files_collection(node.value):
                    self.uploaded_files_collection_names.add(name)
                else:
                    self.uploaded_files_collection_names.discard(name)
                if self._contains_unsafe_upload_filename(node.value):
                    self.unsafe_upload_filename_names.add(name)
                else:
                    self.unsafe_upload_filename_names.discard(name)
                client_type = self._http_client_type(node.value)
                if client_type:
                    self.http_client_types[name] = client_type
                elif isinstance(node.value, ast.Name) and node.value.id in self.http_client_types:
                    self.http_client_types[name] = self.http_client_types[node.value.id]
                elif isinstance(node.value, ast.Attribute) and ast.unparse(node.value) in self.http_client_attrs:
                    self.http_client_types[name] = self.http_client_attrs[ast.unparse(node.value)]
                else:
                    self.http_client_types.pop(name, None)
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    self.static_template_names.add(name)
                    if re.search(r"\|\s*safe\b", node.value.value):
                        self.unsafe_template_names.add(name)
                    else:
                        self.unsafe_template_names.discard(name)
                else:
                    self.static_template_names.discard(name)
                    self.unsafe_template_names.discard(name)
            if isinstance(node.target, ast.Attribute) and isinstance(node.target.value, ast.Name):
                receiver = node.target.value.id
                if receiver in {"self", "cls"}:
                    if self._contains_request_path(node.value):
                        self.untrusted_self_attrs.add(node.target.attr)
                    else:
                        self.untrusted_self_attrs.discard(node.target.attr)
                    kind = self._dynamic_sql_kind(node.value)
                    if kind:
                        self.dynamic_sql_self_attrs[node.target.attr] = kind
                    else:
                        self.dynamic_sql_self_attrs.pop(node.target.attr, None)
                else:
                    canonical = self._canonical_instance(receiver)
                    if canonical in self.instance_classes:
                        if self._contains_request_path(node.value):
                            self.instance_path_attrs.setdefault(canonical, set()).add(node.target.attr)
                        else:
                            self.instance_path_attrs.setdefault(canonical, set()).discard(node.target.attr)
                        kind = self._dynamic_sql_kind(node.value)
                        sql_attrs = self.instance_sql_attrs.setdefault(canonical, {})
                        if kind:
                            sql_attrs[node.target.attr] = kind
                        else:
                            sql_attrs.pop(node.target.attr, None)
                if receiver in {"self", "cls"}:
                    client_type = self._http_client_type(node.value)
                    if not client_type and isinstance(node.value, ast.Attribute):
                        client_type = self.http_client_attrs.get(ast.unparse(node.value))
                    attribute_key = ast.unparse(node.target)
                    if client_type:
                        self.http_client_attrs[attribute_key] = client_type
                    else:
                        self.http_client_attrs.pop(attribute_key, None)
            self._check_secret_assignment(node.target, node.value, node)
            self._check_debug_assignment(node.target, node.value, node)
        self.generic_visit(node)
        self._security_sensitive_assignment = previous_sensitive

    def visit_AugAssign(self, node: ast.AugAssign) -> None:  # noqa: N802
        if isinstance(node.target, ast.Subscript) and isinstance(node.op, ast.Add):
            container = node.target.value
            key = self._constant_container_key(node.target)
            if isinstance(container, ast.Name) and key is not None:
                items = self.dynamic_sql_container_items.setdefault(container.id, {})
                previous_kind = items.get(key)
                added_kind = self._dynamic_sql_kind(node.value)
                if previous_kind or added_kind:
                    items[key] = (
                        "f-string"
                        if "f-string" in {previous_kind, added_kind}
                        else "concaténation/formatage"
                    )
        if isinstance(node.target, (ast.Name, ast.Attribute)):
            key = node.target.id if isinstance(node.target, ast.Name) else ast.unparse(node.target)
            if self._contains_request_path(node.value) or key in self.dataflow_sources:
                self._extend_dataflow_binding(node.target, node.value, node.lineno)
        if isinstance(node.target, ast.Name):
            if self._contains_request_path(node.value) or node.target.id in self.untrusted_path_names:
                self.untrusted_path_names.add(node.target.id)
            if isinstance(node.op, ast.Add):
                previous_kind = self.dynamic_sql_names.get(node.target.id)
                added_kind = self._dynamic_sql_kind(node.value)
                if previous_kind or added_kind:
                    self.dynamic_sql_names[node.target.id] = (
                        "f-string"
                        if "f-string" in {previous_kind, added_kind}
                        else "concaténation/formatage"
                    )
        elif (
            isinstance(node.target, ast.Attribute)
            and isinstance(node.target.value, ast.Name)
            and isinstance(node.op, ast.Add)
        ):
            receiver = node.target.value.id
            added_kind = self._dynamic_sql_kind(node.value)
            if receiver in {"self", "cls"}:
                previous_kind = self.dynamic_sql_self_attrs.get(node.target.attr)
                if previous_kind or added_kind:
                    self.dynamic_sql_self_attrs[node.target.attr] = (
                        "f-string"
                        if "f-string" in {previous_kind, added_kind}
                        else "concaténation/formatage"
                    )
            else:
                canonical = self._canonical_instance(receiver)
                if canonical in self.instance_classes:
                    sql_attrs = self.instance_sql_attrs.setdefault(canonical, {})
                    previous_kind = sql_attrs.get(node.target.attr)
                    if previous_kind or added_kind:
                        sql_attrs[node.target.attr] = (
                            "f-string"
                            if "f-string" in {previous_kind, added_kind}
                            else "concaténation/formatage"
                        )
        self.generic_visit(node)
