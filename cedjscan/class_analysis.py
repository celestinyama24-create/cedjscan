"""Class and instance context analysis for the AST visitor."""
from __future__ import annotations

import ast

from .taint_analysis import _sql_expression_kind


class _ClassAnalysisMixin:
    def _compute_class_mro(self, class_name: str, bases: list[str]) -> list[str]:
        """Calcule une MRO C3 pour respecter l'ordre de résolution Python."""
        sequences = [list(self.class_mro.get(base, [base])) for base in bases]
        sequences.append(list(bases))
        result = [class_name]
        while any(sequences):
            sequences = [sequence for sequence in sequences if sequence]
            candidate = next(
                (
                    sequence[0]
                    for sequence in sequences
                    if all(sequence[0] not in other[1:] for other in sequences)
                ),
                None,
            )
            if candidate is None:
                # Une hiérarchie incohérente ne doit pas inventer un ordre :
                # conserver un parcours déterministe et prudent.
                for sequence in sequences:
                    for item in sequence:
                        if item not in result:
                            result.append(item)
                break
            result.append(candidate)
            for sequence in sequences:
                if sequence and sequence[0] == candidate:
                    sequence.pop(0)
        return result

    def _register_class_methods(self, node: ast.ClassDef):
        methods = [
            statement for statement in node.body
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        self.class_methods[node.name] = {method.name: method for method in methods}
        self.class_bases[node.name] = [
            self.class_aliases.get(base.id, base.id)
            for base in node.bases
            if isinstance(base, ast.Name)
            and self.class_aliases.get(base.id, base.id) in self.class_methods
        ]
        self.class_mro[node.name] = self._compute_class_mro(
            node.name, self.class_bases[node.name]
        )
        parent = self.class_bases[node.name][0] if self.class_bases[node.name] else None
        return methods, parent

    @staticmethod
    def _initializer_parameters(initializer):
        if initializer is None:
            return []
        arguments = (
            list(initializer.args.posonlyargs)
            + list(initializer.args.args)
            + list(initializer.args.kwonlyargs)
        )
        return arguments[1:] if arguments and arguments[0].arg in {"self", "cls"} else arguments

    def _new_class_probe(self):
        probe = self.__class__(self.filename, self.result.__class__())
        probe.module_aliases = self.module_aliases.copy()
        probe.imported_names = self.imported_names.copy()
        probe.function_taint_summaries = self.function_taint_summaries.copy()
        probe.function_return_summaries = self.function_return_summaries.copy()
        return probe

    def _probe_initializer(self, initializer):
        direct_path: set[str] = set()
        path_params: dict[str, set[int]] = {}
        direct_sql: dict[str, str] = {}
        sql_params: dict[str, dict[int, str]] = {}
        if initializer is None:
            return direct_path, path_params, direct_sql, sql_params
        direct_probe = self._new_class_probe()
        for statement in initializer.body:
            direct_probe.visit(statement)
        direct_path.update(direct_probe.untrusted_self_attrs)
        direct_sql.update(direct_probe.dynamic_sql_self_attrs)
        for index, argument in enumerate(self._initializer_parameters(initializer)):
            path_probe = self._new_class_probe()
            path_probe.untrusted_path_names.add(argument.arg)
            sql_probe = self._new_class_probe()
            sql_probe.dynamic_sql_names[argument.arg] = "f-string"
            for statement in initializer.body:
                path_probe.visit(statement)
                sql_probe.visit(statement)
            for attribute in path_probe.untrusted_self_attrs - direct_path:
                path_params.setdefault(attribute, set()).add(index)
            for attribute, kind in sql_probe.dynamic_sql_self_attrs.items():
                if attribute not in direct_sql:
                    sql_params.setdefault(attribute, {})[index] = kind
        return direct_path, path_params, direct_sql, sql_params

    def _inherited_constructor_owner(self, class_name: str):
        return next(
            (
                owner for owner in self.class_mro[class_name][1:]
                if "__init__" in self.class_methods.get(owner, {})
            ),
            None,
        )

    def _parent_constructor_calls(self, initializer, parent_class, inherited_owner):
        if initializer is None or parent_class is None or inherited_owner is None:
            return False, {}
        child_args = self._initializer_parameters(initializer)
        parent_init = self.class_methods.get(inherited_owner, {}).get("__init__")
        parent_args = self._initializer_parameters(parent_init)
        calls_parent = False
        parent_to_child: dict[int, int] = {}
        for item in ast.walk(initializer):
            if not isinstance(item, ast.Call) or not isinstance(item.func, ast.Attribute):
                continue
            if item.func.attr != "__init__":
                continue
            receiver = item.func.value
            is_super = (
                isinstance(receiver, ast.Call)
                and isinstance(receiver.func, ast.Name)
                and receiver.func.id == "super"
            )
            is_direct_parent = isinstance(receiver, ast.Name) and receiver.id == parent_class
            if not (is_super or is_direct_parent):
                continue
            calls_parent = True
            constructor_args = item.args if is_super else item.args[1:]
            for parent_index, expression in enumerate(constructor_args):
                if not isinstance(expression, ast.Name):
                    continue
                child_index = next(
                    (index for index, argument in enumerate(child_args)
                     if argument.arg == expression.id),
                    None,
                )
                if child_index is not None and parent_index < len(parent_args):
                    parent_to_child[parent_index] = child_index
        return calls_parent, parent_to_child

    def _inherit_constructor_taint(
        self, class_name, initializer, parent_class,
        direct_path, path_params, direct_sql, sql_params,
    ) -> None:
        owner = self._inherited_constructor_owner(class_name)
        if owner is None:
            return
        calls_parent, parent_to_child = self._parent_constructor_calls(
            initializer, parent_class, owner
        )
        if initializer is not None and not calls_parent:
            return
        direct_path.update(self.class_direct_path_attrs.get(owner, set()))
        direct_sql.update(self.class_direct_sql_attrs.get(owner, {}))
        for attribute, indexes in self.class_path_attr_params.get(owner, {}).items():
            for parent_index in indexes:
                if initializer is None:
                    path_params.setdefault(attribute, set()).add(parent_index)
                elif parent_index in parent_to_child:
                    path_params.setdefault(attribute, set()).add(parent_to_child[parent_index])
        for attribute, indexed in self.class_sql_attr_params.get(owner, {}).items():
            for parent_index, kind in indexed.items():
                if initializer is None:
                    sql_params.setdefault(attribute, {})[parent_index] = kind
                elif parent_index in parent_to_child:
                    sql_params.setdefault(attribute, {})[parent_to_child[parent_index]] = kind

    def _store_class_taint(
        self, class_name, direct_path, path_params, direct_sql, sql_params
    ) -> None:
        self.class_direct_path_attrs[class_name] = direct_path
        self.class_path_attr_params[class_name] = path_params
        self.class_direct_sql_attrs[class_name] = direct_sql
        self.class_sql_attr_params[class_name] = sql_params

    def _collect_class_http_clients(self, node: ast.ClassDef) -> dict[str, str]:
        clients: dict[str, str] = {}
        for base_class in reversed(self.class_mro[node.name][1:]):
            clients.update(self.class_http_client_attrs.get(base_class, {}))
        for statement in node.body:
            if isinstance(statement, ast.Assign):
                targets, value = statement.targets, statement.value
            elif isinstance(statement, ast.AnnAssign):
                targets, value = [statement.target], statement.value
            else:
                continue
            if value is None:
                continue
            client_type = self._http_client_type(value)
            for target in targets:
                if isinstance(target, ast.Name):
                    clients[target.id] = client_type or ""
        return clients

    def _register_class_http_clients(self, class_name: str, clients: dict[str, str]) -> None:
        self.class_http_client_attrs[class_name] = clients
        for attribute, client_type in clients.items():
            if client_type:
                for receiver in ("self", "cls", class_name):
                    self.http_client_attrs[f"{receiver}.{attribute}"] = client_type

    def _register_initializer_http_clients(self, initializer) -> None:
        if initializer is None:
            return
        for statement in initializer.body:
            for candidate in ast.walk(statement):
                if isinstance(candidate, ast.Assign):
                    targets, value = candidate.targets, candidate.value
                elif isinstance(candidate, ast.AnnAssign):
                    targets, value = [candidate.target], candidate.value
                else:
                    continue
                if value is None:
                    continue
                for target in targets:
                    if not (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id in {"self", "cls"}
                    ):
                        continue
                    client_type = self._http_client_type(value)
                    if not client_type and isinstance(value, ast.Attribute):
                        client_type = self.http_client_attrs.get(ast.unparse(value))
                    key = ast.unparse(target)
                    if client_type:
                        self.http_client_attrs[key] = client_type
                    else:
                        self.http_client_attrs.pop(key, None)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:  # noqa: N802
        for decorator in node.decorator_list:
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        for keyword in node.keywords:
            self.visit(keyword.value)
        snapshot = self._scope_snapshot()
        methods, parent_class = self._register_class_methods(node)
        initializer = next((method for method in methods if method.name == "__init__"), None)
        direct_path, path_params, direct_sql, sql_params = self._probe_initializer(initializer)
        self._inherit_constructor_taint(
            node.name, initializer, parent_class,
            direct_path, path_params, direct_sql, sql_params,
        )
        self._store_class_taint(
            node.name, direct_path, path_params, direct_sql, sql_params
        )
        for statement in node.body:
            if statement not in methods:
                self.visit(statement)
        clients = self._collect_class_http_clients(node)
        self._register_class_http_clients(node.name, clients)
        self._register_initializer_http_clients(initializer)
        for method_node in methods:
            self.visit(method_node)
        self._restore_scope(snapshot)

    def _resolve_class_method_owner(self, class_name: str, method_name: str, seen: set[str] | None = None):
        """Résout une méthode dans l'ordre C3 exact de Python."""
        for owner in self.class_mro.get(class_name, [class_name]):
            method = self.class_methods.get(owner, {}).get(method_name)
            if method is not None:
                return method, owner
        return None, None

    def _resolve_class_method(self, class_name: str, method_name: str, seen: set[str] | None = None):
        """Retourne la première méthode définie selon la MRO C3."""
        method, _owner = self._resolve_class_method_owner(class_name, method_name)
        return method

    def _canonical_instance(self, name: str) -> str:
        seen: set[str] = set()
        while name in self.instance_aliases and name not in seen:
            seen.add(name)
            name = self.instance_aliases[name]
        return name

    def _constructor_argument(
        self, call: ast.Call, initializer, index: int
    ) -> ast.AST | None:
        if index < len(call.args):
            return call.args[index]
        parameters = self._initializer_parameters(initializer)
        if index >= len(parameters):
            return None
        parameter_name = parameters[index].arg
        return next(
            (keyword.value for keyword in call.keywords if keyword.arg == parameter_name),
            None,
        )

    def _constructor_path_attributes(self, call: ast.Call, class_name: str) -> set[str]:
        initializer = self._resolve_class_method(class_name, "__init__")
        attributes: set[str] = set()
        for attribute, indexes in self.class_path_attr_params.get(class_name, {}).items():
            if any(
                (argument := self._constructor_argument(call, initializer, index)) is not None
                and self._contains_request_path(argument)
                for index in indexes
            ):
                attributes.add(attribute)
        return attributes

    def _constructor_sql_attributes(self, call: ast.Call, class_name: str) -> dict[str, str]:
        initializer = self._resolve_class_method(class_name, "__init__")
        attributes: dict[str, str] = {}
        for attribute, indexed_kinds in self.class_sql_attr_params.get(class_name, {}).items():
            for index, kind in indexed_kinds.items():
                argument = self._constructor_argument(call, initializer, index)
                if argument is None or isinstance(argument, ast.Constant):
                    continue
                if (
                    self._contains_dynamic_sql(argument)
                    or self._contains_request_path(argument)
                    or _sql_expression_kind(argument)
                ):
                    attributes[attribute] = kind
                    break
        return attributes

    def _constructor_taint(self, call: ast.Call, class_name: str) -> tuple[set[str], dict[str, str]]:
        path_attrs = set(self.class_direct_path_attrs.get(class_name, set()))
        path_attrs.update(self._constructor_path_attributes(call, class_name))
        sql_attrs = dict(self.class_direct_sql_attrs.get(class_name, {}))
        sql_attrs.update(self._constructor_sql_attributes(call, class_name))
        return path_attrs, sql_attrs

    def _instance_receiver_context(
        self, call: ast.Call
    ) -> tuple[str | None, set[str], dict[str, str]]:
        if not isinstance(call.func, ast.Attribute):
            return None, set(), {}
        receiver = call.func.value
        if isinstance(receiver, ast.Name):
            canonical = self._canonical_instance(receiver.id)
            return (
                self.instance_classes.get(canonical),
                set(self.instance_path_attrs.get(canonical, set())),
                dict(self.instance_sql_attrs.get(canonical, {})),
            )
        if not isinstance(receiver, ast.Call) or not isinstance(receiver.func, ast.Name):
            return None, set(), {}
        if receiver.func.id == "super" and self._active_class:
            bases = self.class_bases.get(self._active_class, [])
            return (
                bases[0] if bases else None,
                self.untrusted_self_attrs.copy(),
                self.dynamic_sql_self_attrs.copy(),
            )
        class_name = receiver.func.id
        if class_name not in self.class_methods:
            return None, set(), {}
        path_attrs, sql_attrs = self._constructor_taint(receiver, class_name)
        return class_name, path_attrs, sql_attrs

    def _visit_instance_method_with_context(
        self,
        method_node: ast.FunctionDef | ast.AsyncFunctionDef,
        method_owner: str | None,
        class_name: str,
        path_attrs: set[str],
        sql_attrs: dict[str, str],
    ) -> None:
        previous_path = self.untrusted_self_attrs.copy()
        previous_sql = self.dynamic_sql_self_attrs.copy()
        previous_active = self._active_class
        self.untrusted_self_attrs.update(path_attrs)
        self.dynamic_sql_self_attrs.update(sql_attrs)
        self._active_class = method_owner or class_name
        try:
            self.visit(method_node)
        finally:
            self.untrusted_self_attrs = previous_path
            self.dynamic_sql_self_attrs = previous_sql
            self._active_class = previous_active

    def _analyze_instance_method(self, call: ast.Call) -> None:
        if not isinstance(call.func, ast.Attribute):
            return
        class_name, path_attrs, sql_attrs = self._instance_receiver_context(call)
        if not class_name or class_name not in self.class_methods:
            return
        method_node, method_owner = self._resolve_class_method_owner(
            class_name, call.func.attr
        )
        if method_node is None or (not path_attrs and not sql_attrs):
            return
        self._visit_instance_method_with_context(
            method_node, method_owner, class_name, path_attrs, sql_attrs
        )
