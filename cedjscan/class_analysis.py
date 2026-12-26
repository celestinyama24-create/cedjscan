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

    def visit_ClassDef(self, node: ast.ClassDef) -> None:  # noqa: N802
        for decorator in node.decorator_list:
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        for keyword in node.keywords:
            self.visit(keyword.value)
        snapshot = self._scope_snapshot()
        methods = [statement for statement in node.body if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))]
        own_methods = {method.name: method for method in methods}
        self.class_methods[node.name] = own_methods
        self.class_bases[node.name] = [
            self.class_aliases.get(base.id, base.id)
            for base in node.bases
            if isinstance(base, ast.Name)
            and self.class_aliases.get(base.id, base.id) in self.class_methods
        ]
        self.class_mro[node.name] = self._compute_class_mro(node.name, self.class_bases[node.name])
        parent_class = self.class_bases[node.name][0] if self.class_bases[node.name] else None
        direct_path: set[str] = set()
        path_params: dict[str, set[int]] = {}
        direct_sql: dict[str, str] = {}
        sql_params: dict[str, dict[int, str]] = {}
        initializer = next((method for method in methods if method.name == "__init__"), None)
        if initializer is not None:
            arguments = list(initializer.args.posonlyargs) + list(initializer.args.args) + list(initializer.args.kwonlyargs)
            if arguments and arguments[0].arg in {"self", "cls"}:
                arguments = arguments[1:]
            direct_probe = self.__class__(self.filename, self.result.__class__())
            direct_probe.module_aliases = self.module_aliases.copy()
            direct_probe.imported_names = self.imported_names.copy()
            direct_probe.function_taint_summaries = self.function_taint_summaries.copy()
            direct_probe.function_return_summaries = self.function_return_summaries.copy()
            for statement in initializer.body:
                direct_probe.visit(statement)
            direct_path.update(direct_probe.untrusted_self_attrs)
            direct_sql.update(direct_probe.dynamic_sql_self_attrs)
            for index, argument in enumerate(arguments):
                path_probe = self.__class__(self.filename, self.result.__class__())
                path_probe.module_aliases = self.module_aliases.copy()
                path_probe.imported_names = self.imported_names.copy()
                path_probe.function_taint_summaries = self.function_taint_summaries.copy()
                path_probe.function_return_summaries = self.function_return_summaries.copy()
                path_probe.untrusted_path_names.add(argument.arg)
                sql_probe = self.__class__(self.filename, self.result.__class__())
                sql_probe.module_aliases = self.module_aliases.copy()
                sql_probe.imported_names = self.imported_names.copy()
                sql_probe.function_taint_summaries = self.function_taint_summaries.copy()
                sql_probe.function_return_summaries = self.function_return_summaries.copy()
                sql_probe.dynamic_sql_names[argument.arg] = "f-string"
                for statement in initializer.body:
                    path_probe.visit(statement)
                    sql_probe.visit(statement)
                for attr in path_probe.untrusted_self_attrs - direct_path:
                    path_params.setdefault(attr, set()).add(index)
                for attr, kind in sql_probe.dynamic_sql_self_attrs.items():
                    if attr not in direct_sql:
                        sql_params.setdefault(attr, {})[index] = kind
        # Héritage simple : les résumés du constructeur parent sont repris
        # si le constructeur est hérité ou si le constructeur enfant appelle super().__init__.
        # Le constructeur hérité est le premier __init__ rencontré après
        # la classe courante dans sa MRO C3, pas nécessairement celui de la
        # première base directe (qui peut ne pas définir __init__).
        inherited_init_owner = next(
            (
                owner for owner in self.class_mro[node.name][1:]
                if "__init__" in self.class_methods.get(owner, {})
            ),
            None,
        )
        parent_init = (
            self.class_methods.get(inherited_init_owner, {}).get("__init__")
            if inherited_init_owner else None
        )
        calls_parent_init = False
        parent_arg_to_child: dict[int, int] = {}
        if initializer is not None and parent_class:
            child_args = list(initializer.args.posonlyargs) + list(initializer.args.args) + list(initializer.args.kwonlyargs)
            if child_args and child_args[0].arg in {"self", "cls"}:
                child_args = child_args[1:]
            for item in ast.walk(initializer):
                if not isinstance(item, ast.Call) or not isinstance(item.func, ast.Attribute) or item.func.attr != "__init__":
                    continue
                is_super_init = isinstance(item.func.value, ast.Call) and isinstance(item.func.value.func, ast.Name) and item.func.value.func.id == "super"
                is_direct_parent_init = isinstance(item.func.value, ast.Name) and item.func.value.id == parent_class
                if not (is_super_init or is_direct_parent_init):
                    continue
                calls_parent_init = True
                parent_args = list(parent_init.args.posonlyargs) + list(parent_init.args.args) + list(parent_init.args.kwonlyargs) if parent_init else []
                if parent_args and parent_args[0].arg in {"self", "cls"}:
                    parent_args = parent_args[1:]
                constructor_arguments = item.args if is_super_init else item.args[1:]
                for parent_index, expression in enumerate(constructor_arguments):
                    if isinstance(expression, ast.Name):
                        child_index = next((i for i, arg in enumerate(child_args) if arg.arg == expression.id), None)
                        if child_index is not None:
                            parent_arg_to_child[parent_index] = child_index
        if inherited_init_owner:
            if initializer is None:
                # Sans __init__ local, Python hérite du premier constructeur
                # résolu par la MRO C3, y compris depuis une base secondaire.
                direct_path.update(self.class_direct_path_attrs.get(inherited_init_owner, set()))
                direct_sql.update(self.class_direct_sql_attrs.get(inherited_init_owner, {}))
                for attr, indexes in self.class_path_attr_params.get(inherited_init_owner, {}).items():
                    path_params.setdefault(attr, set()).update(indexes)
                for attr, indexed in self.class_sql_attr_params.get(inherited_init_owner, {}).items():
                    sql_params.setdefault(attr, {}).update(indexed)
            elif calls_parent_init:
                direct_path.update(self.class_direct_path_attrs.get(inherited_init_owner, set()))
                direct_sql.update(self.class_direct_sql_attrs.get(inherited_init_owner, {}))
                for attr, indexes in self.class_path_attr_params.get(inherited_init_owner, {}).items():
                    for parent_index in indexes:
                        if parent_index in parent_arg_to_child:
                            path_params.setdefault(attr, set()).add(parent_arg_to_child[parent_index])
                for attr, indexed in self.class_sql_attr_params.get(inherited_init_owner, {}).items():
                    for parent_index, kind in indexed.items():
                        if parent_index in parent_arg_to_child:
                            sql_params.setdefault(attr, {})[parent_arg_to_child[parent_index]] = kind
        self.class_direct_path_attrs[node.name] = direct_path
        self.class_path_attr_params[node.name] = path_params
        self.class_direct_sql_attrs[node.name] = direct_sql
        self.class_sql_attr_params[node.name] = sql_params
        for statement in node.body:
            if statement not in methods:
                self.visit(statement)
        # Les clients HTTP de classe sont conservés comme métadonnées afin que
        # les sous-classes puissent hériter des attributs de leur parent.
        # Respecte l'ordre des bases Python : en cas de collision, la
        # première classe parente dans la liste des bases a priorité (MRO).
        class_http_clients: dict[str, str] = {}
        # Rejouer les métadonnées des ancêtres dans l'ordre inverse de la
        # MRO C3 afin que la première définition rencontrée par Python gagne.
        for base_class in reversed(self.class_mro[node.name][1:]):
            class_http_clients.update(self.class_http_client_attrs.get(base_class, {}))
        for class_statement in node.body:
            if isinstance(class_statement, ast.Assign):
                targets = class_statement.targets
                value = class_statement.value
            elif isinstance(class_statement, ast.AnnAssign):
                targets = [class_statement.target]
                value = class_statement.value
            else:
                continue
            if value is None:
                continue
            client_type = self._http_client_type(value)
            for target in targets:
                if isinstance(target, ast.Name):
                    if client_type:
                        class_http_clients[target.id] = client_type
                    else:
                        # Conserver un marqueur d'écrasement : un attribut non-client
                        # défini dans un parent masque bien le client d'un parent suivant.
                        class_http_clients[target.id] = ""
        self.class_http_client_attrs[node.name] = class_http_clients
        for attribute, client_type in class_http_clients.items():
            if not client_type:
                continue
            for receiver in ("self", "cls", node.name):
                self.http_client_attrs[f"{receiver}.{attribute}"] = client_type
        # Résout les clients HTTP construits dans __init__ pour analyser les
        # appels effectués depuis les méthodes de la même classe.
        if initializer is not None:
            for statement in initializer.body:
                for candidate in ast.walk(statement):
                    if isinstance(candidate, ast.Assign):
                        targets = candidate.targets
                        value = candidate.value
                    elif isinstance(candidate, ast.AnnAssign):
                        targets = [candidate.target]
                        value = candidate.value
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
                        attribute_key = ast.unparse(target)
                        if client_type:
                            self.http_client_attrs[attribute_key] = client_type
                        else:
                            self.http_client_attrs.pop(attribute_key, None)
        # Les méthodes sont visitées sans contamination globale : leur analyse
        # contextuelle sera déclenchée à l'appel d'une instance précise.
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

    def _constructor_taint(self, call: ast.Call, class_name: str) -> tuple[set[str], dict[str, str]]:
        path_attrs = set(self.class_direct_path_attrs.get(class_name, set()))
        sql_attrs = dict(self.class_direct_sql_attrs.get(class_name, {}))
        for attr, indexes in self.class_path_attr_params.get(class_name, {}).items():
            for index in indexes:
                argument = call.args[index] if index < len(call.args) else None
                if argument is None:
                    initializer = self._resolve_class_method(class_name, "__init__")
                    params = list(initializer.args.posonlyargs) + list(initializer.args.args) + list(initializer.args.kwonlyargs) if initializer is not None else []
                    if params and params[0].arg in {"self", "cls"}:
                        params = params[1:]
                    if index < len(params):
                        argument = next((kw.value for kw in call.keywords if kw.arg == params[index].arg), None)
                if argument is not None and self._contains_request_path(argument):
                    path_attrs.add(attr)
        for attr, indexed_kinds in self.class_sql_attr_params.get(class_name, {}).items():
            for index, kind in indexed_kinds.items():
                argument = call.args[index] if index < len(call.args) else None
                if argument is None:
                    initializer = self._resolve_class_method(class_name, "__init__")
                    params = list(initializer.args.posonlyargs) + list(initializer.args.args) + list(initializer.args.kwonlyargs) if initializer is not None else []
                    if params and params[0].arg in {"self", "cls"}:
                        params = params[1:]
                    if index < len(params):
                        argument = next((kw.value for kw in call.keywords if kw.arg == params[index].arg), None)
                if argument is not None and (not isinstance(argument, ast.Constant) or self._contains_dynamic_sql(argument) or self._contains_request_path(argument) or _sql_expression_kind(argument)):
                    sql_attrs[attr] = kind
        return path_attrs, sql_attrs

    def _analyze_instance_method(self, call: ast.Call) -> None:
        if not isinstance(call.func, ast.Attribute):
            return
        receiver = call.func.value
        class_name = None
        path_attrs: set[str] = set()
        sql_attrs: dict[str, str] = {}
        if isinstance(receiver, ast.Name):
            canonical = self._canonical_instance(receiver.id)
            class_name = self.instance_classes.get(canonical)
            path_attrs = set(self.instance_path_attrs.get(canonical, set()))
            sql_attrs = dict(self.instance_sql_attrs.get(canonical, {}))
        elif isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name):
            if receiver.func.id == "super" and self._active_class:
                bases = self.class_bases.get(self._active_class, [])
                class_name = bases[0] if bases else None
                path_attrs = self.untrusted_self_attrs.copy()
                sql_attrs = self.dynamic_sql_self_attrs.copy()
            else:
                class_name = receiver.func.id
                if class_name in self.class_methods:
                    path_attrs, sql_attrs = self._constructor_taint(receiver, class_name)
        if not class_name or class_name not in self.class_methods:
            return
        method_node, method_owner = self._resolve_class_method_owner(class_name, call.func.attr)
        if method_node is None or (not path_attrs and not sql_attrs):
            return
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
