"""Tests for the extracted rule-family modules."""
import ast

from cedjscan import (
    assignment_analysis,
    call_rules,
    class_analysis,
    control_flow_analysis,
    config_rules,
    function_analysis,
    import_analysis,
    path_analysis,
    scanner,
    settings_rules,
    template_rules,
    taint_analysis,
    upload_rules,
)


def test_scanner_delegates_template_and_config_files_to_rule_modules():
    assert scanner.scan_template_file is template_rules.scan_template_file
    assert scanner.scan_config_file is config_rules.scan_config_file
    assert scanner._has_database_url_credentials is config_rules._has_database_url_credentials


def test_scanner_composes_settings_and_upload_rule_mixins():
    assert issubclass(scanner._Visitor, settings_rules._SettingsRulesMixin)
    assert issubclass(scanner._Visitor, upload_rules._UploadRulesMixin)
    assert scanner._flask_upload_size_limit_status is upload_rules._flask_upload_size_limit_status


def test_scanner_composes_taint_analysis_mixin_and_reexports_expression_helper():
    assert issubclass(scanner._Visitor, taint_analysis._TaintAnalysisMixin)
    assert scanner._sql_expression_kind is taint_analysis._sql_expression_kind


def test_scanner_composes_class_analysis_mixin():
    assert issubclass(scanner._Visitor, class_analysis._ClassAnalysisMixin)


def test_scanner_composes_function_analysis_mixin():
    assert issubclass(scanner._Visitor, function_analysis._FunctionAnalysisMixin)
    assert scanner._Visitor.visit_Module is function_analysis._FunctionAnalysisMixin.visit_Module


def test_scanner_composes_path_analysis_mixin():
    assert issubclass(scanner._Visitor, path_analysis._PathAnalysisMixin)


def test_scanner_composes_import_analysis_mixin():
    assert issubclass(scanner._Visitor, import_analysis._ImportAnalysisMixin)


def test_scanner_composes_control_flow_analysis_mixin():
    assert issubclass(scanner._Visitor, control_flow_analysis._ControlFlowAnalysisMixin)


def test_scanner_composes_assignment_analysis_mixin():
    assert issubclass(scanner._Visitor, assignment_analysis._AssignmentAnalysisMixin)


def test_scanner_reexports_result_models_from_dedicated_module():
    from cedjscan import result_models

    assert scanner.Finding is result_models.Finding
    assert scanner.ScanResult is result_models.ScanResult
    result = scanner.ScanResult()
    result.add("app.py", 12, "TEST-001", "low", "message", "fix")
    finding = result.findings[0]
    assert finding == result_models.Finding(
        "app.py", 12, "TEST-001", "low", "message", "fix", finding.dataflow
    )
    assert finding.dataflow[0]["kind"] == "source"
    assert finding.dataflow[-1]["kind"] == "sink"
    assert result.counts_by_severity == {"low": 1}


def test_scanner_composes_visitor_support_helpers():
    from cedjscan import visitor_support

    assert issubclass(scanner._Visitor, visitor_support._VisitorSupportMixin)
    assert scanner._Visitor.visit_With is visitor_support._VisitorSupportMixin.visit_With
    assert (
        scanner._Visitor._is_external_entity_feature
        is visitor_support._VisitorSupportMixin._is_external_entity_feature
    )
    assert scanner._Visitor._is_html_escaped is visitor_support._VisitorSupportMixin._is_html_escaped
    assert (
        scanner._Visitor._contains_unescaped_request_path
        is visitor_support._VisitorSupportMixin._contains_unescaped_request_path
    )


def test_scanner_uses_call_rules_mixin_dispatcher():
    assert issubclass(scanner._Visitor, call_rules._CallRulesMixin)
    assert scanner._Visitor.visit_Call is call_rules._CallRulesMixin.visit_Call


def test_scanner_delegates_scan_pipeline_to_dedicated_module():
    from cedjscan import scan_pipeline

    assert scanner._scan_python_file is scan_pipeline.scan_python_file
    assert scanner._scan_directory is scan_pipeline.scan_directory


def test_constructor_taint_resolves_keyword_arguments_and_method_owners():
    visitor = scanner._Visitor("app.py", scanner.ScanResult())
    visitor.visit(
        ast.parse(
            "class RemoteClient:\n"
            "    def __init__(self, url, query):\n"
            "        self.url = url\n"
            "        self.query = f'SELECT {query}'\n"
            "    def fetch(self):\n"
            "        pass\n"
        )
    )

    initializer, owner = visitor._resolve_class_method_owner("RemoteClient", "__init__")
    assert initializer is not None
    assert owner == "RemoteClient"
    assert visitor._resolve_class_method_owner("RemoteClient", "missing") == (None, None)

    call = ast.parse(
        "RemoteClient("
        "url=request.args.get('url'), "
        "query=f'SELECT {user_input}'"
        ")"
    ).body[0].value
    path_attrs, sql_attrs = visitor._constructor_taint(call, "RemoteClient")

    assert "url" in path_attrs
    assert "query" in sql_attrs
