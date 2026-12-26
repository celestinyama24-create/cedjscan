"""Structural checks for the intentionally vulnerable/safe IDOR benchmark corpus."""
import ast
from pathlib import Path

from secuscan.scanner import scan_directory


ROOT = Path(__file__).parents[1] / "examples" / "access_control"


def _source(framework: str, filename: str) -> str:
    return (ROOT / framework / filename).read_text(encoding="utf-8")


def test_access_control_benchmark_fixtures_are_valid_python():
    for path in ROOT.rglob("*.py"):
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_flask_vulnerable_fixture_contains_unscoped_lookup_and_response():
    tree = ast.parse(_source("flask", "vulnerable.py"))
    calls = [
        (
            node.func.attr
            if isinstance(node.func, ast.Attribute)
            else node.func.id
        )
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, (ast.Attribute, ast.Name))
    ]
    assert "get" in calls
    assert "jsonify" in calls
    assert "save" in calls


def test_flask_safe_fixture_contains_owner_scoping_and_public_endpoint():
    source = _source("flask", "safe.py")
    assert "owner_id=current_user.id" in source
    assert "def read_public_catalogue_item" in source
    assert "is_public=True" in source


def test_django_vulnerable_fixture_contains_unscoped_object_retrieval():
    source = _source("django", "vulnerable.py")
    assert "get_object_or_404(Document, pk=document_id)" in source
    assert "Document.objects.get(pk=document_id)" in source
    assert "document.delete()" in source


def test_django_safe_fixture_contains_owner_and_permission_guards():
    source = _source("django", "safe.py")
    assert "owner=request.user" in source
    assert "request.user.has_perm" in source
    assert "is_public=True" in source


def test_fastapi_vulnerable_fixture_contains_unscoped_sqlalchemy_query():
    source = _source("fastapi", "vulnerable.py")
    assert "db.query(Document)" in source
    assert "Document.id == document_id" in source
    assert "document.title = payload.title" in source


def test_fastapi_safe_fixture_contains_current_principal_scope_and_public_scope():
    source = _source("fastapi", "safe.py")
    assert "owner_id=current_user.id" in source
    assert "is_public=True" in source


def test_scanner_reports_candidates_in_vulnerable_access_control_fixtures():
    for framework, filename in (
        ("flask", "vulnerable.py"),
        ("django", "vulnerable.py"),
        ("fastapi", "vulnerable.py"),
    ):
        result = scan_directory(ROOT / framework / filename)
        candidates = [finding for finding in result.findings if finding.rule == "IDOR-001"]
        assert candidates, f"No IDOR candidate reported for {framework}/{filename}"


def test_scanner_does_not_report_safe_or_public_access_control_fixtures():
    for framework, filename in (
        ("flask", "safe.py"),
        ("django", "safe.py"),
        ("fastapi", "safe.py"),
    ):
        result = scan_directory(ROOT / framework / filename)
        candidates = [finding for finding in result.findings if finding.rule == "IDOR-001"]
        assert not candidates, f"Unexpected IDOR candidate for {framework}/{filename}"


def test_scanner_skips_access_control_functions_with_branching_or_custom_guards(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def view(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    if can_access(document):\n"
        "        return JsonResponse({'id': document.id})\n"
        "    return JsonResponse({'error': 'forbidden'}, status=403)\n"
        "\n"
        "def delegated(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    authorize(document)\n"
        "    return JsonResponse({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_request_get_is_not_mistaken_for_an_orm_lookup(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def home():\n"
        "    display_name = request.args.get('name', 'visitor')\n"
        "    return render_template('hello.html', display_name=display_name)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_scanner_accepts_a_dominating_denial_guard_for_object_access(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def view(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    if not can_access(document):\n"
        "        abort(403)\n"
        "    return JsonResponse({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_scanner_does_not_accept_an_authorization_guard_after_the_sink(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def view(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    document.title = 'changed'\n"
        "    if not can_access(document):\n"
        "        abort(403)\n"
        "    return response\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_guarded_flask_django_and_fastapi_fixtures_are_not_reported_as_idor():
    for framework in ("flask", "django", "fastapi"):
        path = ROOT / framework / "guarded.py"
        result = scan_directory(path)
        candidates = [finding for finding in result.findings if finding.rule == "IDOR-001"]
        assert not candidates, f"Unexpected IDOR candidate for guarded {framework} fixture"


def test_flask_sqlalchemy_get_or_404_with_route_id_is_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "@bp.route('/documents/<document_id>')\n"
        "def read_document(document_id):\n"
        "    document = db.get_or_404(Document, document_id)\n"
        "    return jsonify({'id': document.id, 'title': document.title})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_flask_sqlalchemy_first_or_404_with_route_id_is_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "@bp.route('/documents/<document_id>')\n"
        "def read_document(document_id):\n"
        "    document = db.first_or_404(\n"
        "        sa.select(Document).where(Document.id == document_id)\n"
        "    )\n"
        "    return jsonify({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_flask_sqlalchemy_username_lookup_is_not_assumed_to_be_idor(tmp_path):
    # A public profile lookup by username is not automatically an IDOR.
    # The narrow rule tracks explicit object-ID parameter names only.
    source = tmp_path / "app.py"
    source.write_text(
        "@bp.route('/user/<username>')\n"
        "def public_profile(username):\n"
        "    user = db.first_or_404(\n"
        "        sa.select(User).where(User.username == username)\n"
        "    )\n"
        "    return render_template('profile.html', user=user)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_flask_sqlalchemy_get_or_404_with_generic_id_parameter_is_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "@bp.route('/documents/<int:id>')\n"
        "def read_document(id):\n"
        "    document = db.get_or_404(Document, id)\n"
        "    return jsonify({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_django_lookup_with_generic_pk_parameter_is_reported(tmp_path):
    source = tmp_path / "views.py"
    source.write_text(
        "def read_document(pk):\n"
        "    document = Document.objects.get(pk=pk)\n"
        "    return JsonResponse({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_authentication_decorator_alone_does_not_suppress_object_access_candidate(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "@token_auth.login_required\n"
        "def read_private_document(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    return JsonResponse({'secret': document.secret})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]



def test_direct_return_of_unscoped_orm_lookup_is_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def get_user(id):\n"
        "    return db.get_or_404(User, id).to_dict()\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_direct_return_of_owner_scoped_orm_lookup_is_not_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def get_document(document_id):\n"
        "    return Document.objects.filter(owner=request.user).get(pk=document_id)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_direct_return_of_explicitly_public_orm_lookup_is_not_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def get_catalogue_item(id):\n"
        "    return CatalogueItem.objects.filter(is_public=True).get(pk=id)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]



def test_untrusted_owner_parameter_does_not_suppress_idor_candidate(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_document(document_id, owner_id):\n"
        "    return Document.objects.filter(owner_id=owner_id).get(pk=document_id)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_other_user_object_does_not_count_as_current_owner_scope(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_document(document_id, other_user):\n"
        "    return Document.objects.filter(owner=other_user).get(pk=document_id)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_authenticated_principal_owner_scopes_remain_suppressed(tmp_path):
    cases = (
        "def read_document(document_id):\n"
        "    return Document.objects.filter(owner=request.user).get(pk=document_id)\n",
        "def read_document(document_id):\n"
        "    return Document.objects.filter(owner_id=current_user.id).get(pk=document_id)\n",
        "def read_document(document_id):\n"
        "    return Document.objects.filter(owner_id=self.request.user.pk).get(pk=document_id)\n",
    )
    for source_text in cases:
        source = tmp_path / "app.py"
        source.write_text(source_text, encoding="utf-8")
        result = scan_directory(source)
        assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]



def test_nested_function_branch_does_not_suppress_outer_idor_candidate(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def view(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    def helper():\n"
        "        if feature_enabled():\n"
        "            return True\n"
        "        return False\n"
        "    return JsonResponse({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_nested_authorization_call_does_not_suppress_outer_idor_candidate(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def view(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    def helper():\n"
        "        authorize(document)\n"
        "    return JsonResponse({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_nested_permission_guard_does_not_protect_outer_idor_candidate(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def view(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    def helper():\n"
        "        if not can_access(document):\n"
        "            abort(403)\n"
        "    return JsonResponse({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]



def test_nested_function_body_is_not_counted_as_outer_object_sink(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def view(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    def helper():\n"
        "        return document\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_raw_sql_row_lookup_by_route_id_is_reported_as_idor(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_note(note_id, x_user_id):\n"
        "    row = conn.execute(\n"
        "        'SELECT id, owner_id, body FROM notes WHERE id = ?', (note_id,)\n"
        "    ).fetchone()\n"
        "    return dict(row)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_raw_sql_row_lookup_with_authenticated_owner_guard_is_not_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_note(note_id):\n"
        "    row = conn.execute(\n"
        "        'SELECT id, owner_id, body FROM notes WHERE id = ?', (note_id,)\n"
        "    ).fetchone()\n"
        "    if row['owner_id'] != current_user.id:\n"
        "        raise PermissionError()\n"
        "    return dict(row)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_client_controlled_identity_header_does_not_protect_raw_sql_row_lookup(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_note(note_id, x_user_id):\n"
        "    row = conn.execute(\n"
        "        'SELECT id, owner_id, body FROM notes WHERE id = ?', (note_id,)\n"
        "    ).fetchone()\n"
        "    if row['owner_id'] != x_user_id:\n"
        "        raise PermissionError()\n"
        "    return dict(row)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_raw_sql_owner_filter_bound_to_authenticated_principal_is_not_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_note(note_id):\n"
        "    row = conn.execute(\n"
        "        'SELECT id, owner_id, body FROM notes WHERE id = ? AND owner_id = ?',\n"
        "        (note_id, current_user.id),\n"
        "    ).fetchone()\n"
        "    return dict(row)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_raw_sql_idor_is_still_reported_after_not_found_guard(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_note(note_id):\n"
        "    row = conn.execute(\n"
        "        'SELECT id, owner_id, body FROM notes WHERE id = ?', (note_id,)\n"
        "    ).fetchone()\n"
        "    if row is None:\n"
        "        raise LookupError()\n"
        "    return dict(row)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_detects_filter_by_delete_with_request_id(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def delete_document(document_id):\n"
        "    Document.query.filter_by(id=document_id).delete()\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_filter_by_delete_with_multiple_filters_including_owner_is_safe(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def delete_document(document_id):\n"
        "    Document.query.filter_by(status='draft', id=document_id, owner_id=current_user.id).delete()\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_chained_filter_by_delete_with_owner_filter_is_safe(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def delete_document(document_id):\n"
        "    Document.query.filter_by(id=document_id).filter_by(owner_id=current_user.id).delete()\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_explicit_public_route_is_not_reported_as_idor(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "@public_route\n"
        "def read_catalogue(item_id):\n"
        "    item = db.get_or_404(CatalogueItem, item_id)\n"
        "    return {'id': item.id, 'name': item.name}\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_filter_by_with_explicit_public_flag_is_not_reported_for_read(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_catalogue(item_id):\n"
        "    item = CatalogueItem.query.filter_by(id=item_id, is_public=True).first_or_404()\n"
        "    return {'id': item.id}\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]



def test_chained_orm_query_aliases_are_reported_when_unscoped(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_document(document_id):\n"
        "    query = Document.query.filter_by(id=document_id)\n"
        "    document = query.first()\n"
        "    return jsonify({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_multi_stage_orm_query_aliases_are_reported_when_unscoped(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_document(document_id):\n"
        "    base_query = Document.query\n"
        "    filtered_query = base_query.filter_by(id=document_id)\n"
        "    document = filtered_query.first_or_404()\n"
        "    return jsonify({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_chained_orm_query_alias_with_owner_filter_is_safe(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_document(document_id):\n"
        "    query = Document.query.filter_by(id=document_id)\n"
        "    query = query.filter_by(owner_id=current_user.id)\n"
        "    document = query.first()\n"
        "    return jsonify({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_chained_orm_query_alias_with_authenticated_owner_filter_is_safe(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_document(document_id):\n"
        "    query = Document.query.filter_by(id=document_id, owner_id=current_user.id)\n"
        "    document = query.first()\n"
        "    return jsonify({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]



def test_orm_query_alias_can_be_copied_to_another_local_name(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_document(document_id):\n"
        "    query = Document.query.filter_by(id=document_id)\n"
        "    query_alias = query\n"
        "    document = query_alias.first()\n"
        "    document_alias = document\n"
        "    return jsonify({'id': document_alias.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_annotated_orm_query_aliases_are_tracked(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def read_document(document_id):\n"
        "    query: object = Document.query\n"
        "    filtered_query: object = query.filter_by(id=document_id)\n"
        "    document: object = filtered_query.first()\n"
        "    return jsonify({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]
