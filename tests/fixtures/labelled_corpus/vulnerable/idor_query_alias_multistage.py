def read_document(document_id):
    base_query = Document.query
    filtered_query = base_query.filter_by(id=document_id)
    document = filtered_query.first_or_404()
    return jsonify({"id": document.id, "title": document.title})
