def read_document(document_id):
    query = Document.query.filter_by(id=document_id)
    query = query.filter_by(owner_id=current_user.id)
    document = query.first()
    return jsonify({"id": document.id, "title": document.title})
