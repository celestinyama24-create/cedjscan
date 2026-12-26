def read_document(document_id):
    query = Document.query.filter_by(id=document_id, owner_id=current_user.id)
    document = query.first()
    return jsonify({"id": document.id, "title": document.title})
