def read_document(document_id):
    document = Document.query.get_or_404(document_id)
    return {"id": document.id}
