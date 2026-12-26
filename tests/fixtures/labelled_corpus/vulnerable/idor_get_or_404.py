def read_document(document_id):
    document = db.get_or_404(Document, document_id)
    return {"id": document.id, "title": document.title}
