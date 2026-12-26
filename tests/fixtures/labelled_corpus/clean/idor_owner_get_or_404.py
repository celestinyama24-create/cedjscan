def read_document(document_id):
    document = get_object_or_404(Document, pk=document_id, owner=request.user)
    return {"id": document.id}
