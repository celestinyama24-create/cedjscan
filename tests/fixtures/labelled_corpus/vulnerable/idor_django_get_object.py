def read_document(request, document_id):
    document = get_object_or_404(Document, pk=document_id)
    return JsonResponse({"id": document.id})
