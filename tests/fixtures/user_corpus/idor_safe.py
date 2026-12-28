from django.shortcuts import get_object_or_404

# SAFE
def multi_condition_filter_delete(document_id, request):
    Document.objects.filter(pk=document_id, owner=request.user).delete()

# SAFE
def multi_stage_owner_filter_delete(document_id, request):
    Document.objects.filter(pk=document_id).filter(owner=request.user).delete()

# SAFE
def owner_scoped_get_object(document_id, request):
    document = get_object_or_404(Document, pk=document_id, owner=request.user)
    document.delete()

# SAFE
def handler_bound_lookup(pk, request):
    document = request.user.documents.get(pk=pk)
    return document

# SAFE
@public_route
def public_catalogue(id):
    document = Document.objects.get(pk=id)
    return document
