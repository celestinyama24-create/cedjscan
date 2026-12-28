# SAFE
def delete_own_document(pk, request):
    Document.objects.filter(pk=pk, owner=request.user).delete()
