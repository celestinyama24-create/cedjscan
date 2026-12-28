# VULN IDOR-001
def delete_document(pk):
    Document.objects.filter(pk=pk).delete()
