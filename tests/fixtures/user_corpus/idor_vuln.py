from django.shortcuts import get_object_or_404

# VULN IDOR-001
def delete_by_filter(document_id):
    Document.objects.filter(pk=document_id).delete()

# VULN IDOR-001
def django_get_object_or_404(document_id):
    document = get_object_or_404(Document, pk=document_id)
    document.delete()

# VULN IDOR-001
def delete_by_filter_by(document_id):
    Document.query.filter_by(id=document_id).delete()

# VULN IDOR-001
def flask_get_or_404(id):
    document = db.get_or_404(id)
    document.title = "changed"
    document.save()

# VULN IDOR-001
def query_filter_first(document_id):
    document = Document.objects.filter(pk=document_id).first()
    document.delete()

# VULN IDOR-001
def query_filter_by_first_or_404(document_id):
    document = Document.query.filter_by(id=document_id).first_or_404()
    document.save()

# VULN IDOR-001
def django_get_then_write(pk):
    document = Document.objects.get(pk=pk)
    document.title = "changed"
    document.save()
