def delete_document(document_id):
    Document.query.filter_by(id=document_id).delete()
