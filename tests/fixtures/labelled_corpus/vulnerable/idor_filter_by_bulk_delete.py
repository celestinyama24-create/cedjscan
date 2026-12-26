def remove_document(document_id):
    db.session.query(Document).filter_by(id=document_id).delete()
