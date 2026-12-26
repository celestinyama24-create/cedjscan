def delete_document(document_id):
    Document.query.filter_by(id=document_id).filter_by(
        owner_id=current_user.id
    ).delete()
