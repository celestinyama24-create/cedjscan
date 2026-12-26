def delete_document(document_id):
    Document.query.filter_by(
        status="draft", id=document_id, owner_id=current_user.id
    ).delete()
