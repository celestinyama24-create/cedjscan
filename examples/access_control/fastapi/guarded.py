"""FastAPI-style example protected by a simple object-level denial guard."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

router = APIRouter()


@router.get("/documents/{document_id}")
def read_document(
    document_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    document = db.query(Document).filter(Document.id == document_id).first()
    if not can_access(current_user, document):
        raise HTTPException(status_code=403)
    return {"id": document.id, "body": document.body}
