"""Intentionally vulnerable FastAPI-style SQLAlchemy examples.

Do not deploy this fixture. It demonstrates missing object-level authorization.
"""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

router = APIRouter()


@router.get("/documents/{document_id}")
def read_document(document_id: int, db: Session = Depends(get_db)):
    # The request path selects a document without restricting its owner.
    document = db.query(Document).filter(Document.id == document_id).first()
    return {"id": document.id, "body": document.body}


@router.patch("/documents/{document_id}")
def update_document(
    document_id: int,
    payload: DocumentUpdate,
    db: Session = Depends(get_db),
):
    # A second unscoped lookup reaches a sensitive object mutation.
    document = db.query(Document).filter(Document.id == document_id).first()
    document.title = payload.title
    db.commit()
    return {"updated": True}
