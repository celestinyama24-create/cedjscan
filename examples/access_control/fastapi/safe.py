"""Intentionally safe FastAPI-style SQLAlchemy examples."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

router = APIRouter()


@router.get("/documents/{document_id}")
def read_my_document(
    document_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    document = (
        db.query(Document)
        .filter_by(owner_id=current_user.id)
        .filter(Document.id == document_id)
        .first()
    )
    return {"id": document.id, "body": document.body}


@router.get("/catalogue/{item_id}")
def read_public_item(item_id: int, db: Session = Depends(get_db)):
    # Public catalogue data is intentionally available to all users.
    item = db.query(CatalogueItem).filter_by(
        id=item_id, is_public=True
    ).first()
    return {"id": item.id, "label": item.label}
