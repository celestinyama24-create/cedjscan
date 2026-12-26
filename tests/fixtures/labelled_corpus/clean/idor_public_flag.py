def read_catalogue(item_id):
    item = CatalogueItem.query.filter_by(id=item_id, is_public=True).first_or_404()
    return {"id": item.id, "name": item.name}
