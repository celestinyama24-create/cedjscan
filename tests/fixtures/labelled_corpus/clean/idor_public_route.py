@public_route
def read_catalogue(item_id):
    item = db.get_or_404(CatalogueItem, item_id)
    return {"id": item.id, "name": item.name}
