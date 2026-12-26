def read_item(item_id):
    item = CatalogueItem.query.filter_by(is_public=True).get_or_404(id=item_id)
    return {"id": item.id, "label": item.label}
