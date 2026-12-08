from __future__ import annotations

from datetime import UTC

from app.auth import Principal
from app.contracts import ItemSummary, ListItemsArguments, ListItemsResult
from app.models import Item


def list_items(principal: Principal, arguments: ListItemsArguments) -> ListItemsResult:
    limit = arguments["limit"]
    offset = arguments["offset"]
    items = Item.objects.for_customer(principal.customer_id).order_by("-created_at", "-id")
    return {
        "items": [_item_summary(item) for item in items[offset : offset + limit]],
        "limit": limit,
        "offset": offset,
        "total": items.count(),
    }


def _item_summary(item: Item) -> ItemSummary:
    return {
        "id": item.id,
        "code": item.code,
        "name": item.name,
        "status": item.status,
        "created_at": item.created_at.astimezone(UTC).isoformat(),
    }
