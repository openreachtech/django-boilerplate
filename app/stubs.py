from __future__ import annotations

from django.conf import settings

from app.actions import ActionHandler
from app.auth import Principal
from app.contracts import ItemSummary, ListItemsArguments, ListItemsResult

_ALL_ITEMS: tuple[ItemSummary, ...] = (
    {
        "id": 1001,
        "code": "STUB-1001",
        "name": "Stub Item 1001",
        "status": "active",
        "created_at": "2026-10-12T10:00:00+00:00",
    },
    {
        "id": 1002,
        "code": "STUB-1002",
        "name": "Stub Item 1002",
        "status": "archived",
        "created_at": "2026-10-11T10:00:00+00:00",
    },
    {
        "id": 1003,
        "code": "STUB-1003",
        "name": "Stub Item 1003",
        "status": "active",
        "created_at": "2026-10-10T10:00:00+00:00",
    },
    {
        "id": 1004,
        "code": "STUB-1004",
        "name": "Stub Item 1004",
        "status": "active",
        "created_at": "2026-10-09T10:00:00+00:00",
    },
    {
        "id": 1005,
        "code": "STUB-1005",
        "name": "Stub Item 1005",
        "status": "archived",
        "created_at": "2026-10-08T10:00:00+00:00",
    },
    {
        "id": 1006,
        "code": "STUB-1006",
        "name": "Stub Item 1006",
        "status": "active",
        "created_at": "2026-10-07T10:00:00+00:00",
    },
    {
        "id": 1007,
        "code": "STUB-1007",
        "name": "Stub Item 1007",
        "status": "active",
        "created_at": "2026-10-06T10:00:00+00:00",
    },
    {
        "id": 1008,
        "code": "STUB-1008",
        "name": "Stub Item 1008",
        "status": "archived",
        "created_at": "2026-10-05T10:00:00+00:00",
    },
    {
        "id": 1009,
        "code": "STUB-1009",
        "name": "Stub Item 1009",
        "status": "active",
        "created_at": "2026-10-04T10:00:00+00:00",
    },
    {
        "id": 1010,
        "code": "STUB-1010",
        "name": "Stub Item 1010",
        "status": "active",
        "created_at": "2026-10-03T10:00:00+00:00",
    },
    {
        "id": 1011,
        "code": "STUB-1011",
        "name": "Stub Item 1011",
        "status": "archived",
        "created_at": "2026-10-02T10:00:00+00:00",
    },
    {
        "id": 1012,
        "code": "STUB-1012",
        "name": "Stub Item 1012",
        "status": "active",
        "created_at": "2026-10-01T10:00:00+00:00",
    },
)


def list_items(principal: Principal, arguments: ListItemsArguments) -> ListItemsResult:
    limit = arguments["limit"]
    offset = arguments["offset"]
    return {
        "items": list(_ALL_ITEMS[offset : offset + limit]),
        "limit": limit,
        "offset": offset,
        "total": len(_ALL_ITEMS),
    }


STUB_ACTIONS: dict[str, ActionHandler] = {
    "list_items": list_items,
}


def serves(action: str) -> bool:
    return bool(
        settings.DEBUG and action in settings.SERVED_STUB_ACTIONS and action in STUB_ACTIONS
    )
