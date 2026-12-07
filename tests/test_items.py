"""Real list_items read action: customer scoping, stable ordering, pagination, and shape.

Protects:
- list_items works in production mode (DEBUG=False) from PostgreSQL
- another customer's items never appear and never enter total
- items are ordered newest created_at first with id as tie-breaker
- limit, offset, total, and empty list match ListItemsResult and ItemSummary
"""

from datetime import UTC, datetime, timedelta
from typing import get_args, get_type_hints

import pytest

from app.api import ACTIONS
from app.constants.item_statuses import ItemStatus
from app.contracts import ItemSummary, ListItemsResult
from app.models import Item
from tests.helpers import assert_shape

pytestmark = pytest.mark.django_db


def _set_created_at(item: Item, when: datetime) -> Item:
    Item.objects.filter(pk=item.pk).update(created_at=when)
    item.refresh_from_db()
    return item


def test_list_items_is_registered_as_a_real_action():
    assert "list_items" in ACTIONS


def test_item_status_choices_match_item_summary_literal():
    literal_values = set(get_args(get_type_hints(ItemSummary)["status"]))
    assert set(ItemStatus.values) == literal_values


def test_list_items_returns_empty_list_when_customer_has_no_items(call_as_reader, settings):
    settings.DEBUG = False
    settings.SERVED_STUB_ACTIONS = []
    response = call_as_reader("list_items")
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is True
    assert body["isError"] is False
    assert body["result"] == {"items": [], "limit": 20, "offset": 0, "total": 0}


def test_list_items_excludes_another_customers_items_and_total(
    call_as_reader, customer, other_customer, settings
):
    settings.DEBUG = False
    settings.SERVED_STUB_ACTIONS = []
    mine = Item.objects.create(customer=customer, code="A-1", name="Mine", status=ItemStatus.ACTIVE)
    Item.objects.create(
        customer=other_customer, code="B-1", name="Theirs", status=ItemStatus.ARCHIVED
    )

    response = call_as_reader("list_items")
    assert response.status_code == 200
    result = response.json()["result"]
    assert_shape(result, ListItemsResult)
    assert result["total"] == 1
    assert len(result["items"]) == 1
    row = result["items"][0]
    assert_shape(row, ItemSummary)
    assert (row["id"], row["code"], row["name"], row["status"]) == (
        mine.id,
        "A-1",
        "Mine",
        "active",
    )
    assert datetime.fromisoformat(row["created_at"]).utcoffset() == timedelta(0)


def test_list_items_orders_by_created_at_desc_then_id_and_paginates(
    call_as_reader, customer, settings
):
    settings.DEBUG = False
    settings.SERVED_STUB_ACTIONS = []
    t1 = datetime(2026, 11, 1, 10, 0, tzinfo=UTC)
    t2 = datetime(2026, 11, 2, 10, 0, tzinfo=UTC)

    oldest = _set_created_at(Item.objects.create(customer=customer, code="I-1", name="Oldest"), t1)
    tie_first = _set_created_at(
        Item.objects.create(customer=customer, code="I-2", name="Tie A"), t2
    )
    tie_second = _set_created_at(
        Item.objects.create(customer=customer, code="I-3", name="Tie B"), t2
    )

    page1 = call_as_reader("list_items", {"limit": 2, "offset": 0}).json()["result"]
    page2 = call_as_reader("list_items", {"limit": 2, "offset": 2}).json()["result"]
    past = call_as_reader("list_items", {"limit": 2, "offset": 5}).json()["result"]

    assert [row["id"] for row in page1["items"]] == [tie_second.id, tie_first.id]
    assert (page1["limit"], page1["offset"], page1["total"]) == (2, 0, 3)

    assert [row["id"] for row in page2["items"]] == [oldest.id]
    assert (page2["limit"], page2["offset"], page2["total"]) == (2, 2, 3)

    assert past == {"items": [], "limit": 2, "offset": 5, "total": 3}
