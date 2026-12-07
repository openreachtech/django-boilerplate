"""Stubs are served only in development through the full action endpoint.

Protects:
- stubs are served only with DEBUG on, listed in SERVED_STUB_ACTIONS, and registered
- served stubs still enforce authentication, write permission, and validation
- every registered stub has a validator
- list_items matches ListItemsResult and paginates with limit, offset, and total
"""

from datetime import datetime, timedelta

import pytest

from app import arguments, stubs
from app.contracts import ItemSummary, ListItemsResult
from tests.helpers import assert_shape


class NoArgumentsSerializer(arguments.StrictSerializer):
    pass


def _stub_write(principal, args):
    return {"saved": True}


@pytest.fixture
def stubbed(monkeypatch):
    monkeypatch.setitem(stubs.STUB_ACTIONS, "stub_write", _stub_write)
    monkeypatch.setitem(arguments.VALIDATORS, "stub_write", NoArgumentsSerializer)


def test_every_registered_stub_has_a_validator():
    assert set(stubs.STUB_ACTIONS) <= set(arguments.VALIDATORS)


def test_a_stub_is_not_served_without_debug(stubbed, settings):
    settings.DEBUG = False
    settings.SERVED_STUB_ACTIONS = ["stub_write"]
    assert not stubs.serves("stub_write")


def test_a_stub_that_is_not_listed_is_not_served(stubbed, settings):
    settings.DEBUG = True
    settings.SERVED_STUB_ACTIONS = []
    assert not stubs.serves("stub_write")


def test_a_listed_name_with_no_registered_stub_is_not_served(settings):
    settings.DEBUG = True
    settings.SERVED_STUB_ACTIONS = ["stub_write"]
    assert not stubs.serves("stub_write")


def test_a_listed_registered_stub_is_served_with_debug(stubbed, settings):
    settings.DEBUG = True
    settings.SERVED_STUB_ACTIONS = ["stub_write"]
    assert stubs.serves("stub_write")


@pytest.mark.django_db
def test_a_served_stub_answers_a_caller_who_may_write(stubbed, call_as_writer, settings):
    settings.SERVED_STUB_ACTIONS = ["stub_write"]
    response = call_as_writer("stub_write")
    assert response.json()["result"] == {"saved": True}


@pytest.mark.django_db
def test_a_served_stub_is_still_refused_to_a_caller_without_write_permission(
    stubbed, call_as_reader, settings
):
    settings.SERVED_STUB_ACTIONS = ["stub_write"]
    assert call_as_reader("stub_write").status_code == 403


@pytest.mark.django_db
def test_a_served_stub_is_still_refused_without_login(stubbed, client, settings):
    settings.DEBUG = True
    settings.SERVED_STUB_ACTIONS = ["stub_write"]
    assert client.post("/api/v1/call").status_code == 401


def test_list_items_stub_matches_its_result_types():
    result = stubs.list_items(None, {"limit": 20, "offset": 0})
    assert_shape(result, ListItemsResult)
    assert result["total"] == 12
    assert len(result["items"]) == 12
    for item in result["items"]:
        assert_shape(item, ItemSummary)
        assert item["code"].startswith("STUB-")
        assert item["name"].startswith("Stub Item ")
        assert datetime.fromisoformat(item["created_at"]).utcoffset() == timedelta(0)


def test_list_items_stub_paginates_with_limit_and_offset():
    page_one = stubs.list_items(None, {"limit": 5, "offset": 0})
    page_two = stubs.list_items(None, {"limit": 5, "offset": 5})
    page_three = stubs.list_items(None, {"limit": 5, "offset": 10})
    past_end = stubs.list_items(None, {"limit": 5, "offset": 20})

    assert [item["id"] for item in page_one["items"]] == [1001, 1002, 1003, 1004, 1005]
    assert [item["id"] for item in page_two["items"]] == [1006, 1007, 1008, 1009, 1010]
    assert [item["id"] for item in page_three["items"]] == [1011, 1012]
    assert past_end == {"items": [], "limit": 5, "offset": 20, "total": 12}


def test_list_items_stub_is_deterministic_and_covers_both_statuses():
    first = stubs.list_items(None, {"limit": 20, "offset": 0})
    second = stubs.list_items(None, {"limit": 20, "offset": 0})
    assert first == second
    assert {item["status"] for item in first["items"]} == {"active", "archived"}


@pytest.mark.django_db
def test_list_items_stub_is_served_through_the_endpoint_in_debug(call_as_reader, settings):
    settings.DEBUG = True
    settings.SERVED_STUB_ACTIONS = ["list_items"]
    response = call_as_reader("list_items", {"limit": 5, "offset": 5})
    body = response.json()
    assert response.status_code == 200
    assert body["ok"] is True
    assert body["isError"] is False
    assert body["result"]["limit"] == 5
    assert body["result"]["offset"] == 5
    assert body["result"]["total"] == 12
    assert len(body["result"]["items"]) == 5


@pytest.mark.django_db
def test_list_items_stub_is_not_served_when_debug_is_false(call_as_reader, settings):
    settings.DEBUG = False
    settings.SERVED_STUB_ACTIONS = ["list_items"]
    response = call_as_reader("list_items")
    assert response.status_code == 200
    assert response.json()["result"] == {"items": [], "limit": 20, "offset": 0, "total": 0}
