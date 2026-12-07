"""Arguments are refused unless a validator accepts them.

Protects:
- every action has a validator in VALIDATORS
- every validator refuses every key in StrictSerializer.FORBIDDEN_KEYS
- unknown keys and non-object inputs are refused
- pagination bounds (limit 1..100 default 20, offset 0..1_000_000 default 0) hold at edges
- nested field errors flatten to dotted field names
"""

import pytest
from rest_framework import serializers

from app.api import ALL_ACTIONS
from app.arguments import (
    VALIDATORS,
    ListItemsArgumentsSerializer,
    StrictSerializer,
    validate_arguments,
)
from app.contracts import ListItemsArguments


class ExampleArgumentsSerializer(StrictSerializer):
    limit = serializers.IntegerField(min_value=1, max_value=100, default=20)


class NestedArgumentsSerializer(StrictSerializer):
    inner = ExampleArgumentsSerializer()


def test_every_action_has_a_validator():
    assert VALIDATORS.keys() == ALL_ACTIONS


@pytest.mark.parametrize("action", sorted(VALIDATORS))
@pytest.mark.parametrize("key", sorted(StrictSerializer.FORBIDDEN_KEYS))
def test_every_validator_refuses_every_forbidden_key(action, key):
    _, error = validate_arguments(action, {key: 1})
    assert error["error"] == "invalid_arguments"
    assert key in error["fields"]


@pytest.mark.parametrize(
    "arguments",
    [{"x": 1}, {"customer_id": 9}, {"role": "admin"}, {"user": 1}, {"owner": 1}, {"roles": []}],
)
def test_a_strict_serializer_refuses_unknown_and_forbidden_keys(arguments):
    serializer = ExampleArgumentsSerializer(data=arguments)
    assert not serializer.is_valid()


@pytest.mark.parametrize("limit", [1, 100])
def test_list_items_limit_passes_at_bounds(limit):
    validated, error = validate_arguments("list_items", {"limit": limit})
    assert error is None
    assert validated == {"limit": limit, "offset": 0}


@pytest.mark.parametrize("limit", [0, 101, "x", None])
def test_list_items_limit_fails_outside_bounds(limit):
    _, error = validate_arguments("list_items", {"limit": limit})
    assert error["error"] == "invalid_arguments"
    assert error["fields"] == {"limit": ["Enter a whole number from 1 to 100."]}


@pytest.mark.parametrize("offset", [0, 1_000_000])
def test_list_items_offset_passes_at_bounds(offset):
    validated, error = validate_arguments("list_items", {"offset": offset})
    assert error is None
    assert validated == {"limit": 20, "offset": offset}


@pytest.mark.parametrize("offset", [-1, 1_000_001, "x", None])
def test_list_items_offset_fails_outside_bounds(offset):
    _, error = validate_arguments("list_items", {"offset": offset})
    assert error["error"] == "invalid_arguments"
    assert error["fields"] == {"offset": ["Enter a whole number from 0 to 1000000."]}


def test_omitted_pagination_keys_take_defaults():
    validated, error = validate_arguments("list_items", {})
    assert error is None
    assert validated == {"limit": 20, "offset": 0}


def test_a_value_that_is_not_an_object_is_refused():
    serializer = ExampleArgumentsSerializer(data=[1])
    assert not serializer.is_valid()


def test_list_items_serializer_matches_arguments_typed_dict():
    keys = ListItemsArguments.__required_keys__ | ListItemsArguments.__optional_keys__
    assert set(ListItemsArgumentsSerializer().fields) == keys


def test_list_items_refuses_unknown_keys():
    _, error = validate_arguments("list_items", {"page": 1})
    assert error["fields"] == {"page": ["Unknown field."]}


def test_nested_errors_are_keyed_by_dotted_field(monkeypatch):
    monkeypatch.setitem(VALIDATORS, "nested", NestedArgumentsSerializer)
    _, error = validate_arguments("nested", {"inner": {"limit": 0}})
    assert list(error["fields"]) == ["inner.limit"]
