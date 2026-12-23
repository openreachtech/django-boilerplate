"""The action endpoint refuses bad requests before spending work.

Protects:
- no login answers 401; missing or malformed account header answers 400
- an account the caller may not use answers 403, identical to a non-existent account
- malformed bodies, unknown actions, and wrong methods are refused
- text holding a lone surrogate, which no answer could repeat, is refused
- a number too long or a nesting too deep to read is refused
- the account check runs before the body check
"""

import json

import pytest
from django.contrib.auth import get_user_model

CALL = "/api/v1/call"


def _post(client, body, **headers):
    return client.post(
        CALL, data=json.dumps(body), content_type="application/json", headers=headers
    )


@pytest.mark.django_db
def test_a_call_without_login_is_refused_with_401(client):
    response = _post(client, {"action": "anything"}, **{"X-Customer-Id": "1"})
    assert response.status_code == 401
    assert response.json() == {"detail": "Sign in to continue."}


@pytest.mark.django_db
def test_a_call_without_an_account_header_is_refused_with_400(client, reader):
    client.force_login(reader)
    response = _post(client, {"action": "anything"})
    assert response.status_code == 400
    assert response.json() == {"detail": "The X-Customer-Id header is required."}


@pytest.mark.django_db
@pytest.mark.parametrize(
    "value", ["0", "01", "abc", "-1", "1.5", "1 2", "9223372036854775808", "9" * 19, "9" * 20]
)
def test_a_malformed_account_header_is_refused_with_400(client, reader, value):
    client.force_login(reader)
    response = _post(client, {"action": "anything"}, **{"X-Customer-Id": value})
    assert response.status_code == 400


@pytest.mark.django_db
def test_the_max_signed_64_bit_customer_id_reaches_membership_check(client, reader):
    client.force_login(reader)
    response = _post(client, {"action": "anything"}, **{"X-Customer-Id": "9223372036854775807"})
    assert response.status_code == 403
    assert response.json() == {"detail": "You do not have access to this customer."}


@pytest.mark.django_db
def test_an_account_the_caller_is_not_granted_is_refused_with_403(client, reader, other_customer):
    client.force_login(reader)
    response = _post(client, {"action": "anything"}, **{"X-Customer-Id": str(other_customer.id)})
    assert response.status_code == 403
    assert response.json() == {"detail": "You do not have access to this customer."}


@pytest.mark.django_db
def test_an_account_that_does_not_exist_gets_the_same_403(client, reader):
    client.force_login(reader)
    response = _post(client, {"action": "anything"}, **{"X-Customer-Id": "999999"})
    assert response.status_code == 403
    assert response.json() == {"detail": "You do not have access to this customer."}


@pytest.mark.django_db
def test_an_unknown_action_is_refused_with_400(call_as_reader):
    response = call_as_reader("no_such_action")
    assert response.status_code == 400
    assert response.json() == {"detail": "unknown action: no_such_action"}


@pytest.mark.django_db
@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        b"\x80\x81",
        json.dumps({"action": "list_items"}).encode("utf-16"),
        json.dumps({"action": "list_items"}).encode("utf-32"),
    ],
)
def test_a_body_that_is_not_json_is_refused_with_400(client, reader, customer, payload):
    client.force_login(reader)
    response = client.post(
        CALL,
        data=payload,
        content_type="application/json",
        headers={"X-Customer-Id": str(customer.id)},
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "The body is not JSON."}


@pytest.mark.django_db
@pytest.mark.parametrize(
    "body",
    [
        {"action": "list_items", "arguments": {"\ud800": 1}},
        {"action": "list_items", "arguments": {"limit": "\udfff"}},
        {"action": "list_items", "arguments": {"limit": [{"deep": "a\ud800b"}]}},
        {"action": "\ud800"},
    ],
)
def test_text_holding_a_lone_surrogate_is_refused_with_400(client, reader, customer, body):
    client.force_login(reader)
    response = _post(client, body, **{"X-Customer-Id": str(customer.id)})
    assert response.status_code == 400
    assert response.json() == {"detail": "The body holds text that is not valid Unicode."}


@pytest.mark.django_db
@pytest.mark.parametrize(
    "arguments",
    ['{"limit": ' + "9" * 4301 + "}", '{"limit": ' + "[" * 100_000 + "]" * 100_000 + "}"],
    ids=["number", "nesting"],
)
def test_json_too_large_to_read_is_refused_with_400(client, reader, customer, arguments):
    client.force_login(reader)
    response = client.post(
        CALL,
        data='{"action": "list_items", "arguments": ' + arguments + "}",
        content_type="application/json",
        headers={"X-Customer-Id": str(customer.id)},
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "The body holds a number or a nesting too large to read."}


@pytest.mark.django_db
def test_a_character_outside_the_basic_plane_is_no_lone_surrogate(client, reader, customer):
    client.force_login(reader)
    body = {"action": "list_items", "arguments": {"\U0001f600": 1}}
    response = _post(client, body, **{"X-Customer-Id": str(customer.id)})
    assert response.status_code == 200
    assert response.json()["result"]["fields"] == {"\U0001f600": ["Unknown field."]}


@pytest.mark.django_db
@pytest.mark.parametrize("body", [[], {}, {"action": 5}])
def test_a_body_without_an_action_string_is_refused_with_400(client, reader, customer, body):
    client.force_login(reader)
    response = _post(client, body, **{"X-Customer-Id": str(customer.id)})
    assert response.status_code == 400
    assert response.json() == {"detail": "The body needs an action."}


@pytest.mark.django_db
@pytest.mark.parametrize("arguments", [[1], [], "", 0, False])
def test_arguments_that_are_not_an_object_are_refused_with_400(client, reader, customer, arguments):
    client.force_login(reader)
    response = _post(
        client, {"action": "x", "arguments": arguments}, **{"X-Customer-Id": str(customer.id)}
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "arguments must be an object."}


@pytest.mark.django_db
def test_the_account_is_checked_before_the_body(client, reader, other_customer):
    client.force_login(reader)
    response = client.post(
        CALL,
        data="not json",
        content_type="application/json",
        headers={"X-Customer-Id": str(other_customer.id)},
    )
    assert response.status_code == 403


@pytest.mark.django_db
def test_a_get_on_the_call_route_is_refused_with_405(client, reader, customer):
    client.force_login(reader)
    response = client.get(CALL, headers={"X-Customer-Id": str(customer.id)})
    assert response.status_code == 405


@pytest.mark.django_db
def test_a_user_with_no_membership_cannot_use_any_account(client, customer):
    stranger = get_user_model().objects.create_user(username="stranger")
    client.force_login(stranger)
    response = _post(client, {"action": "anything"}, **{"X-Customer-Id": str(customer.id)})
    assert response.status_code == 403
