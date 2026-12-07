"""The action endpoint resolves a call in fixed order, enforces CSRF, and wraps results.

Protects:
- CSRF is enforced on POST /api/v1/call with JSON 403 refusal and works after login rotation
- permission is checked before arguments, and arguments before the handler
- handler results are wrapped in the envelope, and ActionError becomes HTTP 200 with isError
- unexpected exceptions are never turned into an envelope
- writes are audited once with allow-listed targets only; reads are not audited
- the handler receives the principal scoped to the account in the header
"""

import json

import pytest
from django.test import Client
from rest_framework import serializers

from app import api, arguments
from app.actions import ActionError


class FakeArgumentsSerializer(arguments.StrictSerializer):
    n = serializers.IntegerField(min_value=1, max_value=10, default=1)
    slug = serializers.CharField(max_length=20, required=False)
    note = serializers.CharField(max_length=50, required=False)


@pytest.fixture
def handled(monkeypatch):
    received = []

    def fake_read(principal, args):
        received.append(("fake_read", principal, args))
        return {"greeting": "こんにちは", "n": args["n"]}

    def fake_write(principal, args):
        received.append(("fake_write", principal, args))
        return {"saved": True}

    def fake_fail(principal, args):
        received.append(("fake_fail", principal, args))
        raise ActionError("not_found", "No such thing.")

    for name, handler in [
        ("fake_read", fake_read),
        ("fake_write", fake_write),
        ("fake_fail", fake_fail),
    ]:
        monkeypatch.setitem(api.ACTIONS, name, handler)
        monkeypatch.setitem(arguments.VALIDATORS, name, FakeArgumentsSerializer)
    monkeypatch.setattr(api, "READ_ONLY_ACTIONS", frozenset({"fake_read"}))
    return received


@pytest.mark.django_db
def test_a_read_is_wrapped_in_the_envelope(handled, call_as_reader):
    response = call_as_reader("fake_read", {"n": 3})
    assert response.status_code == 200
    assert response.json() == {
        "ok": True,
        "action": "fake_read",
        "isError": False,
        "result": {"greeting": "こんにちは", "n": 3},
    }


@pytest.mark.django_db
def test_non_ascii_text_is_sent_as_is(handled, call_as_reader):
    response = call_as_reader("fake_read")
    assert "こんにちは" in response.content.decode("utf-8")


@pytest.mark.django_db
def test_the_handler_gets_the_principal_scoped_to_the_header_account(
    handled, call_as_writer, writer, customer
):
    call_as_writer("fake_write")
    _, principal, _ = handled[0]
    assert (principal.user_id, principal.customer_id, principal.can_write) == (
        writer.id,
        customer.id,
        True,
    )


@pytest.mark.django_db
def test_an_expected_failure_is_http_200_with_is_error(handled, call_as_writer):
    response = call_as_writer("fake_fail")
    assert response.status_code == 200
    assert response.json() == {
        "ok": False,
        "action": "fake_fail",
        "isError": True,
        "result": {"error": "not_found", "message": "No such thing."},
    }


@pytest.mark.django_db
def test_an_unexpected_exception_is_not_turned_into_an_envelope(
    handled, call_as_writer, monkeypatch
):
    def broken(principal, args):
        raise RuntimeError("a bug")

    monkeypatch.setitem(api.ACTIONS, "fake_write", broken)
    with pytest.raises(RuntimeError, match="a bug"):
        call_as_writer("fake_write")


@pytest.mark.django_db
def test_invalid_arguments_never_reach_the_handler(handled, call_as_reader):
    response = call_as_reader("fake_read", {"n": 99})
    assert response.status_code == 200
    assert response.json()["isError"] is True
    assert response.json()["result"]["error"] == "invalid_arguments"
    assert handled == []


@pytest.mark.django_db
@pytest.mark.parametrize("key", sorted(arguments.StrictSerializer.FORBIDDEN_KEYS))
def test_arguments_that_claim_an_account_or_a_role_never_reach_the_handler(
    handled, call_as_reader, key
):
    response = call_as_reader("fake_read", {key: 1})
    assert response.json()["result"]["error"] == "invalid_arguments"
    assert handled == []


@pytest.mark.django_db
def test_a_reader_is_refused_a_write_before_its_arguments_are_checked(handled, call_as_reader):
    response = call_as_reader("fake_write", {"n": 99})
    assert response.status_code == 403
    assert response.json() == {"detail": "This operation needs write permission."}
    assert handled == []


@pytest.mark.django_db
def test_a_write_is_audited_once_with_only_allow_listed_targets(
    handled, call_as_writer, audit_lines, caplog
):
    call_as_writer("fake_write", {"slug": "abc", "note": "private free text"})
    lines = audit_lines()
    assert len(lines) == 1
    assert (lines[0]["event"], lines[0]["target"], lines[0]["outcome"]) == (
        "action.write",
        {"slug": "abc"},
        "ok",
    )
    assert "private free text" not in caplog.text


@pytest.mark.django_db
def test_a_failed_write_is_audited_with_its_error_code(handled, call_as_writer, audit_lines):
    call_as_writer("fake_fail")
    assert [line["outcome"] for line in audit_lines()] == ["not_found"]


@pytest.mark.django_db
def test_a_read_leaves_no_audit_line(handled, call_as_reader, audit_lines):
    call_as_reader("fake_read")
    assert audit_lines() == []


@pytest.mark.django_db
def test_a_refused_write_is_audited_once(handled, call_as_reader, audit_lines):
    call_as_reader("fake_write")
    assert [line["event"] for line in audit_lines()] == ["action.refused"]


@pytest.mark.django_db
def test_csrf_is_enforced_on_call_and_returns_json_403(handled, reader, customer):
    csrf_client = Client(enforce_csrf_checks=True)
    csrf_client.force_login(reader)
    response = csrf_client.post(
        "/api/v1/call",
        data=json.dumps({"action": "fake_read"}),
        content_type="application/json",
        headers={"X-Customer-Id": str(customer.id)},
    )
    assert response.status_code == 403
    assert response.json() == {"detail": "CSRF verification failed."}
    assert handled == []


@pytest.mark.django_db
def test_call_succeeds_with_csrf_token_after_login_rotation(handled, reader, customer):
    csrf_client = Client(enforce_csrf_checks=True)
    me_before = csrf_client.get("/api/v1/me")
    assert me_before.status_code == 401
    initial_token = csrf_client.cookies["csrftoken"].value

    login_response = csrf_client.post(
        "/api/v1/login",
        data=json.dumps({"username": "reader", "password": "reader-test-password"}),
        content_type="application/json",
        headers={"X-CSRFToken": initial_token},
    )
    assert login_response.status_code == 200
    rotated_token = csrf_client.cookies["csrftoken"].value
    assert rotated_token != initial_token

    stale_call = csrf_client.post(
        "/api/v1/call",
        data=json.dumps({"action": "fake_read"}),
        content_type="application/json",
        headers={"X-Customer-Id": str(customer.id), "X-CSRFToken": initial_token},
    )
    assert stale_call.status_code == 403
    assert handled == []

    fresh_call = csrf_client.post(
        "/api/v1/call",
        data=json.dumps({"action": "fake_read", "arguments": {"n": 2}}),
        content_type="application/json",
        headers={"X-Customer-Id": str(customer.id), "X-CSRFToken": rotated_token},
    )
    assert fresh_call.status_code == 200
    assert fresh_call.json()["result"] == {"greeting": "こんにちは", "n": 2}
