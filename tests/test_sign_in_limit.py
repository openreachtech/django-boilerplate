"""Repeated failed sign-ins are refused for a while, counted in the database.

Protects:
- the sixth attempt for one username within 15 minutes answers 429 with Retry-After, even with the
  right password, and the answer is the same whether the username exists or not
- a refused attempt starts no session, records no attempt and leaves one auth.refused line
- the 21st attempt from one client address within 15 minutes answers 429; other addresses go on
- failures 15 minutes old no longer count and are deleted by the next attempt
- a successful sign-in clears its username's failures and no other username's
- a failed sign-in records one attempt; an invalid payload records none
- the limits and the window come from settings
"""

import json
from datetime import UTC, datetime, timedelta

import pytest
from django.contrib.sessions.models import Session
from django.utils import timezone

from app.models import SignInAttempt

pytestmark = pytest.mark.django_db

LOGIN = "/api/v1/login"
NOW = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
TOO_MANY = {"detail": "Too many sign-in attempts. Try again later."}


@pytest.fixture(autouse=True)
def frozen_now(monkeypatch):
    monkeypatch.setattr(timezone, "now", lambda: NOW)


def _login(client, username, secret, **extra):
    return client.post(
        LOGIN,
        data=json.dumps({"username": username, "password": secret}),
        content_type="application/json",
        **extra,
    )


def _seed(*ages, username="reader", address="127.0.0.1"):
    SignInAttempt.objects.bulk_create(
        SignInAttempt(username=username, address=address, attempted_at=NOW - timedelta(seconds=age))
        for age in ages
    )


def _attempts():
    return sorted(SignInAttempt.objects.values_list("username", "address", "attempted_at"))


def test_a_failed_sign_in_records_one_attempt_with_username_and_address(client, reader):
    assert _login(client, "reader", "wrong").status_code == 401
    assert _attempts() == [("reader", "127.0.0.1", NOW)]


def test_an_invalid_payload_records_no_attempt(client, reader):
    response = client.post(
        LOGIN, data=json.dumps({"username": "reader"}), content_type="application/json"
    )
    assert response.status_code == 400
    assert _attempts() == []


def test_the_sixth_attempt_for_one_username_is_refused_even_with_the_right_password(
    client, reader, audit_lines
):
    _seed(60, 60, 60, 60, 60)
    before = _attempts()

    response = _login(client, "reader", "reader-test-password")

    assert response.status_code == 429
    assert response.json() == TOO_MANY
    # 900 s window - 60 s since the failures = 840 s
    assert response["Retry-After"] == "840"
    assert Session.objects.count() == 0
    assert _attempts() == before
    assert audit_lines() == [
        {
            "event": "auth.refused",
            "reason": "too_many_attempts",
            "code": "too_many_requests",
            "user": None,
            "customer": None,
            "path": LOGIN,
            "method": "POST",
        }
    ]


def test_an_unknown_username_gets_the_same_refusal(client):
    _seed(60, 60, 60, 60, 60, username="nobody")
    response = _login(client, "nobody", "anything")
    assert response.status_code == 429
    assert response.json() == TOO_MANY
    assert response["Retry-After"] == "840"


def test_retry_after_waits_until_enough_failures_leave_the_window(client, reader):
    _seed(400, 500, 600, 700, 800)
    response = _login(client, "reader", "reader-test-password")
    assert response.status_code == 429
    # the oldest of the five failures leaves the window at 900 - 800 = 100 s
    assert response["Retry-After"] == "100"


def test_failures_15_minutes_old_no_longer_count(client, reader):
    _seed(900, 900, 900, 900, 900)
    assert _login(client, "reader", "reader-test-password").status_code == 200


def test_expired_attempts_are_deleted_by_the_next_attempt(client, reader):
    _seed(900, 1000, username="someone")
    _seed(899, username="someone")
    assert _login(client, "reader", "wrong").status_code == 401
    assert _attempts() == [
        ("reader", "127.0.0.1", NOW),
        ("someone", "127.0.0.1", NOW - timedelta(seconds=899)),
    ]


def test_a_successful_sign_in_clears_its_username_failures_only(client, reader):
    _seed(60, 60, 60, 60)
    _seed(60, 60, username="writer")

    assert _login(client, "reader", "reader-test-password").status_code == 200
    assert _attempts() == [("writer", "127.0.0.1", NOW - timedelta(seconds=60))] * 2


def test_another_username_signs_in_while_one_is_limited(client, reader, writer):
    _seed(60, 60, 60, 60, 60)
    assert _login(client, "writer", "writer-test-password").status_code == 200


def test_the_21st_attempt_from_one_address_is_refused(client, writer):
    for index in range(20):
        _seed(60, username=f"user{index}")

    response = _login(client, "writer", "writer-test-password")

    assert response.status_code == 429
    assert response.json() == TOO_MANY
    assert Session.objects.count() == 0


def test_another_address_signs_in_while_one_is_limited(client, writer):
    for index in range(20):
        _seed(60, username=f"user{index}")
    response = _login(client, "writer", "writer-test-password", REMOTE_ADDR="192.0.2.7")
    assert response.status_code == 200


def test_the_limits_and_the_window_come_from_settings(client, reader, settings):
    settings.SIGN_IN_FAILURES_PER_USERNAME = 2
    settings.SIGN_IN_FAILURE_WINDOW_SECONDS = 60
    _seed(30, 30)
    response = _login(client, "reader", "reader-test-password")
    assert response.status_code == 429
    assert response["Retry-After"] == "30"


def test_the_address_limit_comes_from_settings(client, writer, settings):
    settings.SIGN_IN_FAILURES_PER_ADDRESS = 2
    _seed(60, username="user1")
    _seed(60, username="user2")
    assert _login(client, "writer", "writer-test-password").status_code == 429


def test_the_defaults_are_5_per_username_and_20_per_address_in_15_minutes(settings):
    assert settings.SIGN_IN_FAILURES_PER_USERNAME == 5
    assert settings.SIGN_IN_FAILURES_PER_ADDRESS == 20
    assert settings.SIGN_IN_FAILURE_WINDOW_SECONDS == 900
