"""Repeated failed sign-ins are refused for a while, counted in the database.

Protects:
- the sixth attempt for one username within 15 minutes answers 429 with Retry-After, even with the
  right password, and the answer is the same whether the username exists or not
- a refused attempt starts no session, records no attempt and leaves one auth.refused line
- the 21st attempt from one client address within 15 minutes answers 429; other addresses go on
- failures 15 minutes old no longer count and are deleted by the next attempt
- a successful sign-in resets its username's count and no other username's, while the address
  count keeps those failures
- checking the limit records nothing, so an attempt in flight or a dead worker uses up no attempt
- a failure is recorded after its password check, so a concurrent success cannot erase it
- two parallel attempts at the last remaining one are both let through
- a failed sign-in records one attempt; an invalid payload records none
- the limits and the window come from settings
- behind SIGN_IN_TRUSTED_PROXY_HOPS proxies the address is that entry from the right of
  X-Forwarded-For, so clients behind one proxy count apart and a spoofed left entry changes nothing
- without a trustworthy entry the address count is skipped and the username count still holds
"""

import json
import threading
from datetime import UTC, datetime, timedelta

import pytest
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.db import connection
from django.test import Client, RequestFactory
from django.utils import timezone

from app import api, sign_in_limit
from app.models import SignInAttempt

pytestmark = pytest.mark.django_db

LOGIN = "/api/v1/login"
NOW = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
TOO_MANY = {"detail": "Too many sign-in attempts. Try again later."}
PROXY = "10.0.0.1"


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


def test_a_successful_sign_in_resets_its_username_count_only(client, reader, settings):
    _seed(60, 60, 60, 60)
    _seed(60, 60, username="writer")

    assert _login(client, "reader", "reader-test-password").status_code == 200
    assert sorted(SignInAttempt.objects.values_list("username", "cleared")) == [
        ("reader", True),
        ("reader", True),
        ("reader", True),
        ("reader", True),
        ("writer", False),
        ("writer", False),
    ]

    settings.SIGN_IN_FAILURES_PER_USERNAME = 2
    assert _login(client, "reader", "wrong").status_code == 401
    assert _login(client, "reader", "reader-test-password").status_code == 200


def test_a_successful_sign_in_keeps_its_failures_in_the_address_count(
    client, reader, writer, settings
):
    settings.SIGN_IN_FAILURES_PER_ADDRESS = 2
    assert _login(client, "reader", "wrong", REMOTE_ADDR="192.0.2.1").status_code == 401
    assert _login(client, "reader", "wrong", REMOTE_ADDR="192.0.2.1").status_code == 401
    ok = _login(client, "reader", "reader-test-password", REMOTE_ADDR="198.51.100.2")
    assert ok.status_code == 200

    response = _login(client, "writer", "writer-test-password", REMOTE_ADDR="192.0.2.1")

    assert response.status_code == 429
    assert response.json() == TOO_MANY


def test_checking_the_limit_records_nothing(reader):
    _seed(60)
    before = _attempts()
    assert sign_in_limit.begin("reader", "127.0.0.1", NOW) is None
    assert _attempts() == before


def test_an_attempt_in_flight_does_not_use_up_the_last_remaining_attempt(client, reader):
    _seed(60, 60, 60, 60)
    assert sign_in_limit.begin("reader", "127.0.0.1", NOW) is None
    assert _login(client, "reader", "reader-test-password").status_code == 200


def test_a_failure_recorded_after_a_concurrent_success_still_counts(client, reader):
    assert sign_in_limit.begin("reader", "127.0.0.1", NOW) is None
    assert _login(client, "reader", "reader-test-password").status_code == 200

    sign_in_limit.record_failure("reader", "127.0.0.1", NOW)

    assert list(SignInAttempt.objects.values_list("username", "address", "cleared")) == [
        ("reader", "127.0.0.1", False)
    ]


@pytest.mark.django_db(transaction=True)
def test_two_parallel_attempts_at_the_last_remaining_one_are_both_let_through(monkeypatch):
    get_user_model().objects.create_user(username="racer", password="racer-test-password")  # noqa: S106
    _seed(60, 60, 60, 60, username="racer")
    both_checked = threading.Barrier(2, timeout=5)
    real_authenticate = api.authenticate_credentials

    def authenticate_once_both_are_checked(request, **credentials):
        try:
            both_checked.wait()
        except threading.BrokenBarrierError:
            pass
        return real_authenticate(request, **credentials)

    monkeypatch.setattr(api, "authenticate_credentials", authenticate_once_both_are_checked)
    statuses = []

    def attempt():
        try:
            statuses.append(_login(Client(), "racer", "racer-test-password").status_code)
        finally:
            connection.close()

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert statuses == [200, 200]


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


def test_the_default_trusts_no_proxy_outside_a_deployment(settings):
    assert settings.SIGN_IN_TRUSTED_PROXY_HOPS == 0


@pytest.mark.parametrize(
    ("hops", "forwarded_for", "expected"),
    [
        (0, "203.0.113.9", PROXY),
        (1, "203.0.113.9", "203.0.113.9"),
        (1, " 198.51.100.4 , 203.0.113.9 ", "203.0.113.9"),
        (2, "198.51.100.4, 203.0.113.9", "198.51.100.4"),
        (1, "2001:db8::1", "2001:db8::1"),
        (1, "fe80::1%" + "a" * 60, "fe80::1"),
        (1, None, None),
        (1, "", None),
        (1, "198.51.100.4, ", None),
        (2, "203.0.113.9", None),
        (1, "not-an-address", None),
    ],
)
def test_the_client_address_is_the_trusted_hop_from_the_right(
    settings, hops, forwarded_for, expected
):
    settings.SIGN_IN_TRUSTED_PROXY_HOPS = hops
    headers = {} if forwarded_for is None else {"HTTP_X_FORWARDED_FOR": forwarded_for}
    request = RequestFactory().post(LOGIN, REMOTE_ADDR=PROXY, **headers)
    assert sign_in_limit.client_address(request) == expected


def test_two_clients_behind_one_proxy_are_counted_apart(client, writer, settings):
    settings.SIGN_IN_TRUSTED_PROXY_HOPS = 1
    for index in range(20):
        _seed(60, username=f"user{index}", address="198.51.100.4")

    limited = _login(
        client,
        "writer",
        "writer-test-password",
        REMOTE_ADDR=PROXY,
        HTTP_X_FORWARDED_FOR="198.51.100.4",
    )
    other = _login(
        client,
        "writer",
        "writer-test-password",
        REMOTE_ADDR=PROXY,
        HTTP_X_FORWARDED_FOR="203.0.113.9",
    )

    assert limited.status_code == 429
    assert other.status_code == 200


def test_a_failed_sign_in_behind_the_proxy_records_the_forwarded_address(client, reader, settings):
    settings.SIGN_IN_TRUSTED_PROXY_HOPS = 1
    response = _login(
        client,
        "reader",
        "wrong",
        REMOTE_ADDR=PROXY,
        HTTP_X_FORWARDED_FOR="192.0.2.50, 203.0.113.9",
    )
    assert response.status_code == 401
    assert _attempts() == [("reader", "203.0.113.9", NOW)]


def test_a_spoofed_left_entry_cannot_change_the_counted_address(client, writer, settings):
    settings.SIGN_IN_TRUSTED_PROXY_HOPS = 1
    for index in range(20):
        _seed(60, username=f"user{index}", address="198.51.100.4")
    before = _attempts()

    response = _login(
        client,
        "writer",
        "writer-test-password",
        REMOTE_ADDR=PROXY,
        HTTP_X_FORWARDED_FOR="203.0.113.9, 198.51.100.4",
    )

    assert response.status_code == 429
    assert response.json() == TOO_MANY
    assert Session.objects.count() == 0
    assert _attempts() == before


def test_without_the_header_the_address_count_is_skipped(client, writer, settings):
    settings.SIGN_IN_TRUSTED_PROXY_HOPS = 1
    for index in range(20):
        _seed(60, username=f"user{index}", address=PROXY)
        _seed(60, username=f"other{index}", address="")
    response = _login(client, "writer", "writer-test-password", REMOTE_ADDR=PROXY)
    assert response.status_code == 200


def test_without_the_header_the_username_limit_still_refuses(client, reader, settings):
    settings.SIGN_IN_TRUSTED_PROXY_HOPS = 1
    _seed(60, 60, 60, 60, 60, address="")
    before = _attempts()

    response = _login(client, "reader", "reader-test-password", REMOTE_ADDR=PROXY)

    assert response.status_code == 429
    assert response["Retry-After"] == "840"
    assert Session.objects.count() == 0
    assert _attempts() == before


def test_a_failed_sign_in_without_a_trusted_address_records_an_empty_address(
    client, reader, settings
):
    settings.SIGN_IN_TRUSTED_PROXY_HOPS = 1
    assert _login(client, "reader", "wrong", REMOTE_ADDR=PROXY).status_code == 401
    assert _attempts() == [("reader", "", NOW)]


def test_with_no_trusted_proxy_the_forwarded_header_is_ignored(client, writer, settings):
    settings.SIGN_IN_TRUSTED_PROXY_HOPS = 0
    for index in range(20):
        _seed(60, username=f"user{index}", address="192.0.2.7")
    response = _login(
        client,
        "writer",
        "writer-test-password",
        REMOTE_ADDR="192.0.2.7",
        HTTP_X_FORWARDED_FOR="203.0.113.9",
    )
    assert response.status_code == 429
