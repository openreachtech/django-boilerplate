"""Development login is local DEBUG only and resolves real memberships.

Protects:
- /api/dev/login routes answer 404 and dev cookies are ignored unless local DEBUG with DEV_LOGIN
- choosing a user sets a signed cookie and uses real DB memberships
- tampered cookies and unknown users answer 401
- dev routes answer an unaccepted method with JSON 405 and the Allow header
- DEV_LOGIN_AS resolves the user and emits a WARNING auth.dev_login audit line
"""

import importlib
import json

import pytest
from django.contrib.auth import get_user_model
from django.http import HttpResponse
from django.urls import clear_url_caches

import config.urls
from app import api, arguments
from app.auth import DEV_AS_COOKIE, DEV_AS_SALT

pytestmark = pytest.mark.django_db


def _signed_dev_cookie(username: str) -> str:
    response = HttpResponse()
    response.set_signed_cookie(DEV_AS_COOKIE, username, salt=DEV_AS_SALT)
    return response.cookies[DEV_AS_COOKIE].value


@pytest.fixture
def enable_dev_login(settings):
    settings.DEBUG = True
    settings.DEV_LOGIN = True
    settings.DEPLOYED = False
    importlib.reload(config.urls)
    clear_url_caches()
    yield
    settings.DEBUG = False
    settings.DEV_LOGIN = False
    settings.DEPLOYED = False
    importlib.reload(config.urls)
    clear_url_caches()


def test_dev_login_routes_are_404_when_disabled(client):
    assert client.get("/api/dev/login").status_code == 404
    assert client.post("/api/dev/login/choose").status_code == 404
    assert client.post("/api/dev/logout").status_code == 404


def test_dev_cookie_is_ignored_when_deployed(client, reader, settings):
    settings.DEPLOYED = True
    settings.DEBUG = False
    settings.DEV_LOGIN = False
    client.cookies[DEV_AS_COOKIE] = _signed_dev_cookie(reader.username)
    assert client.get("/api/dev/login").status_code == 404
    assert client.get("/api/v1/me").status_code == 401


def test_dev_login_lists_users_and_signs_in_a_reader_with_real_grants(
    enable_dev_login, client, reader, customer, monkeypatch
):
    class EmptySerializer(arguments.StrictSerializer):
        pass

    monkeypatch.setitem(api.ACTIONS, "dev_write", lambda p, a: {"ok": True})
    monkeypatch.setitem(arguments.VALIDATORS, "dev_write", EmptySerializer)

    listing = client.get("/api/dev/login")
    assert listing.status_code == 200
    assert "csrftoken" in listing.cookies
    assert any(u["username"] == "reader" for u in listing.json()["users"])

    chosen = client.post(
        "/api/dev/login/choose",
        data=json.dumps({"username": "reader"}),
        content_type="application/json",
    )
    assert chosen.status_code == 200
    assert DEV_AS_COOKIE in chosen.cookies

    me_response = client.get("/api/v1/me")
    assert me_response.status_code == 200
    assert me_response.json()["user"]["username"] == "reader"
    assert me_response.json()["customers"] == [
        {"id": customer.id, "name": "Acme Corp", "can_write": False}
    ]

    write_response = client.post(
        "/api/v1/call",
        data=json.dumps({"action": "dev_write"}),
        content_type="application/json",
        headers={"X-Customer-Id": str(customer.id)},
    )
    assert write_response.status_code == 403

    logout_response = client.post("/api/dev/logout")
    assert logout_response.status_code == 200
    assert client.get("/api/v1/me").status_code == 401


def test_stranger_via_dev_login_has_no_customer_access(enable_dev_login, client, customer):
    get_user_model().objects.create_user(username="stranger", email="stranger@example.com")
    client.post(
        "/api/dev/login/choose",
        data=json.dumps({"username": "stranger"}),
        content_type="application/json",
    )
    assert client.get("/api/v1/me").json()["customers"] == []
    response = client.post(
        "/api/v1/call",
        data=json.dumps({"action": "list_items"}),
        content_type="application/json",
        headers={"X-Customer-Id": str(customer.id)},
    )
    assert response.status_code == 403


def test_tampered_and_unknown_dev_cookies_answer_401(enable_dev_login, client, audit_lines):
    client.cookies[DEV_AS_COOKIE] = "tampered:value"
    assert client.get("/api/v1/me").status_code == 401
    assert [line["reason"] for line in audit_lines()] == ["invalid_dev_cookie"]

    client.cookies[DEV_AS_COOKIE] = _signed_dev_cookie("no-such-user")
    assert client.get("/api/v1/me").status_code == 401
    assert [line["reason"] for line in audit_lines()] == ["invalid_dev_cookie", "unknown_dev_user"]


def test_real_login_and_logout_clear_dev_cookie(enable_dev_login, client, reader, writer):
    client.post(
        "/api/dev/login/choose",
        data=json.dumps({"username": "reader"}),
        content_type="application/json",
    )
    assert client.get("/api/v1/me").json()["user"]["username"] == "reader"

    login_response = client.post(
        "/api/v1/login",
        data=json.dumps({"username": "writer", "password": "writer-test-password"}),
        content_type="application/json",
    )
    assert login_response.status_code == 200
    assert client.get("/api/v1/me").json()["user"]["username"] == "writer"

    client.post(
        "/api/dev/login/choose",
        data=json.dumps({"username": "reader"}),
        content_type="application/json",
    )
    assert client.get("/api/v1/me").json()["user"]["username"] == "reader"

    logout_response = client.post("/api/v1/logout")
    assert logout_response.status_code == 200
    assert client.get("/api/v1/me").status_code == 401


@pytest.mark.parametrize(
    "payload",
    [
        b"\x80\x81",
        json.dumps({"username": "reader"}).encode("utf-16"),
        json.dumps({"username": "reader"}).encode("utf-32"),
    ],
)
def test_dev_login_choose_refuses_invalid_utf8_json_body(enable_dev_login, client, payload):
    response = client.post(
        "/api/dev/login/choose",
        data=payload,
        content_type="application/json",
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "The body is not JSON."}


@pytest.mark.parametrize(
    ("method", "path", "allow"),
    [
        ("post", "/api/dev/login", "GET"),
        ("get", "/api/dev/login/choose", "POST"),
        ("get", "/api/dev/logout", "POST"),
    ],
)
def test_dev_routes_answer_an_unaccepted_method_with_json_and_the_allow_header(
    enable_dev_login, client, method, path, allow
):
    response = getattr(client, method)(path)
    assert response.status_code == 405
    assert response["Content-Type"] == "application/json"
    assert response.json() == {"detail": "This method is not allowed."}
    assert response["Allow"] == allow


def test_real_session_wins_over_dev_login_as_and_logout_suppresses_default(
    enable_dev_login, client, reader, writer, settings
):
    settings.DEV_LOGIN_AS = reader.username
    assert client.get("/api/v1/me").json()["user"]["username"] == "reader"

    login_response = client.post(
        "/api/v1/login",
        data=json.dumps({"username": "writer", "password": "writer-test-password"}),
        content_type="application/json",
    )
    assert login_response.status_code == 200
    assert client.get("/api/v1/me").json()["user"]["username"] == "writer"

    logout_response = client.post("/api/v1/logout")
    assert logout_response.status_code == 200
    assert client.get("/api/v1/me").status_code == 401

    choose_response = client.post(
        "/api/dev/login/choose",
        data=json.dumps({"username": "writer"}),
        content_type="application/json",
    )
    assert choose_response.status_code == 200
    assert client.get("/api/v1/me").json()["user"]["username"] == "writer"


def test_dev_logout_suppresses_dev_login_as_until_next_choose(
    enable_dev_login, client, reader, settings
):
    settings.DEV_LOGIN_AS = reader.username
    assert client.get("/api/v1/me").status_code == 200

    assert client.post("/api/dev/logout").status_code == 200
    assert client.get("/api/v1/me").status_code == 401

    assert (
        client.post(
            "/api/dev/login/choose",
            data=json.dumps({"username": "reader"}),
            content_type="application/json",
        ).status_code
        == 200
    )
    assert client.get("/api/v1/me").json()["user"]["username"] == "reader"


def test_production_logout_does_not_set_dev_marker_cookie_and_ignores_dev_login_as(
    client, reader, settings
):
    settings.DEPLOYED = True
    settings.DEBUG = False
    settings.DEV_LOGIN = False
    settings.DEV_LOGIN_AS = reader.username

    assert client.get("/api/v1/me").status_code == 401
    client.force_login(reader)
    logout_response = client.post("/api/v1/logout")
    assert logout_response.status_code == 200
    assert "app_dev_logged_out" not in logout_response.cookies
    assert client.get("/api/v1/me").status_code == 401


def test_dev_login_as_setting_resolves_user_and_audits_warning(
    enable_dev_login, client, reader, settings, audit_lines
):
    settings.DEV_LOGIN_AS = reader.username
    response = client.get("/api/v1/me")
    assert response.status_code == 200
    assert response.json()["user"]["username"] == "reader"
    assert audit_lines() == [{"event": "auth.dev_login", "as": "reader"}]
