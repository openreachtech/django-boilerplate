"""Development login is local DEBUG only and resolves real memberships.

Protects:
- /api/dev/login routes answer 404 and dev cookies are ignored unless local DEBUG with DEV_LOGIN
- choosing a user sets a signed cookie and uses real DB memberships
- tampered cookies and unknown users answer 401
- the development logout ends the Django session too, so no password user is handed back
- the development cookie names start with SESSION_COOKIE_NAME, so two local stacks keep apart
- dev routes answer unaccepted methods with JSON 405 before CSRF and enforce CSRF on accepted POSTs
- DEV_LOGIN_AS resolves the user and emits a WARNING auth.dev_login audit line
"""

import importlib
import json

import pytest
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.core.files.uploadedfile import SimpleUploadedFile
from django.http import HttpResponse
from django.test import Client
from django.urls import URLPattern, clear_url_caches

import config.urls
from app import api, arguments
from app.auth import DEV_AS_SALT, dev_as_cookie, dev_logged_out_cookie

pytestmark = pytest.mark.django_db


def _signed_dev_cookie(username: str) -> str:
    response = HttpResponse()
    response.set_signed_cookie(dev_as_cookie(), username, salt=DEV_AS_SALT)
    return response.cookies[dev_as_cookie()].value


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
    client.cookies[dev_as_cookie()] = _signed_dev_cookie(reader.username)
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
    assert dev_as_cookie() in chosen.cookies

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
    client.cookies[dev_as_cookie()] = "tampered:value"
    assert client.get("/api/v1/me").status_code == 401
    assert [line["reason"] for line in audit_lines()] == ["invalid_dev_cookie"]

    client.cookies[dev_as_cookie()] = _signed_dev_cookie("no-such-user")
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


def test_dev_logout_ends_the_password_session_too(enable_dev_login, client, reader, writer):
    login_response = client.post(
        "/api/v1/login",
        data=json.dumps({"username": "writer", "password": "writer-test-password"}),
        content_type="application/json",
    )
    assert login_response.status_code == 200
    client.post(
        "/api/dev/login/choose",
        data=json.dumps({"username": "reader"}),
        content_type="application/json",
    )
    assert client.get("/api/v1/me").json()["user"]["username"] == "reader"
    assert Session.objects.count() == 1

    assert client.post("/api/dev/logout").status_code == 200

    assert Session.objects.count() == 0
    assert client.get("/api/v1/me").status_code == 401


@pytest.mark.parametrize("stack", ["sessionid", "acceptance_sessionid"])
def test_choosing_an_identity_writes_the_cookie_named_after_the_stack(
    enable_dev_login, client, reader, settings, stack
):
    settings.SESSION_COOKIE_NAME = stack
    chosen = client.post(
        "/api/dev/login/choose",
        data=json.dumps({"username": "reader"}),
        content_type="application/json",
    )
    assert chosen.status_code == 200
    assert f"{stack}_dev_as" in chosen.cookies
    assert client.get("/api/v1/me").json()["user"]["username"] == "reader"


def test_two_session_cookie_names_keep_two_local_stacks_apart(
    enable_dev_login, client, reader, settings
):
    settings.DEV_LOGIN_AS = reader.username

    def me_on(stack):
        settings.SESSION_COOKIE_NAME = stack
        return client.get("/api/v1/me")

    for stack in ("sessionid", "acceptance_sessionid"):
        response = me_on(stack)
        assert response.status_code == 200
        assert response.json()["user"]["username"] == "reader"

    settings.SESSION_COOKIE_NAME = "acceptance_sessionid"
    assert client.post("/api/dev/logout").status_code == 200

    assert me_on("acceptance_sessionid").status_code == 401
    default_stack = me_on("sessionid")
    assert default_stack.status_code == 200
    assert default_stack.json()["user"]["username"] == "reader"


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


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("payload", "detail"),
    [
        ('{"username": "\\ud800"}', "The body holds text that is not valid Unicode."),
        (
            '{"username": ' + "9" * 4301 + "}",
            "The body holds a number or a nesting too large to read.",
        ),
        (
            '{"username": ' + "[" * 100_000 + "]" * 100_000 + "}",
            "The body holds a number or a nesting too large to read.",
        ),
    ],
    ids=["lone surrogate", "number", "nesting"],
)
def test_dev_login_choose_refuses_the_bodies_the_api_refuses(
    enable_dev_login, client, payload, detail
):
    response = client.post("/api/dev/login/choose", data=payload, content_type="application/json")
    assert response.status_code == 400
    assert response.json() == {"detail": detail}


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
    assert dev_logged_out_cookie() not in logout_response.cookies
    assert client.get("/api/v1/me").status_code == 401


def test_dev_login_as_setting_resolves_user_and_audits_warning(
    enable_dev_login, client, reader, settings, audit_lines
):
    settings.DEV_LOGIN_AS = reader.username
    response = client.get("/api/v1/me")
    assert response.status_code == 200
    assert response.json()["user"]["username"] == "reader"
    assert audit_lines() == [{"event": "auth.dev_login", "as": "reader"}]


def test_dev_routes_declare_allowed_methods(enable_dev_login):
    dev_patterns = [
        entry
        for entry in config.urls.urlpatterns
        if isinstance(entry, URLPattern) and str(entry.pattern).startswith("api/dev/")
    ]
    assert len(dev_patterns) == 3
    for entry in dev_patterns:
        allowed = getattr(entry.callback, "allowed_methods", None)
        assert isinstance(allowed, tuple) and allowed, str(entry.pattern)


@pytest.mark.parametrize(
    ("method", "path", "allow"),
    [
        ("post", "/api/dev/login", "GET"),
        ("put", "/api/dev/login", "GET"),
        ("patch", "/api/dev/login", "GET"),
        ("delete", "/api/dev/login", "GET"),
        ("put", "/api/dev/login/choose", "POST"),
        ("patch", "/api/dev/login/choose", "POST"),
        ("delete", "/api/dev/login/choose", "POST"),
        ("put", "/api/dev/logout", "POST"),
        ("patch", "/api/dev/logout", "POST"),
        ("delete", "/api/dev/logout", "POST"),
    ],
)
def test_dev_routes_answer_unaccepted_unsafe_methods_with_405_before_csrf(
    enable_dev_login, method, path, allow
):
    csrf_client = Client(enforce_csrf_checks=True)
    response = getattr(csrf_client, method)(path)
    assert response.status_code == 405
    assert response["Content-Type"] == "application/json"
    assert response.json() == {"detail": "This method is not allowed."}
    assert response["Allow"] == allow


def test_dev_post_routes_enforce_csrf_with_no_state_change(enable_dev_login, reader):
    csrf_client = Client(enforce_csrf_checks=True)

    choose_no_csrf = csrf_client.post(
        "/api/dev/login/choose",
        data=json.dumps({"username": "reader"}),
        content_type="application/json",
    )
    assert choose_no_csrf.status_code == 403
    assert choose_no_csrf.json() == {"detail": "CSRF verification failed."}
    assert "Allow" not in choose_no_csrf
    assert dev_as_cookie() not in choose_no_csrf.cookies
    assert csrf_client.get("/api/v1/me").status_code == 401

    listing = csrf_client.get("/api/dev/login")
    assert listing.status_code == 200
    token = listing.cookies["csrftoken"].value

    choose_with_csrf = csrf_client.post(
        "/api/dev/login/choose",
        data=json.dumps({"username": "reader"}),
        content_type="application/json",
        headers={"X-CSRFToken": token},
    )
    assert choose_with_csrf.status_code == 200
    assert csrf_client.get("/api/v1/me").json()["user"]["username"] == "reader"

    logout_no_csrf = csrf_client.post("/api/dev/logout")
    assert logout_no_csrf.status_code == 403
    assert logout_no_csrf.json() == {"detail": "CSRF verification failed."}
    assert "Allow" not in logout_no_csrf
    assert csrf_client.get("/api/v1/me").json()["user"]["username"] == "reader"

    logout_with_csrf = csrf_client.post("/api/dev/logout", headers={"X-CSRFToken": token})
    assert logout_with_csrf.status_code == 200
    assert csrf_client.get("/api/v1/me").status_code == 401


def test_dev_login_choose_reads_the_name_that_follows_a_file_in_the_form(
    enable_dev_login, client, reader
):
    upload = SimpleUploadedFile("photo.png", b"0" * 200_000)
    response = client.post("/api/dev/login/choose", {"file": upload, "username": "reader"})
    assert response.status_code == 200
    assert response.json()["username"] == "reader"
