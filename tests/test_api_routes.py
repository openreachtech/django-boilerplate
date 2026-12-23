"""Plain routes: healthz, me, login, logout, and deny-by-default authentication.

Protects:
- every route sits under /api/ and every route outside PUBLIC_PATHS answers 401 without login
- /api/healthz answers a constant without login
- /api/v1/me sets the CSRF cookie even on 401 and lists only the caller's accounts ordered by name
- /api/v1/login and /api/v1/logout enforce CSRF, validate inputs, and manage DB sessions
- every route answers 405 to a method it does not accept before CSRF runs, as JSON with Allow
"""

import json
import logging
import types

import pytest
from django.contrib.sessions.models import Session
from django.http import HttpResponse
from django.test import Client, override_settings
from django.urls import URLPattern, URLResolver, clear_url_caches, include, path

from app.api import PUBLIC_PATHS
from app.contracts import MeResponse
from app.models import Customer, Membership
from config.urls import urlpatterns
from tests.helpers import assert_shape

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
METHODS_WITH_BODY = ("get", "post", "put", "patch", "delete", "options", "trace")
UNSAFE_METHODS = ("post", "put", "patch", "delete")
NOT_ALLOWED = {"detail": "This method is not allowed."}
CSRF_FAILED = {"detail": "CSRF verification failed."}


def _iter_routes(patterns, prefix: str = "") -> list[str]:
    routes: list[str] = []
    for entry in patterns:
        joined = f"{prefix}{entry.pattern}"
        if isinstance(entry, URLResolver):
            routes.extend(_iter_routes(entry.url_patterns, joined))
        elif isinstance(entry, URLPattern):
            routes.append(joined)
    return routes


def _iter_callbacks(patterns):
    callbacks = []
    for entry in patterns:
        if isinstance(entry, URLResolver):
            callbacks.extend(_iter_callbacks(entry.url_patterns))
        elif isinstance(entry, URLPattern):
            callbacks.append((str(entry.pattern), entry.callback))
    return callbacks


ALL_ROUTES = sorted(_iter_routes(urlpatterns))
PROTECTED_ROUTES = [f"/{route}" for route in ALL_ROUTES if route not in PUBLIC_PATHS]


def test_every_route_sits_under_api_prefix():
    for route in ALL_ROUTES:
        assert route.startswith("api/")


def test_iter_routes_walks_nested_include_resolvers():
    nested = [path("api/v1/nested/", include(([path("items", lambda r: None)], "nested")))]
    assert _iter_routes(nested) == ["api/v1/nested/items"]


@pytest.mark.django_db
@pytest.mark.parametrize("path", PROTECTED_ROUTES)
def test_every_route_outside_the_public_list_refuses_anonymous_caller_on_every_method(client, path):
    statuses = {method: getattr(client, method)(path).status_code for method in HTTP_METHODS}
    assert set(statuses.values()) <= {401, 405}, statuses
    assert 401 in statuses.values(), statuses


@pytest.mark.django_db
@pytest.mark.parametrize("path", [f"/{route}" for route in ALL_ROUTES])
def test_every_route_answers_an_unaccepted_method_with_json_and_the_allow_header(client, path):
    responses = {method: getattr(client, method)(path) for method in METHODS_WITH_BODY}
    refused = {method: r for method, r in responses.items() if r.status_code == 405}
    assert refused, path
    for method, response in refused.items():
        assert response["Content-Type"] == "application/json", method
        assert response.json() == NOT_ALLOWED, method
        assert response["Allow"] in {"GET", "POST"}, method


@pytest.mark.django_db
def test_a_get_on_the_action_endpoint_answers_405_as_json_with_allow_post(client, reader):
    client.force_login(reader)
    response = client.get("/api/v1/call")
    assert response.status_code == 405
    assert response["Content-Type"] == "application/json"
    assert response.json() == NOT_ALLOWED
    assert response["Allow"] == "POST"


@pytest.mark.django_db
def test_a_post_on_the_health_check_answers_405_as_json_with_allow_get(client):
    response = client.post("/api/healthz")
    assert response.status_code == 405
    assert response["Content-Type"] == "application/json"
    assert response.json() == NOT_ALLOWED
    assert response["Allow"] == "GET"


@pytest.mark.django_db
def test_a_head_request_on_a_post_route_keeps_the_allow_header(client):
    response = client.head("/api/v1/login")
    assert response.status_code == 405
    assert response["Allow"] == "POST"


@pytest.mark.django_db
def test_the_health_check_answers_a_constant_without_login(client):
    response = client.get("/api/healthz")
    assert response.status_code == 200
    assert response.json() == {"ok": True}


@pytest.mark.django_db
def test_the_health_check_refuses_other_methods(client):
    assert client.post("/api/healthz").status_code == 405


@pytest.mark.django_db
def test_me_returns_401_without_login_and_still_sets_csrf_cookie(client):
    response = client.get("/api/v1/me")
    assert response.status_code == 401
    assert response.json() == {"detail": "Sign in to continue."}
    assert "csrftoken" in response.cookies
    assert response.cookies["csrftoken"].value


@pytest.mark.django_db
def test_me_refuses_other_methods(client, reader):
    client.force_login(reader)
    assert client.post("/api/v1/me").status_code == 405


@pytest.mark.django_db
def test_me_lists_caller_and_accounts_ordered_by_name(client, writer, customer, other_customer):
    zeta = Customer.objects.create(name="Zeta Corp")
    alpha = Customer.objects.create(name="Alpha Corp")
    Membership.objects.create(user=writer, customer=zeta, can_write=False)
    Membership.objects.create(user=writer, customer=alpha, can_write=False)
    client.force_login(writer)

    response = client.get("/api/v1/me")
    assert response.status_code == 200
    body = response.json()
    assert_shape(body, MeResponse)
    assert body == {
        "user": {"id": writer.id, "username": "writer", "email": "writer@example.com"},
        "customers": [
            {"id": customer.id, "name": "Acme Corp", "can_write": True},
            {"id": alpha.id, "name": "Alpha Corp", "can_write": False},
            {"id": zeta.id, "name": "Zeta Corp", "can_write": False},
        ],
    }


@pytest.mark.django_db
def test_me_needs_no_account_header(client, reader):
    client.force_login(reader)
    assert client.get("/api/v1/me").status_code == 200


@pytest.mark.django_db
def test_me_carries_no_secret_column(client, reader):
    client.force_login(reader)
    assert "password" not in client.get("/api/v1/me").content.decode("utf-8")


@pytest.mark.django_db
def test_login_refuses_request_without_csrf_token(reader):
    csrf_client = Client(enforce_csrf_checks=True)
    response = csrf_client.post(
        "/api/v1/login",
        data=json.dumps({"username": "reader", "password": "reader-test-password"}),
        content_type="application/json",
    )
    assert response.status_code == 403
    assert response.json() == CSRF_FAILED
    assert "Allow" not in response
    assert Session.objects.count() == 0
    assert csrf_client.get("/api/v1/me").status_code == 401


@pytest.mark.django_db
@pytest.mark.parametrize(
    "value", ["9" * 4301, "[" * 100_000 + "]" * 100_000], ids=["number", "nesting"]
)
def test_login_refuses_json_too_large_to_read(client, value):
    response = client.post(
        "/api/v1/login", data='{"username": ' + value + "}", content_type="application/json"
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "The body holds a number or a nesting too large to read."}


@pytest.mark.django_db
def test_login_refuses_bad_json_and_invalid_fields(client):
    utf16_body = json.dumps({"username": "reader", "password": "x"}).encode("utf-16")
    utf32_body = json.dumps({"username": "reader", "password": "x"}).encode("utf-32")
    for payload in ("not json", b"\x80\x81", utf16_body, utf32_body):
        bad_json = client.post("/api/v1/login", data=payload, content_type="application/json")
        assert bad_json.status_code == 400
        assert bad_json.json() == {"detail": "The body is not JSON."}

    missing = client.post(
        "/api/v1/login", data=json.dumps({"username": "reader"}), content_type="application/json"
    )
    assert missing.status_code == 400
    assert "fields" in missing.json()
    assert "password" in missing.json()["fields"]


@pytest.mark.django_db
def test_login_accepts_long_django_passwords_up_to_4096_chars(client):
    from django.contrib.auth import get_user_model

    long_secret = "p" * 200
    get_user_model().objects.create_user(
        username="longpass",
        email="longpass@example.com",
        password=long_secret,
    )
    ok = client.post(
        "/api/v1/login",
        data=json.dumps({"username": "longpass", "password": long_secret}),
        content_type="application/json",
    )
    assert ok.status_code == 200

    too_long = client.post(
        "/api/v1/login",
        data=json.dumps({"username": "longpass", "password": "p" * 4097}),
        content_type="application/json",
    )
    assert too_long.status_code == 400
    assert "password" in too_long.json()["fields"]


@pytest.mark.django_db
def test_login_refuses_invalid_credentials_and_audits_without_logging_password(
    client, reader, audit_lines, caplog
):
    secret = "wrong-secret-password-999"  # noqa: S105
    response = client.post(
        "/api/v1/login",
        data=json.dumps({"username": "reader", "password": secret}),
        content_type="application/json",
    )
    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid username or password."}
    assert [line["reason"] for line in audit_lines()] == ["invalid_credentials"]
    assert secret not in caplog.text


@pytest.mark.django_db
def test_login_and_logout_round_trip_with_csrf(reader, customer):
    csrf_client = Client(enforce_csrf_checks=True)
    csrf_client.get("/api/v1/me")
    token = csrf_client.cookies["csrftoken"].value

    login_response = csrf_client.post(
        "/api/v1/login",
        data=json.dumps({"username": "reader", "password": "reader-test-password"}),
        content_type="application/json",
        headers={"X-CSRFToken": token},
    )
    assert login_response.status_code == 200
    assert login_response.json() == {
        "user": {"id": reader.id, "username": "reader", "email": "reader@example.com"},
        "customers": [{"id": customer.id, "name": "Acme Corp", "can_write": False}],
    }
    assert csrf_client.get("/api/v1/me").status_code == 200

    rotated_token = csrf_client.cookies["csrftoken"].value
    logout_no_csrf = csrf_client.post("/api/v1/logout")
    assert logout_no_csrf.status_code == 403
    assert logout_no_csrf.json() == CSRF_FAILED
    assert "Allow" not in logout_no_csrf
    assert csrf_client.get("/api/v1/me").status_code == 200

    logout_response = csrf_client.post(
        "/api/v1/logout",
        headers={"X-CSRFToken": rotated_token},
    )
    assert logout_response.status_code == 200
    assert logout_response.json() == {"ok": True}
    assert csrf_client.get("/api/v1/me").status_code == 401


@pytest.mark.django_db
def test_login_and_logout_refuse_get(client, reader):
    assert client.get("/api/v1/login").status_code == 405
    client.force_login(reader)
    assert client.get("/api/v1/logout").status_code == 405


def test_every_route_declares_allowed_methods():
    callbacks = _iter_callbacks(urlpatterns)
    assert callbacks
    for route, callback in callbacks:
        allowed = getattr(callback, "allowed_methods", None)
        assert isinstance(allowed, tuple) and allowed, route
        assert all(isinstance(method, str) and method.isupper() for method in allowed), route


def test_method_not_allowed_middleware_runs_before_csrf_middleware(settings):
    method_idx = settings.MIDDLEWARE.index("app.middleware.MethodNotAllowedMiddleware")
    csrf_idx = settings.MIDDLEWARE.index("django.middleware.csrf.CsrfViewMiddleware")
    assert method_idx < csrf_idx


@pytest.mark.django_db
@pytest.mark.parametrize("route_path", [f"/{route}" for route in ALL_ROUTES])
def test_every_route_answers_405_before_csrf_on_unaccepted_methods(route_path):
    csrf_client = Client(enforce_csrf_checks=True)
    responses = {method: getattr(csrf_client, method)(route_path) for method in METHODS_WITH_BODY}
    allow_headers = {r["Allow"] for r in responses.values() if r.status_code == 405}
    assert len(allow_headers) == 1, route_path
    allow_header = next(iter(allow_headers))
    allowed = {m.strip().lower() for m in allow_header.split(",")}

    for method, response in responses.items():
        if method not in allowed:
            assert response.status_code == 405, (route_path, method)
            assert response["Content-Type"] == "application/json", (route_path, method)
            assert response.json() == NOT_ALLOWED, (route_path, method)
            assert response["Allow"] == allow_header, (route_path, method)
        elif method in UNSAFE_METHODS:
            assert response.status_code == 403, (route_path, method)
            assert response["Content-Type"] == "application/json", (route_path, method)
            assert response.json() == CSRF_FAILED, (route_path, method)
            assert "Allow" not in response, (route_path, method)


@pytest.mark.django_db
def test_post_without_csrf_on_healthz_answers_405_with_allow_and_security_headers(caplog):
    csrf_client = Client(enforce_csrf_checks=True)
    with caplog.at_level(logging.WARNING, logger="django.request"):
        response = csrf_client.post("/api/healthz")

    assert response.status_code == 405
    assert response["Content-Type"] == "application/json"
    assert response.json() == NOT_ALLOWED
    assert response["Allow"] == "GET"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    assert "csrftoken" not in response.cookies
    method_logs = [r for r in caplog.records if "Method Not Allowed" in r.getMessage()]
    assert len(method_logs) == 1


@pytest.mark.django_db
def test_post_without_csrf_on_me_answers_405_with_allow_get(reader):
    anonymous = Client(enforce_csrf_checks=True)
    anon_response = anonymous.post("/api/v1/me")
    assert anon_response.status_code == 405
    assert anon_response["Content-Type"] == "application/json"
    assert anon_response.json() == NOT_ALLOWED
    assert anon_response["Allow"] == "GET"
    assert "csrftoken" not in anon_response.cookies

    signed_in = Client(enforce_csrf_checks=True)
    signed_in.force_login(reader)
    auth_response = signed_in.post("/api/v1/me")
    assert auth_response.status_code == 405
    assert auth_response["Content-Type"] == "application/json"
    assert auth_response.json() == NOT_ALLOWED
    assert auth_response["Allow"] == "GET"


@pytest.mark.django_db
@pytest.mark.parametrize("method", ["put", "patch", "delete"])
def test_unaccepted_unsafe_methods_without_csrf_on_action_endpoint_answer_405(
    reader, customer, method
):
    csrf_client = Client(enforce_csrf_checks=True)
    csrf_client.force_login(reader)
    response = getattr(csrf_client, method)(
        "/api/v1/call",
        data=json.dumps({"action": "list_items"}),
        content_type="application/json",
        headers={"X-Customer-Id": str(customer.id)},
    )
    assert response.status_code == 405
    assert response["Content-Type"] == "application/json"
    assert response.json() == NOT_ALLOWED
    assert response["Allow"] == "POST"


@pytest.mark.django_db
def test_undeclared_view_still_enforces_csrf():
    raw_urlconf = types.ModuleType("tests._raw_urlconf")
    raw_urlconf.urlpatterns = [path("api/raw", lambda request: HttpResponse("ok"))]
    clear_url_caches()
    try:
        with override_settings(ROOT_URLCONF=raw_urlconf):
            csrf_client = Client(enforce_csrf_checks=True)
            response = csrf_client.post("/api/raw")
    finally:
        clear_url_caches()

    assert response.status_code == 403
    assert response.json() == CSRF_FAILED
    assert "Allow" not in response
