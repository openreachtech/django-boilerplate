"""Plain routes: healthz, me, login, logout, and deny-by-default authentication.

Protects:
- every route sits under /api/ and every route outside PUBLIC_PATHS answers 401 without login
- /api/healthz answers a constant without login
- /api/v1/me sets the CSRF cookie even on 401 and lists only the caller's accounts ordered by name
- /api/v1/login and /api/v1/logout enforce CSRF, validate inputs, and manage DB sessions
- every route answers 405 to a method it does not accept, as JSON with the Allow header
"""

import json

import pytest
from django.test import Client
from django.urls import URLPattern, URLResolver, include, path

from app.api import PUBLIC_PATHS
from app.contracts import MeResponse
from app.models import Customer, Membership
from config.urls import urlpatterns
from tests.helpers import assert_shape

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
METHODS_WITH_BODY = ("get", "post", "put", "patch", "delete", "options", "trace")
NOT_ALLOWED = {"detail": "This method is not allowed."}


def _iter_routes(patterns, prefix: str = "") -> list[str]:
    routes: list[str] = []
    for entry in patterns:
        joined = f"{prefix}{entry.pattern}"
        if isinstance(entry, URLResolver):
            routes.extend(_iter_routes(entry.url_patterns, joined))
        elif isinstance(entry, URLPattern):
            routes.append(joined)
    return routes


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
    assert response.json() == {"detail": "CSRF verification failed."}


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
