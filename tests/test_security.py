"""Security headers, DB sessions, CSRF cookie flags, and deploy checks pass.

Protects:
- responses carry X-Frame-Options, Content-Security-Policy, and related security headers
- sessions use the database backend and CSRF_COOKIE_HTTPONLY is False
- manage.py check --deploy passes with production-like settings
- a file sent to a route is neither written to the disk nor read into the memory
- behind a proxy that ends TLS, a sign-in from the public origin needs the trusted forwarded scheme
  or the origin in CSRF_TRUSTED_ORIGINS, and a forwarded scheme nobody trusts is ignored
"""

import json
from io import BytesIO

import pytest
from django.contrib.sessions.models import Session
from django.core.files import uploadhandler
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import Client
from django.test.client import BOUNDARY, MULTIPART_CONTENT, encode_multipart

UPLOAD_BYTES = 4 * 1024 * 1024


def test_pages_cannot_be_framed(client):
    response = client.get("/api/healthz")
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]


def test_the_policy_starts_from_self_only(client):
    policy = client.get("/api/healthz").headers["Content-Security-Policy"]
    assert policy.split("; ")[0] == "default-src 'self'"


def test_the_other_headers_are_sent(client):
    headers = client.get("/api/healthz").headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "same-origin"
    assert headers["Cross-Origin-Opener-Policy"] == "same-origin"


def test_sessions_stay_in_database_and_csrf_cookie_is_readable_by_frontend(settings):
    assert settings.SESSION_ENGINE == "django.contrib.sessions.backends.db"
    assert settings.CSRF_COOKIE_HTTPONLY is False


def test_deploy_check_passes_with_production_like_settings(settings):
    settings.DEBUG = False
    settings.SECRET_KEY = "deploy-test-key-" + "0123456789abcdef" * 3  # noqa: S105
    call_command("check", "--deploy", "--fail-level", "WARNING")


@pytest.mark.parametrize("path", ["/api/v1/login", "/api/v1/logout", "/api/v1/call"])
def test_a_refused_upload_reaches_neither_the_disk_nor_the_memory(monkeypatch, path):
    written = []

    class RecordedFile(uploadhandler.TemporaryUploadedFile):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            written.append(self.name)

    class CountedBody(BytesIO):
        taken = 0
        largest_read = 0

        def read(self, *args):
            data = super().read(*args)
            self.taken += len(data)
            self.largest_read = max(self.largest_read, len(data))
            return data

    monkeypatch.setattr(uploadhandler, "TemporaryUploadedFile", RecordedFile)
    upload = SimpleUploadedFile("large.bin", b"0" * UPLOAD_BYTES)
    payload = encode_multipart(BOUNDARY, {"file": upload})
    body = CountedBody(payload)
    stranger = Client(enforce_csrf_checks=True)
    stranger.cookies["csrftoken"] = "a" * 32

    response = stranger.generic(
        "POST",
        path,
        **{
            "CONTENT_TYPE": MULTIPART_CONTENT,
            "CONTENT_LENGTH": str(len(payload)),
            "wsgi.input": body,
        },
    )

    assert response.status_code == 403
    assert written == []
    assert body.taken == len(payload)
    assert body.largest_read <= 64 * 1024


PUBLIC_HOST = "app.example.com"
PUBLIC_ORIGIN = f"https://{PUBLIC_HOST}"
FORWARDED_HTTPS = {"HTTP_HOST": PUBLIC_HOST, "HTTP_X_FORWARDED_PROTO": "https"}


@pytest.fixture
def behind_tls_proxy(settings):
    settings.DEBUG = False
    settings.ALLOWED_HOSTS = [PUBLIC_HOST]
    settings.CSRF_TRUSTED_ORIGINS = []
    settings.SECURE_PROXY_SSL_HEADER = None
    settings.SECURE_SSL_REDIRECT = False
    return settings


def _sign_in_from(origin):
    csrf_client = Client(enforce_csrf_checks=True)
    token = csrf_client.get("/api/v1/me", **FORWARDED_HTTPS).cookies["csrftoken"].value
    return csrf_client.post(
        "/api/v1/login",
        data=json.dumps({"username": "reader", "password": "reader-test-password"}),
        content_type="application/json",
        headers={"X-CSRFToken": token},
        HTTP_ORIGIN=origin,
        **FORWARDED_HTTPS,
    )


@pytest.mark.django_db
def test_a_trusted_forwarded_scheme_signs_in_from_the_public_origin(behind_tls_proxy, reader):
    behind_tls_proxy.SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

    response = _sign_in_from(PUBLIC_ORIGIN)

    assert response.status_code == 200
    assert response["Strict-Transport-Security"].startswith("max-age=31536000")


@pytest.mark.django_db
def test_an_origin_outside_the_request_and_the_list_is_refused(behind_tls_proxy, reader):
    behind_tls_proxy.SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

    response = _sign_in_from("https://evil.example.com")

    assert response.status_code == 403
    assert response.json() == {"detail": "CSRF verification failed."}
    assert Session.objects.count() == 0


@pytest.mark.django_db
def test_an_untrusted_forwarded_scheme_does_not_make_the_request_secure(behind_tls_proxy, reader):
    response = _sign_in_from(PUBLIC_ORIGIN)

    assert response.status_code == 403
    assert "Strict-Transport-Security" not in response
    assert Session.objects.count() == 0


@pytest.mark.django_db
def test_a_listed_public_origin_signs_in_without_the_forwarded_scheme(behind_tls_proxy, reader):
    behind_tls_proxy.CSRF_TRUSTED_ORIGINS = [PUBLIC_ORIGIN]

    assert _sign_in_from(PUBLIC_ORIGIN).status_code == 200
