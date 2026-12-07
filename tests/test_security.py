"""Security headers, DB sessions, CSRF cookie flags, and deploy checks pass.

Protects:
- responses carry X-Frame-Options, Content-Security-Policy, and related security headers
- sessions use the database backend and CSRF_COOKIE_HTTPONLY is False
- manage.py check --deploy passes with production-like settings
"""

from django.core.management import call_command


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
