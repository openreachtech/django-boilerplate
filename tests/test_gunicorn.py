"""Gunicorn access logs drop sensitive headers/query strings and worker_exit closes the DB pool.

Protects:
- access_log_format logs method, path without query, status, and duration
- Referer, User-Agent, and query string values never appear in access logs
- worker_exit closes both active connections and the psycopg connection pool
- Gunicorn trusts X-Forwarded-Proto only under TRUST_FORWARDED_PROTO, as Django does
"""

import importlib
import json
from datetime import timedelta
from types import SimpleNamespace

import pytest
from django.db import connections
from gunicorn.config import Config
from gunicorn.glogging import Logger

import config.gunicorn as gunicorn_config


def test_access_log_logs_method_path_status_duration_without_query_referer_or_user_agent(capsys):
    cfg = Config()
    cfg.set("accesslog", "-")
    cfg.set("logconfig_dict", gunicorn_config.logconfig_dict)
    if hasattr(gunicorn_config, "access_log_format"):
        cfg.set("access_log_format", gunicorn_config.access_log_format)
    logger = Logger(cfg)

    resp = SimpleNamespace(status="200 OK", headers=[], sent=12)
    req = SimpleNamespace(headers=[])
    environ = {
        "REMOTE_ADDR": "127.0.0.1",
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/api/v1/me",
        "RAW_URI": "/api/v1/me?code=QUERY_MARKER_123",
        "QUERY_STRING": "code=QUERY_MARKER_123",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "HTTP_REFERER": "https://example.invalid/REFERER_MARKER_456",
        "HTTP_USER_AGENT": "AGENT_MARKER_789",
    }

    logger.access(resp, req, environ, timedelta(milliseconds=12))

    raw = capsys.readouterr().out.strip()
    payload = json.loads(raw)
    line = payload["message"]
    assert payload["severity"] == "INFO"
    assert "GET" in line
    assert "/api/v1/me" in line
    assert "200" in line
    assert "0.012" in line
    assert "QUERY_MARKER_123" not in raw
    assert "REFERER_MARKER_456" not in raw
    assert "AGENT_MARKER_789" not in raw


@pytest.mark.django_db(transaction=True)
def test_worker_exit_closes_the_psycopg_connection_pool():
    conn = connections["default"]
    with conn.cursor() as cursor:
        cursor.execute("SELECT 1")
    pool = conn.pool
    assert pool is not None
    assert not pool.closed

    gunicorn_config.worker_exit(None, None)

    assert pool.closed is True
    assert conn.alias not in conn._connection_pools


def _scheme_headers_with(monkeypatch, flag):
    if flag is None:
        monkeypatch.delenv("TRUST_FORWARDED_PROTO", raising=False)
    else:
        monkeypatch.setenv("TRUST_FORWARDED_PROTO", flag)
    module = importlib.reload(gunicorn_config)
    cfg = Config()
    cfg.set("secure_scheme_headers", module.secure_scheme_headers)
    return cfg.secure_scheme_headers


@pytest.fixture
def reload_gunicorn_config_after(monkeypatch):
    yield
    monkeypatch.undo()
    importlib.reload(gunicorn_config)


@pytest.mark.parametrize("flag", [None, "false"])
def test_gunicorn_trusts_no_forwarded_scheme_unless_opted_in(
    monkeypatch, reload_gunicorn_config_after, flag
):
    assert _scheme_headers_with(monkeypatch, flag) == {}


def test_gunicorn_trusts_only_x_forwarded_proto_when_opted_in(
    monkeypatch, reload_gunicorn_config_after
):
    assert _scheme_headers_with(monkeypatch, "true") == {"X-FORWARDED-PROTO": "https"}
