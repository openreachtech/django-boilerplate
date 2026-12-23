"""Audit lines are single JSON lines, drop free text, and never break a request.

Protects:
- JsonFormatter writes one JSON line with severity and message
- write_action keeps only allow-listed target keys
- a failure inside record is logged once and never raised
- auth.refused and owner.refused leave one line without the session id
- a failed CSRF check leaves one auth.refused line without asking the database
- a missing or malformed account header leaves one owner.refused line without its text
"""

import json
import logging
import sys

import pytest
from django.test import Client, RequestFactory

from app import audit
from app.auth import Principal


def _record(**audit_fields) -> logging.LogRecord:
    log_record = logging.LogRecord(
        "app.audit", logging.INFO, __file__, 1, "action.write", None, None
    )
    log_record.audit = audit_fields
    return log_record


def test_the_formatter_writes_one_line_of_json_with_severity_and_message():
    line = audit.JsonFormatter().format(_record(event="action.write", action="x"))
    assert "\n" not in line
    assert json.loads(line) == {
        "severity": "INFO",
        "message": "action.write",
        "event": "action.write",
        "action": "x",
    }


def test_the_formatter_keeps_non_ascii_text_as_is():
    line = audit.JsonFormatter().format(_record(user="山田"))
    assert "山田" in line


def test_the_formatter_includes_exception_traceback_in_single_line_json():
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        log_record = logging.LogRecord(
            "django.request",
            logging.ERROR,
            __file__,
            1,
            "Internal Server Error",
            None,
            exc_info=sys.exc_info(),
        )
    line = audit.JsonFormatter().format(log_record)
    assert "\n" not in line
    parsed = json.loads(line)
    assert parsed["severity"] == "ERROR"
    assert "RuntimeError: boom" in parsed["exception"]


def test_a_write_line_keeps_only_allow_listed_target_keys(audit_lines, caplog):
    request = RequestFactory().post("/api/v1/call")
    principal = Principal(user_id=1, username="writer", customer_id=2, can_write=True)
    audit.write_action(request, principal, "x", "ok", {"slug": "a", "note": "free text"}, 5)
    assert audit_lines()[0]["target"] == {"slug": "a"}
    assert "free text" not in caplog.text


def test_a_failure_inside_record_is_logged_once_and_not_raised(monkeypatch, caplog):
    def broken(*args, **kwargs):
        raise ValueError("cannot format")

    monkeypatch.setattr(audit.audit_logger, "log", broken)
    audit.record("action.write")
    assert [r.getMessage() for r in caplog.records] == ["an audit line could not be written"]


@pytest.mark.django_db
def test_a_call_without_login_leaves_one_auth_refused_line(client, audit_lines):
    client.post("/api/v1/call")
    lines = audit_lines()
    assert [line["event"] for line in lines] == ["auth.refused"]
    assert lines[0]["user"] is None


@pytest.mark.django_db
def test_an_account_not_granted_leaves_one_owner_refused_line(
    client, reader, other_customer, audit_lines, caplog, settings
):
    client.force_login(reader)
    client.post("/api/v1/call", headers={"X-Customer-Id": str(other_customer.id)})
    lines = audit_lines()
    assert [line["event"] for line in lines] == ["owner.refused"]
    assert lines[0]["attempted_owner"] == str(other_customer.id)
    assert client.cookies[settings.SESSION_COOKIE_NAME].value not in caplog.text


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("headers", "reason"),
    [
        ({}, "missing_header"),
        ({"X-Customer-Id": "  "}, "missing_header"),
        ({"X-Customer-Id": "HEADER_MARKER"}, "malformed_header"),
        ({"X-Customer-Id": "9" * 20}, "malformed_header"),
    ],
)
def test_an_unusable_account_header_leaves_one_owner_refused_line(
    client, reader, audit_lines, headers, reason
):
    client.force_login(reader)
    response = client.post("/api/v1/call", headers=headers)
    assert response.status_code == 400
    lines = audit_lines()
    assert [line["event"] for line in lines] == ["owner.refused"]
    assert lines[0]["reason"] == reason
    assert lines[0]["code"] == "bad_request"
    assert lines[0]["user"] == "reader"
    assert "HEADER_MARKER" not in json.dumps(lines)


@pytest.mark.django_db
def test_a_failed_csrf_check_leaves_one_auth_refused_line_and_reads_no_session(
    reader, audit_lines, django_assert_num_queries
):
    caller = Client(enforce_csrf_checks=True)
    caller.force_login(reader)
    with django_assert_num_queries(0):
        response = caller.post("/api/v1/logout")
    assert response.status_code == 403
    lines = audit_lines()
    assert [line["event"] for line in lines] == ["auth.refused"]
    assert lines[0]["reason"] == "csrf_failed"
    assert lines[0]["code"] == "forbidden"
    assert lines[0]["path"] == "/api/v1/logout"
