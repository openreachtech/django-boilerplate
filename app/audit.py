from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from django.http import HttpRequest

    from app.auth import Principal

audit_logger = logging.getLogger("app.audit")

TARGET_KEYS: frozenset[str] = frozenset({"id", "slug"})


class JsonFormatter(logging.Formatter):
    """Format a log record as one JSON line with severity and message."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "severity": record.levelname,
            "message": record.getMessage(),
            **getattr(record, "audit", {}),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def record(event: str, *, severity: str = "INFO", **fields: Any) -> None:
    """Write one audit line without letting a logging error break the request."""
    try:
        audit_logger.log(
            logging.getLevelName(severity), event, extra={"audit": {"event": event, **fields}}
        )
    except Exception:
        logging.getLogger(__name__).error("an audit line could not be written")


def _common(request: HttpRequest, principal: Principal | None) -> dict[str, Any]:
    return {
        "user": principal.username if principal else None,
        "customer": principal.customer_id if principal else None,
        "path": request.path,
        "method": request.method,
    }


def auth_refused(request: HttpRequest, reason: str, code: str = "unauthorized") -> None:
    record(
        "auth.refused",
        severity="WARNING",
        reason=reason,
        code=code,
        **_common(request, None),
    )


def owner_refused(request: HttpRequest, principal: Principal, attempted_owner: str) -> None:
    record(
        "owner.refused",
        severity="WARNING",
        attempted_owner=attempted_owner,
        code="forbidden",
        **_common(request, principal),
    )


def owner_header_refused(request: HttpRequest, principal: Principal, reason: str) -> None:
    record(
        "owner.refused",
        severity="WARNING",
        reason=reason,
        code="bad_request",
        **_common(request, principal),
    )


def action_refused(request: HttpRequest, principal: Principal, action: str) -> None:
    record(
        "action.refused",
        severity="WARNING",
        action=action,
        role="reader",
        code="forbidden",
        **_common(request, principal),
    )


def write_action(
    request: HttpRequest,
    principal: Principal,
    action: str,
    outcome: str,
    arguments: Mapping[str, Any],
    duration_ms: int,
) -> None:
    target = {key: value for key, value in arguments.items() if key in TARGET_KEYS}
    record(
        "action.write",
        action=action,
        outcome=outcome,
        target=target,
        duration_ms=duration_ms,
        **_common(request, principal),
    )
