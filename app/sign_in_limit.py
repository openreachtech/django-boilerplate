"""Failed sign-ins counted in the database, so every copy of the service shares the count."""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timedelta

from django.conf import settings
from django.http import HttpRequest

from app.models import SignInAttempt, SignInAttemptQuerySet


def client_address(request: HttpRequest) -> str | None:
    """Answer the caller's address past the trusted proxies, without its IPv6 zone, or None."""
    hops = settings.SIGN_IN_TRUSTED_PROXY_HOPS
    if hops == 0:
        candidate = request.META.get("REMOTE_ADDR", "")
    else:
        entries = request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")
        candidate = entries[-hops].strip() if len(entries) >= hops else ""
    try:
        return str(ipaddress.ip_address(candidate)).partition("%")[0]
    except ValueError:
        return None


def begin(username: str, address: str | None, now: datetime) -> int | None:
    """Answer the seconds to wait once a limit is reached, else None, recording nothing, so parallel
    attempts may overshoot a limit by the number in flight but none is wrongly refused."""
    window_start = now - timedelta(seconds=settings.SIGN_IN_FAILURE_WINDOW_SECONDS)
    SignInAttempt.objects.not_after(window_start).delete()
    waits = [
        _wait(
            SignInAttempt.objects.for_username(username).not_cleared(),
            settings.SIGN_IN_FAILURES_PER_USERNAME,
            window_start,
            now,
        )
    ]
    if address is not None:
        waits.append(
            _wait(
                SignInAttempt.objects.for_address(address),
                settings.SIGN_IN_FAILURES_PER_ADDRESS,
                window_start,
                now,
            )
        )
    return max(waits) or None


def record_failure(username: str, address: str | None, now: datetime) -> None:
    """Count a sign-in whose password check failed."""
    SignInAttempt.objects.create(username=username, address=address or "", attempted_at=now)


def clear(username: str) -> None:
    """Reset the username count of a username that has just signed in, keeping the address count."""
    SignInAttempt.objects.for_username(username).not_cleared().update(cleared=True)


def _wait(
    attempts: SignInAttemptQuerySet, limit: int, window_start: datetime, now: datetime
) -> int:
    """Answer 0 when fewer than `limit` failures fall in the window, else the seconds to wait."""
    at_limit = list(
        attempts.after(window_start)
        .order_by("-attempted_at", "-id")
        .values_list("attempted_at", flat=True)[limit - 1 : limit]
    )
    if not at_limit:
        return 0
    leaves_window_at = at_limit[0] + (now - window_start)
    return max(1, math.ceil((leaves_window_at - now).total_seconds()))
