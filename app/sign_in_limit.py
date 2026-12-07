"""Failed sign-ins counted in the database, so every copy of the service shares the count."""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timedelta

from django.conf import settings
from django.http import HttpRequest

from app.models import SignInAttempt, SignInAttemptQuerySet


def client_address(request: HttpRequest) -> str | None:
    """Answer the caller's address past the trusted proxies, or None when none can be trusted."""
    hops = settings.SIGN_IN_TRUSTED_PROXY_HOPS
    if hops == 0:
        candidate = request.META.get("REMOTE_ADDR", "")
    else:
        entries = request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")
        candidate = entries[-hops].strip() if len(entries) >= hops else ""
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def begin(username: str, address: str | None, now: datetime) -> int | None:
    """Record an attempt before the password check, so concurrent attempts count one another, or
    record nothing and answer the seconds to wait once a limit is reached."""
    window = timedelta(seconds=settings.SIGN_IN_FAILURE_WINDOW_SECONDS)
    window_start = now - window
    SignInAttempt.objects.not_after(window_start).delete()
    attempt = SignInAttempt.objects.create(
        username=username, address=address or "", attempted_at=now
    )
    waits = [
        _wait(
            SignInAttempt.objects.for_username(username),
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
    retry_after = max(waits)
    if retry_after:
        attempt.delete()
        return retry_after
    return None


def clear(username: str) -> None:
    """Forget the failures of a username that has just signed in."""
    SignInAttempt.objects.for_username(username).delete()


def _wait(
    attempts: SignInAttemptQuerySet, limit: int, window_start: datetime, now: datetime
) -> int:
    """Answer 0 when at most `limit` attempts fall in the window, else the seconds to wait."""
    beyond_limit = list(
        attempts.after(window_start)
        .order_by("-attempted_at", "-id")
        .values_list("attempted_at", flat=True)[limit : limit + 1]
    )
    if not beyond_limit:
        return 0
    leaves_window_at = beyond_limit[0] + (now - window_start)
    return max(1, math.ceil((leaves_window_at - now).total_seconds()))
