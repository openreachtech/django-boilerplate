from __future__ import annotations

import re
from dataclasses import dataclass, replace

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.signing import BadSignature
from django.http import HttpRequest, HttpResponse, JsonResponse

from app import audit
from app.models import Membership

CUSTOMER_HEADER = "X-Customer-Id"
CUSTOMER_ID_PATTERN = re.compile(r"[1-9][0-9]{0,18}")
MAX_CUSTOMER_ID = 9_223_372_036_854_775_807
DEV_AS_SALT = "app-dev-login"
LEGACY_DEV_LOGGED_OUT_COOKIE = "app_dev_logged_out"


@dataclass(frozen=True)
class Principal:
    """Caller identity scoped to one customer account and its write permission."""

    user_id: int
    username: str
    email: str = ""
    customer_id: int | None = None
    can_write: bool = False

    def with_customer(self, customer_id: int, can_write: bool) -> Principal:
        return replace(self, customer_id=customer_id, can_write=can_write)


def dev_as_cookie() -> str:
    """Name the signed development identity cookie after this stack's session cookie."""
    return f"{settings.SESSION_COOKIE_NAME}_dev_as"


def dev_logged_out_cookie() -> str:
    """Name the development signed-out marker cookie after this stack's session cookie."""
    return f"{settings.SESSION_COOKIE_NAME}_dev_logged_out"


def signed_out_of_dev_login(request: HttpRequest) -> bool:
    """Answer whether the browser carries a signed-out marker, under its current or earlier name."""
    return bool(
        request.COOKIES.get(dev_logged_out_cookie())
        or request.COOKIES.get(LEGACY_DEV_LOGGED_OUT_COOKIE)
    )


def forget_dev_sign_out(response: HttpResponse) -> None:
    """Delete the signed-out marker under its current and earlier names."""
    response.delete_cookie(dev_logged_out_cookie())
    response.delete_cookie(LEGACY_DEV_LOGGED_OUT_COOKIE)


def dev_login_allowed() -> bool:
    return bool(settings.DEBUG and settings.DEV_LOGIN and not settings.DEPLOYED)


def _resolve_dev_user(
    request: HttpRequest, username: str
) -> tuple[Principal | None, JsonResponse | None]:
    user = get_user_model().objects.filter(username=username, is_active=True).first()
    if user is None:
        audit.auth_refused(request, "unknown_dev_user")
        return None, JsonResponse({"detail": "Sign in to continue."}, status=401)
    audit.record("auth.dev_login", severity="WARNING", **{"as": user.get_username()})
    return Principal(user_id=user.pk, username=user.get_username(), email=user.email), None


def authenticate(request: HttpRequest) -> tuple[Principal | None, JsonResponse | None]:
    if dev_login_allowed() and request.COOKIES.get(dev_as_cookie()):
        try:
            username = request.get_signed_cookie(dev_as_cookie(), salt=DEV_AS_SALT)
        except BadSignature:
            audit.auth_refused(request, "invalid_dev_cookie")
            return None, JsonResponse({"detail": "Sign in to continue."}, status=401)
        return _resolve_dev_user(request, username)

    user = request.user
    if user.is_authenticated:
        return Principal(user_id=user.pk, username=user.get_username(), email=user.email), None

    if dev_login_allowed() and not signed_out_of_dev_login(request):
        default_username = settings.DEV_LOGIN_AS.strip()
        if default_username:
            return _resolve_dev_user(request, default_username)

    audit.auth_refused(request, "no_session")
    return None, JsonResponse({"detail": "Sign in to continue."}, status=401)


def scope(
    request: HttpRequest, principal: Principal
) -> tuple[Principal | None, JsonResponse | None]:
    raw = request.headers.get(CUSTOMER_HEADER, "").strip()
    if not raw:
        return None, JsonResponse(
            {"detail": f"The {CUSTOMER_HEADER} header is required."}, status=400
        )
    if not CUSTOMER_ID_PATTERN.fullmatch(raw) or int(raw) > MAX_CUSTOMER_ID:
        return None, JsonResponse(
            {"detail": f"The {CUSTOMER_HEADER} header must be a number."}, status=400
        )
    membership = Membership.objects.for_user(principal.user_id).for_customer(int(raw)).first()
    if membership is None:
        audit.owner_refused(request, principal, raw)
        return None, JsonResponse(
            {"detail": "You do not have access to this customer."}, status=403
        )
    return principal.with_customer(membership.customer_id, membership.can_write), None


def may_write(principal: Principal) -> bool:
    return principal.can_write
