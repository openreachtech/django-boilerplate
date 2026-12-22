from __future__ import annotations

import json
import time
from typing import Any

from django.contrib.auth import authenticate as authenticate_credentials
from django.contrib.auth import login as start_session
from django.contrib.auth import logout as end_session
from django.http import HttpRequest, JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import ensure_csrf_cookie

from app import audit, sign_in_limit, stubs
from app.actions import ActionError, ActionHandler, items
from app.arguments import LoginArgumentsSerializer, flatten_errors, validate_arguments
from app.auth import (
    Principal,
    authenticate,
    dev_as_cookie,
    dev_logged_out_cookie,
    dev_login_allowed,
    may_write,
    scope,
)
from app.contracts import HealthzResponse, LogoutResponse, MeResponse
from app.methods import require_get, require_post
from app.models import Membership

PUBLIC_PATHS: frozenset[str] = frozenset({"api/healthz", "api/v1/login"})

READ_ONLY_ACTIONS: frozenset[str] = frozenset({"list_items"})

ACTIONS: dict[str, ActionHandler] = {
    "list_items": items.list_items,
}

STUB_ACTIONS = stubs.STUB_ACTIONS

ALL_ACTIONS: frozenset[str] = frozenset(ACTIONS) | frozenset(STUB_ACTIONS)


def csrf_failure(request: HttpRequest, reason: str = "") -> JsonResponse:
    return JsonResponse({"detail": "CSRF verification failed."}, status=403)


def _holds_lone_surrogate(body: Any) -> bool:
    try:
        json.dumps(body, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _load_json_body(request: HttpRequest) -> tuple[Any, JsonResponse | None]:
    try:
        text = (request.body or b"{}").decode("utf-8")
        body = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, JsonResponse({"detail": "The body is not JSON."}, status=400)
    if _holds_lone_surrogate(body):
        return None, JsonResponse(
            {"detail": "The body holds text that is not valid Unicode."}, status=400
        )
    return body, None


def _body(request: HttpRequest) -> tuple[dict[str, Any] | None, JsonResponse | None]:
    body, err = _load_json_body(request)
    if err:
        return None, err
    if not isinstance(body, dict) or not isinstance(body.get("action"), str):
        return None, JsonResponse({"detail": "The body needs an action."}, status=400)
    arguments = body.get("arguments")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return None, JsonResponse({"detail": "arguments must be an object."}, status=400)
    return {"action": body["action"], "arguments": arguments}, None


def _envelope(action: str, is_error: bool, result: Any) -> JsonResponse:
    return JsonResponse(
        {"ok": not is_error, "action": action, "isError": is_error, "result": result},
        json_dumps_params={"ensure_ascii": False},
    )


def _dispatch(action: str, principal: Principal, arguments: dict) -> tuple[bool, Any]:
    handler = STUB_ACTIONS[action] if stubs.serves(action) else ACTIONS[action]
    try:
        return False, handler(principal, arguments)
    except ActionError as error:
        return True, error.as_result()


def _me_payload(principal: Principal) -> MeResponse:
    memberships = (
        Membership.objects.for_user(principal.user_id)
        .select_related("customer")
        .order_by("customer__name", "customer_id")
    )
    return {
        "user": {
            "id": principal.user_id,
            "username": principal.username,
            "email": principal.email,
        },
        "customers": [
            {"id": m.customer_id, "name": m.customer.name, "can_write": m.can_write}
            for m in memberships
        ],
    }


@require_post
def call(request: HttpRequest) -> JsonResponse:
    principal, err = authenticate(request)
    if err:
        return err
    principal, err = scope(request, principal)
    if err:
        return err
    body, err = _body(request)
    if err:
        return err
    action = body["action"]
    if action not in ACTIONS and not stubs.serves(action):
        return JsonResponse({"detail": f"unknown action: {action}"}, status=400)

    if action not in READ_ONLY_ACTIONS and not may_write(principal):
        audit.action_refused(request, principal, action)
        return JsonResponse({"detail": "This operation needs write permission."}, status=403)

    arguments, invalid = validate_arguments(action, body["arguments"])
    if invalid is not None:
        return _envelope(action, True, invalid)

    started = time.monotonic()
    is_error, result = _dispatch(action, principal, arguments)

    if action not in READ_ONLY_ACTIONS:
        outcome = result["error"] if is_error else "ok"
        duration_ms = int((time.monotonic() - started) * 1000)
        audit.write_action(request, principal, action, outcome, arguments, duration_ms)
    return _envelope(action, is_error, result)


@require_get
def healthz(request: HttpRequest) -> JsonResponse:
    response: HealthzResponse = {"ok": True}
    return JsonResponse(response)


@ensure_csrf_cookie
@require_get
def me(request: HttpRequest) -> JsonResponse:
    principal, err = authenticate(request)
    if err:
        return err
    return JsonResponse(_me_payload(principal), json_dumps_params={"ensure_ascii": False})


@require_post
def login_view(request: HttpRequest) -> JsonResponse:
    body, err = _load_json_body(request)
    if err:
        return err
    serializer = LoginArgumentsSerializer(data=body)
    if not serializer.is_valid():
        return JsonResponse(
            {"detail": "Invalid credentials payload.", "fields": flatten_errors(serializer.errors)},
            status=400,
        )
    username = serializer.validated_data["username"]
    address = sign_in_limit.client_address(request)
    retry_after = sign_in_limit.begin(username, address, timezone.now())
    if retry_after is not None:
        audit.auth_refused(request, "too_many_attempts", code="too_many_requests")
        response = JsonResponse(
            {"detail": "Too many sign-in attempts. Try again later."}, status=429
        )
        response["Retry-After"] = str(retry_after)
        return response
    user = authenticate_credentials(
        request,
        username=username,
        password=serializer.validated_data["password"],
    )
    if user is None:
        sign_in_limit.record_failure(username, address, timezone.now())
        audit.auth_refused(request, "invalid_credentials")
        return JsonResponse({"detail": "Invalid username or password."}, status=401)
    sign_in_limit.clear(username)
    start_session(request, user)
    principal = Principal(user_id=user.pk, username=user.get_username(), email=user.email)
    response = JsonResponse(_me_payload(principal), json_dumps_params={"ensure_ascii": False})
    if dev_login_allowed():
        response.delete_cookie(dev_as_cookie())
        response.delete_cookie(dev_logged_out_cookie())
    return response


@require_post
def logout_view(request: HttpRequest) -> JsonResponse:
    _, err = authenticate(request)
    if err:
        return err
    end_session(request)
    payload: LogoutResponse = {"ok": True}
    response = JsonResponse(payload)
    if dev_login_allowed():
        response.delete_cookie(dev_as_cookie())
        response.set_cookie(dev_logged_out_cookie(), "1", httponly=True, samesite="Lax")
    return response
