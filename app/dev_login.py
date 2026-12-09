from __future__ import annotations

import json

from django.contrib.auth import get_user_model
from django.contrib.auth import logout as end_session
from django.http import HttpRequest, JsonResponse
from django.views.decorators.csrf import ensure_csrf_cookie

from app.auth import (
    DEV_AS_SALT,
    dev_as_cookie,
    dev_logged_out_cookie,
    dev_login_allowed,
    forget_dev_sign_out,
)
from app.methods import require_get, require_post


@ensure_csrf_cookie
@require_get
def page(request: HttpRequest) -> JsonResponse:
    if not dev_login_allowed():
        return JsonResponse({"detail": "Not found."}, status=404)
    users = (
        get_user_model()
        .objects.filter(is_active=True)
        .prefetch_related("memberships__customer")
        .order_by("username")
    )
    payload = [
        {
            "username": user.get_username(),
            "customers": [
                {
                    "id": m.customer_id,
                    "name": m.customer.name,
                    "can_write": m.can_write,
                }
                for m in sorted(
                    user.memberships.all(), key=lambda m: (m.customer.name, m.customer_id)
                )
            ],
        }
        for user in users
    ]
    return JsonResponse({"users": payload}, json_dumps_params={"ensure_ascii": False})


@require_post
def choose(request: HttpRequest) -> JsonResponse:
    if not dev_login_allowed():
        return JsonResponse({"detail": "Not found."}, status=404)
    if request.content_type == "application/json":
        try:
            body = json.loads((request.body or b"{}").decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return JsonResponse({"detail": "The body is not JSON."}, status=400)
        if not isinstance(body, dict):
            return JsonResponse({"detail": "Send an object."}, status=400)
        username = str(body.get("username", "")).strip()
    else:
        username = request.POST.get("username", "").strip()

    if not username:
        return JsonResponse({"detail": "username is required."}, status=400)

    user = get_user_model().objects.filter(username=username, is_active=True).first()
    if user is None:
        return JsonResponse({"detail": "Unknown user."}, status=404)

    response = JsonResponse({"ok": True, "username": user.get_username()})
    response.set_signed_cookie(
        dev_as_cookie(),
        user.get_username(),
        salt=DEV_AS_SALT,
        httponly=True,
        samesite="Lax",
    )
    forget_dev_sign_out(response)
    return response


@require_post
def logout(request: HttpRequest) -> JsonResponse:
    if not dev_login_allowed():
        return JsonResponse({"detail": "Not found."}, status=404)
    end_session(request)
    response = JsonResponse({"ok": True})
    response.delete_cookie(dev_as_cookie())
    response.set_cookie(dev_logged_out_cookie(), "1", httponly=True, samesite="Lax")
    return response
