from __future__ import annotations

import json
from typing import Any

from django.http import HttpRequest, JsonResponse


def _holds_lone_surrogate(body: Any) -> bool:
    try:
        json.dumps(body, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def load_json_body(request: HttpRequest) -> tuple[Any, JsonResponse | None]:
    """Read the JSON body, or build the 400 response that refuses it."""
    try:
        body = json.loads((request.body or b"{}").decode("utf-8"))
        holds_lone_surrogate = _holds_lone_surrogate(body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, JsonResponse({"detail": "The body is not JSON."}, status=400)
    except (ValueError, RecursionError):
        return None, JsonResponse(
            {"detail": "The body holds a number or a nesting too large to read."}, status=400
        )
    if holds_lone_surrogate:
        return None, JsonResponse(
            {"detail": "The body holds text that is not valid Unicode."}, status=400
        )
    return body, None
