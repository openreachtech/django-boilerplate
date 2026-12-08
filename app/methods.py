from __future__ import annotations

from collections.abc import Callable
from functools import wraps

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.utils.log import log_response

View = Callable[..., HttpResponse]


def method_not_allowed(request: HttpRequest, methods: tuple[str, ...]) -> JsonResponse:
    """Build a JSON 405 response with the Allow header and log it like Django's decorator."""
    response = JsonResponse({"detail": "This method is not allowed."}, status=405)
    response["Allow"] = ", ".join(methods)
    log_response(
        "Method Not Allowed (%s): %s",
        request.method,
        request.path,
        response=response,
        request=request,
    )
    return response


def require_methods(*methods: str) -> Callable[[View], View]:
    """Answer a method outside `methods` with a JSON 405 that keeps the Allow header."""

    def decorator(view: View) -> View:
        @wraps(view)
        def inner(request: HttpRequest, *args, **kwargs) -> HttpResponse:
            if request.method in methods:
                return view(request, *args, **kwargs)
            return method_not_allowed(request, methods)

        inner.allowed_methods = methods
        return inner

    return decorator


require_get = require_methods("GET")
require_post = require_methods("POST")
