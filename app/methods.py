from __future__ import annotations

from collections.abc import Callable
from functools import wraps

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.utils.log import log_response

View = Callable[..., HttpResponse]


def require_methods(*methods: str) -> Callable[[View], View]:
    """Answer a method outside `methods` with a JSON 405 that keeps the Allow header."""

    def decorator(view: View) -> View:
        @wraps(view)
        def inner(request: HttpRequest, *args, **kwargs) -> HttpResponse:
            if request.method in methods:
                return view(request, *args, **kwargs)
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

        return inner

    return decorator


require_get = require_methods("GET")
require_post = require_methods("POST")
