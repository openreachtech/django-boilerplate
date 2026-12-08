from __future__ import annotations

from collections.abc import Callable

from django.conf import settings
from django.http import HttpRequest, HttpResponse

from app.methods import method_not_allowed


class ContentSecurityPolicyMiddleware:
    """Send Content-Security-Policy on every response because Django 5.2 has no built-in one."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        response = self.get_response(request)
        response.headers.setdefault("Content-Security-Policy", settings.CONTENT_SECURITY_POLICY)
        return response


class MethodNotAllowedMiddleware:
    """Refuse unaccepted methods before CsrfViewMiddleware runs so 405 beats CSRF 403."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        return self.get_response(request)

    def process_view(
        self,
        request: HttpRequest,
        view_func: Callable[..., HttpResponse],
        view_args: tuple[object, ...],
        view_kwargs: dict[str, object],
    ) -> HttpResponse | None:
        allowed_methods = getattr(view_func, "allowed_methods", None)
        if allowed_methods is not None and request.method not in allowed_methods:
            return method_not_allowed(request, allowed_methods)
        return None
