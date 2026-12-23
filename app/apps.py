from django.apps import AppConfig


class BackendAppConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "app"

    def ready(self) -> None:
        from django.conf import settings
        from django.core.exceptions import ImproperlyConfigured

        def stop(message: str) -> None:
            raise ImproperlyConfigured(message)

        if settings.DEPLOYED and settings.DEBUG:
            stop("DEBUG cannot be true when deployed.")
        database = settings.DATABASES["default"]
        for name, key in (
            ("PGHOST", "HOST"),
            ("PGDATABASE", "NAME"),
            ("PGUSER", "USER"),
            ("PGPASSWORD", "PASSWORD"),
        ):
            if settings.DEPLOYED and not database[key]:
                stop(f"{name} is not set. A deployment needs its database settings.")
        if settings.DEV_LOGIN and (settings.DEPLOYED or not settings.DEBUG):
            stop("DEV_LOGIN is usable only with DEBUG on a local machine.")
        if "*" in settings.ALLOWED_HOSTS:
            stop("ALLOWED_HOSTS cannot contain *. Write a suffix such as .example.com instead.")
        if settings.SERVED_STUB_ACTIONS and (settings.DEPLOYED or not settings.DEBUG):
            stop("SERVED_STUB_ACTIONS is usable only with DEBUG on a local machine.")
        if settings.DATABASE_POOL_MAX < 0:
            stop("DATABASE_POOL_MAX cannot be negative.")
        for name in (
            "SIGN_IN_FAILURES_PER_USERNAME",
            "SIGN_IN_FAILURES_PER_ADDRESS",
            "SIGN_IN_FAILURE_WINDOW_SECONDS",
        ):
            if getattr(settings, name) < 1:
                stop(f"{name} must be at least 1.")
        if settings.SIGN_IN_TRUSTED_PROXY_HOPS < 0:
            stop("SIGN_IN_TRUSTED_PROXY_HOPS cannot be negative.")
        if settings.DEPLOYED and not settings.ALLOWED_HOSTS:
            stop("ALLOWED_HOSTS is not set. A deployment needs its public host.")
        if (
            settings.DEPLOYED
            and not settings.CSRF_TRUSTED_ORIGINS
            and not settings.TRUST_FORWARDED_PROTO
        ):
            stop(
                "Nobody could sign in: list the public origin in CSRF_TRUSTED_ORIGINS,"
                " or turn TRUST_FORWARDED_PROTO on."
            )
