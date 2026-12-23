import os
from pathlib import Path

import environ
from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent

env = environ.Env()

if not os.environ.get("K_SERVICE"):
    # Local only: production variables come from the platform environment.
    environ.Env.read_env(BASE_DIR / ".env")


def _secret(name: str) -> str:
    """Read a secret as it is, because env() takes a leading $ for the name of another variable."""
    return os.environ.get(name, "")


DEPLOYED = bool(env("K_SERVICE", default=""))
DEBUG = env.bool("DEBUG", default=False)

SECRET_KEY = _secret("DJANGO_SECRET_KEY")
if not SECRET_KEY:
    if DEBUG:
        SECRET_KEY = "dev-only-key-replace-in-production"  # noqa: S105
    else:
        raise ImproperlyConfigured(
            "DJANGO_SECRET_KEY is not set. Put the key from the secret store there."
        )

ALLOWED_HOSTS = env.list("ALLOWED_HOSTS", default=[] if DEPLOYED else ["127.0.0.1", "localhost"])
_csrf_trusted_origins = env.list("CSRF_TRUSTED_ORIGINS", default=[])
CSRF_TRUSTED_ORIGINS = (
    _csrf_trusted_origins
    if _csrf_trusted_origins or not DEBUG
    else ["http://localhost:3000", "http://127.0.0.1:3000"]
)
SERVED_STUB_ACTIONS = env.list("SERVED_STUB_ACTIONS", default=[])
DEV_LOGIN = env.bool("DEV_LOGIN", default=False)
DEV_LOGIN_AS = env("DEV_LOGIN_AS", default="")
DATABASE_POOL_MAX = env.int("DATABASE_POOL_MAX", default=5)
SIGN_IN_FAILURES_PER_USERNAME = env.int("SIGN_IN_FAILURES_PER_USERNAME", default=5)
SIGN_IN_FAILURES_PER_ADDRESS = env.int("SIGN_IN_FAILURES_PER_ADDRESS", default=20)
SIGN_IN_FAILURE_WINDOW_SECONDS = env.int("SIGN_IN_FAILURE_WINDOW_SECONDS", default=900)
SIGN_IN_TRUSTED_PROXY_HOPS = env.int("SIGN_IN_TRUSTED_PROXY_HOPS", default=1 if DEPLOYED else 0)
TRUST_FORWARDED_PROTO = env.bool("TRUST_FORWARDED_PROTO", default=False)

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "rest_framework",
    "app",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "app.middleware.MethodNotAllowedMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "app.middleware.ContentSecurityPolicyMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

_db_options: dict[str, object] = {}
if DATABASE_POOL_MAX > 0:
    _db_options["pool"] = {"min_size": 0, "max_size": DATABASE_POOL_MAX}

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": env("PGDATABASE", default="" if DEPLOYED else "app"),
        "USER": env("PGUSER", default="" if DEPLOYED else "app"),
        "PASSWORD": _secret("PGPASSWORD"),
        "HOST": env("PGHOST", default="" if DEPLOYED else "127.0.0.1"),
        "PORT": env("PGPORT", default="5432"),
        "OPTIONS": _db_options,
    }
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

SESSION_ENGINE = "django.contrib.sessions.backends.db"
SESSION_COOKIE_NAME = env("SESSION_COOKIE_NAME", default="sessionid")

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

FILE_UPLOAD_HANDLERS = ["app.uploads.DropUploadHandler"]

X_FRAME_OPTIONS = "DENY"
SECURE_REFERRER_POLICY = "same-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; frame-ancestors 'none'; object-src 'none'; "
    "base-uri 'self'; form-action 'self'"
)
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_HSTS_SECONDS = 0 if DEBUG else 31_536_000
SECURE_HSTS_INCLUDE_SUBDOMAINS = not DEBUG
SECURE_SSL_REDIRECT = env.bool("SECURE_SSL_REDIRECT", default=False)
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https") if TRUST_FORWARDED_PROTO else None

SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_HTTPONLY = False
CSRF_FAILURE_VIEW = "app.api.csrf_failure"

SILENCED_SYSTEM_CHECKS = [
    # TLS ends at the proxy in front of the app, so the app never sees plain HTTP to redirect.
    "security.W008",
    # Preload is a domain-level commitment owned outside this code.
    "security.W021",
]

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"json": {"()": "app.audit.JsonFormatter"}},
    "handlers": {
        "stdout": {
            "class": "logging.StreamHandler",
            "stream": "ext://sys.stdout",
            "formatter": "json",
        },
    },
    "root": {"handlers": ["stdout"], "level": "INFO"},
    "loggers": {"app.audit": {"level": "INFO"}},
}
