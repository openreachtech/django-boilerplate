import os

import environ

bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"
worker_class = "gthread"
workers = 1
threads = 4
graceful_timeout = 8
timeout = 30
accesslog = "-"
access_log_format = "%(m)s %(U)s %(s)s %(L)ss"
errorlog = "-"
# Gunicorn's default marks HTTPS from three headers sent via 127.0.0.1, before Django's flag.
# Read from the process environment only: Gunicorn never loads the .env file Django reads.
secure_scheme_headers = (
    {"X-FORWARDED-PROTO": "https"}
    if environ.Env().bool("TRUST_FORWARDED_PROTO", default=False)
    else {}
)

logconfig_dict = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "json": {"()": "app.audit.JsonFormatter"},
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "stream": "ext://sys.stdout",
            "formatter": "json",
        },
        "error_console": {
            "class": "logging.StreamHandler",
            "stream": "ext://sys.stderr",
            "formatter": "json",
        },
    },
    "loggers": {
        "gunicorn.error": {
            "level": "INFO",
            "handlers": ["error_console"],
            "propagate": False,
        },
        "gunicorn.access": {
            "level": "INFO",
            "handlers": ["console"],
            "propagate": False,
        },
    },
}


def worker_exit(server, worker) -> None:
    from django.db import connections

    connections.close_all()
    for conn in connections.all(initialized_only=True):
        if hasattr(conn, "close_pool"):
            conn.close_pool()
