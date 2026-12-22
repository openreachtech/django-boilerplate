import os

os.environ["DEBUG"] = "false"
os.environ["DJANGO_SECRET_KEY"] = "test-key-" + "0123456789abcdef" * 4
os.environ.setdefault("ALLOWED_HOSTS", "testserver,127.0.0.1,localhost")
os.environ.setdefault("CSRF_TRUSTED_ORIGINS", "")
os.environ.setdefault("PGHOST", "127.0.0.1")
os.environ.setdefault("PGPORT", "55433")
os.environ.setdefault("PGDATABASE", "app")
os.environ.setdefault("PGUSER", "app")
os.environ.setdefault("PGPASSWORD", "app")
os.environ.setdefault("DATABASE_POOL_MAX", "5")
os.environ["SERVED_STUB_ACTIONS"] = ""
os.environ["DEV_LOGIN"] = "false"
os.environ.setdefault("DEV_LOGIN_AS", "")
os.environ.setdefault("K_SERVICE", "")
os.environ["SECURE_SSL_REDIRECT"] = "false"
os.environ["TRUST_FORWARDED_PROTO"] = "false"
os.environ.setdefault("SESSION_COOKIE_NAME", "sessionid")

from config.settings import *  # noqa: E402, F403
