"""A misconfigured process stops at start-up, before the first request.

Protects:
- DEBUG and DEV_LOGIN are refused when deployed
- DEV_LOGIN and SERVED_STUB_ACTIONS require DEBUG on a local machine
- a wildcard in ALLOWED_HOSTS and a negative DATABASE_POOL_MAX are refused
- a sign-in limit or window below one is refused
- a negative SIGN_IN_TRUSTED_PROXY_HOPS is refused, and a deployment trusts one hop by default
- a deployment without PGHOST, PGDATABASE, PGUSER or PGPASSWORD is refused, a local run is not
- a deployment without ALLOWED_HOSTS, or without a way to know its public origin, is refused
- an empty DJANGO_SECRET_KEY fails when config.settings is imported with DEBUG off
- a secret key and a database password that start with $ are read as they are
- .env is read locally and never when K_SERVICE is set
- X-Forwarded-Proto is trusted only under TRUST_FORWARDED_PROTO, never by being deployed
- SESSION_COOKIE_NAME is read from the environment
- the test settings keep their security flags whatever the shell exports
- hora-cloud.yaml declares every setting of the backend a deployment may set
- hora-cloud.yaml declares the command that migrates the database
- .env.example lists every setting config/settings.py reads
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from django.apps import apps
from django.core.exceptions import ImproperlyConfigured

ROOT = Path(__file__).resolve().parent.parent


def _ready():
    apps.get_app_config("app").ready()


def _dotenv_was_read(k_service: str) -> str:
    code = (
        "import environ, unittest.mock as m;"
        "p = m.patch.object(environ.Env, 'read_env'); r = p.start();"
        "import config.settings;"
        "print(r.called)"
    )
    env = {
        **os.environ,
        "K_SERVICE": k_service,
        "DEBUG": "false",
        "DJANGO_SECRET_KEY": "test-key-" + "0123456789abcdef" * 4,
    }
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, check=True
    )
    return out.stdout.strip().splitlines()[-1]


def test_the_test_settings_start_cleanly():
    _ready()


def test_debug_is_refused_when_deployed(settings):
    settings.DEPLOYED = True
    settings.DEBUG = True
    settings.DEV_LOGIN = False
    with pytest.raises(ImproperlyConfigured, match="DEBUG"):
        _ready()


def test_dev_login_is_refused_when_deployed(settings):
    settings.DEPLOYED = True
    settings.DEBUG = False
    settings.DEV_LOGIN = True
    with pytest.raises(ImproperlyConfigured, match="DEV_LOGIN"):
        _ready()


def test_dev_login_is_refused_without_debug(settings):
    settings.DEPLOYED = False
    settings.DEBUG = False
    settings.DEV_LOGIN = True
    with pytest.raises(ImproperlyConfigured, match="DEV_LOGIN"):
        _ready()


def test_dev_login_starts_locally_with_debug(settings):
    settings.DEPLOYED = False
    settings.DEBUG = True
    settings.DEV_LOGIN = True
    _ready()


def test_allowed_hosts_refuses_a_wildcard(settings):
    settings.ALLOWED_HOSTS = ["*"]
    with pytest.raises(ImproperlyConfigured, match="ALLOWED_HOSTS"):
        _ready()


def test_a_served_stub_is_refused_without_debug(settings):
    settings.DEBUG = False
    settings.SERVED_STUB_ACTIONS = ["list_items"]
    with pytest.raises(ImproperlyConfigured, match="SERVED_STUB_ACTIONS"):
        _ready()


def test_a_served_stub_is_refused_when_deployed(settings):
    settings.DEPLOYED = True
    settings.DEBUG = False
    settings.SERVED_STUB_ACTIONS = ["list_items"]
    with pytest.raises(ImproperlyConfigured, match="SERVED_STUB_ACTIONS"):
        _ready()


def test_a_served_stub_starts_locally_with_debug(settings):
    settings.DEPLOYED = False
    settings.DEBUG = True
    settings.SERVED_STUB_ACTIONS = ["list_items"]
    _ready()


def test_negative_database_pool_max_is_refused(settings):
    settings.DATABASE_POOL_MAX = -1
    with pytest.raises(ImproperlyConfigured, match="DATABASE_POOL_MAX"):
        _ready()


@pytest.mark.parametrize(
    "name",
    [
        "SIGN_IN_FAILURES_PER_USERNAME",
        "SIGN_IN_FAILURES_PER_ADDRESS",
        "SIGN_IN_FAILURE_WINDOW_SECONDS",
    ],
)
def test_a_sign_in_limit_below_one_is_refused(settings, name):
    setattr(settings, name, 0)
    with pytest.raises(ImproperlyConfigured, match=name):
        _ready()


def test_a_negative_trusted_proxy_hop_count_is_refused(settings):
    settings.SIGN_IN_TRUSTED_PROXY_HOPS = -1
    with pytest.raises(ImproperlyConfigured, match="SIGN_IN_TRUSTED_PROXY_HOPS"):
        _ready()


def test_an_empty_secret_key_is_refused_at_settings_import_without_debug():
    env = {
        **os.environ,
        "DEBUG": "false",
        "DJANGO_SECRET_KEY": "",
        "K_SERVICE": "api-svc",
    }
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", "import config.settings"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "DJANGO_SECRET_KEY" in result.stderr


DATABASE_NAMES = ["PGHOST", "PGDATABASE", "PGUSER", "PGPASSWORD"]
PUBLIC_ADDRESS = {
    "ALLOWED_HOSTS": "app.example.com",
    "CSRF_TRUSTED_ORIGINS": "https://app.example.com",
    "TRUST_FORWARDED_PROTO": "false",
}


def _start_with(k_service: str, values: dict[str, str]) -> subprocess.CompletedProcess[str]:
    code = (
        "import environ, unittest.mock as m;"
        "m.patch.object(environ.Env, 'read_env').start();"
        "import django; django.setup()"
    )
    inherited = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("PG") and key not in PUBLIC_ADDRESS
    }
    return subprocess.run(  # noqa: S603
        [sys.executable, "-c", code],
        cwd=ROOT,
        env={
            **inherited,
            "DJANGO_SETTINGS_MODULE": "config.settings",
            "K_SERVICE": k_service,
            "DEBUG": "false",
            "DJANGO_SECRET_KEY": "test-key-" + "0123456789abcdef" * 4,
            **values,
        },
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("missing", DATABASE_NAMES)
@pytest.mark.parametrize("value", [None, ""], ids=["unset", "empty"])
def test_a_deployment_without_a_database_setting_is_refused(missing, value):
    database = {name: "given" for name in DATABASE_NAMES if name != missing}
    if value is not None:
        database[missing] = value
    result = _start_with("api-svc", {**PUBLIC_ADDRESS, **database})
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr
    assert missing in result.stderr.strip().splitlines()[-1]


@pytest.mark.parametrize(
    "changed",
    [{}, {"CSRF_TRUSTED_ORIGINS": "", "TRUST_FORWARDED_PROTO": "true"}],
    ids=["listed origin", "forwarded scheme"],
)
def test_a_deployment_with_its_settings_starts(changed):
    database = {name: "given" for name in DATABASE_NAMES}
    result = _start_with("api-svc", {**database, **PUBLIC_ADDRESS, **changed})
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("missing", ["ALLOWED_HOSTS", "CSRF_TRUSTED_ORIGINS"])
@pytest.mark.parametrize("value", [None, ""], ids=["unset", "empty"])
def test_a_deployment_nobody_could_sign_in_to_is_refused(missing, value):
    values = {**{name: "given" for name in DATABASE_NAMES}, **PUBLIC_ADDRESS}
    del values[missing]
    if value is not None:
        values[missing] = value
    result = _start_with("api-svc", values)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr
    assert missing in result.stderr.strip().splitlines()[-1]


def test_a_local_run_starts_without_deployment_settings():
    result = _start_with("", {})
    assert result.returncode == 0, result.stderr


def test_dotenv_is_read_on_a_local_machine():
    assert _dotenv_was_read("") == "True"


def test_dotenv_is_not_read_when_deployed():
    assert _dotenv_was_read("api-svc") == "False"


def _csrf_trusted_origins(debug: str, env_value: str | None) -> list[str]:
    code = "import json, config.settings as s; print(json.dumps(s.CSRF_TRUSTED_ORIGINS))"
    env = {
        **os.environ,
        "K_SERVICE": "test-probe",
        "DEBUG": debug,
        "DJANGO_SECRET_KEY": "test-key-" + "0123456789abcdef" * 4,
    }
    if env_value is None:
        env.pop("CSRF_TRUSTED_ORIGINS", None)
    else:
        env["CSRF_TRUSTED_ORIGINS"] = env_value
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, check=True
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_dev_csrf_trusted_origins_default_to_nextjs_ports_when_debug_and_unset():
    assert _csrf_trusted_origins("true", None) == [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]
    assert _csrf_trusted_origins("true", "") == [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]
    assert _csrf_trusted_origins("true", "http://localhost:4000") == ["http://localhost:4000"]


def test_production_csrf_trusted_origins_stays_empty_when_unset():
    assert _csrf_trusted_origins("false", None) == []
    assert _csrf_trusted_origins("false", "https://app.example.com") == ["https://app.example.com"]


def _trusted_proxy_hops(env_value: str | None) -> int:
    code = "import config.settings as s; print(s.SIGN_IN_TRUSTED_PROXY_HOPS)"
    env = {
        **os.environ,
        "K_SERVICE": "test-probe",
        "DEBUG": "false",
        "DJANGO_SECRET_KEY": "test-key-" + "0123456789abcdef" * 4,
    }
    env.pop("SIGN_IN_TRUSTED_PROXY_HOPS", None)
    if env_value is not None:
        env["SIGN_IN_TRUSTED_PROXY_HOPS"] = env_value
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, check=True
    )
    return int(out.stdout.strip().splitlines()[-1])


def test_a_deployment_trusts_one_proxy_hop_unless_configured():
    assert _trusted_proxy_hops(None) == 1
    assert _trusted_proxy_hops("2") == 2
    assert _trusted_proxy_hops("0") == 0


def _deployed_setting(name: str, **overrides: str | None):
    code = f"import json, config.settings as s; print(json.dumps(s.{name}))"
    env = {
        **os.environ,
        "K_SERVICE": "test-probe",
        "DEBUG": "false",
        "DJANGO_SECRET_KEY": "test-key-" + "0123456789abcdef" * 4,
    }
    for key, value in overrides.items():
        env.pop(key, None)
        if value is not None:
            env[key] = value
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, check=True
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_a_secret_that_starts_with_a_dollar_sign_is_read_as_it_is():
    secret = "$ecret-" + "0123456789abcdef" * 4
    assert _deployed_setting("SECRET_KEY", DJANGO_SECRET_KEY=secret) == secret
    assert _deployed_setting("DATABASES", PGPASSWORD=secret)["default"]["PASSWORD"] == secret


def test_a_deployment_trusts_no_forwarded_scheme_unless_opted_in():
    assert _deployed_setting("SECURE_PROXY_SSL_HEADER", TRUST_FORWARDED_PROTO=None) is None
    assert _deployed_setting("SECURE_PROXY_SSL_HEADER", TRUST_FORWARDED_PROTO="false") is None
    assert _deployed_setting("SECURE_PROXY_SSL_HEADER", TRUST_FORWARDED_PROTO="true") == [
        "HTTP_X_FORWARDED_PROTO",
        "https",
    ]


def test_the_session_cookie_name_comes_from_the_environment():
    assert _deployed_setting("SESSION_COOKIE_NAME", SESSION_COOKIE_NAME=None) == "sessionid"
    assert (
        _deployed_setting("SESSION_COOKIE_NAME", SESSION_COOKIE_NAME="acceptance_sessionid")
        == "acceptance_sessionid"
    )


@pytest.mark.parametrize(
    "name", ["DEBUG", "DEV_LOGIN", "DEPLOYED", "SECURE_SSL_REDIRECT", "TRUST_FORWARDED_PROTO"]
)
def test_the_test_settings_keep_a_security_flag_off_whatever_the_shell_exports(name):
    code = f"import config.settings_test as s; print(s.{name})"
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code],
        cwd=ROOT,
        env={**os.environ, "K_SERVICE" if name == "DEPLOYED" else name: "true"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.strip().splitlines()[-1] == "False"


@pytest.mark.parametrize(
    "exported",
    [{"SERVED_STUB_ACTIONS": "list_items"}, {"DJANGO_SECRET_KEY": ""}],
)
def test_the_test_settings_start_with_the_development_values_of_the_shell(exported):
    code = "import config.settings_test, django; django.setup()"
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code],
        cwd=ROOT,
        env={
            **os.environ,
            "DJANGO_SETTINGS_MODULE": "config.settings_test",
            "DEBUG": "true",
            **exported,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


SET_BY_HORA_CLOUD = {"K_SERVICE", "PGDATABASE", "PGHOST", "PGPASSWORD", "PGPORT", "PGUSER"}
NOT_FOR_HORA_CLOUD = {
    "DEBUG",
    "DEV_LOGIN",
    "DEV_LOGIN_AS",
    "SECURE_SSL_REDIRECT",
    "SERVED_STUB_ACTIONS",
    "SESSION_COOKIE_NAME",
}


def _keys_under(section: str) -> set[str]:
    lines = (ROOT / "hora-cloud.yaml").read_text().splitlines()
    start = lines.index(f"{section}:") + 1
    keys = set()
    for line in lines[start:]:
        if re.match(r"\S", line) and not line.startswith(("-", "#")):
            break
        key = re.match(r"""\s*-\s*["']?(\w+)""", line)
        if key:
            keys.add(key.group(1))
    return keys


def _settings_read() -> set[str]:
    source = (ROOT / "config/settings.py").read_text()
    return set(re.findall(r"""\b(?:env(?:\.\w+)?|_secret)\(\s*["'](\w+)["']""", source))


def test_the_example_env_file_lists_every_setting_the_app_reads():
    lines = (ROOT / ".env.example").read_text().splitlines()
    listed = {line.split("=", 1)[0] for line in lines if re.match(r"[A-Z_]\w*=", line)}
    assert listed == _settings_read()


def test_hora_cloud_yaml_declares_every_setting_of_the_backend_a_deployment_may_set():
    needed = _settings_read() - SET_BY_HORA_CLOUD - NOT_FOR_HORA_CLOUD
    secrets = {"DJANGO_SECRET_KEY"}
    assert secrets <= _keys_under("secretKeys")
    assert needed - secrets <= _keys_under("configKeys")


def test_hora_cloud_yaml_declares_the_migration_command():
    definition = (ROOT / "hora-cloud.yaml").read_text()
    assert "\nmigration:\n  serviceKey: api\n  command: python manage.py migrate\n" in definition
