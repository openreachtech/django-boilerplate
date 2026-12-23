# django-boilerplate

Django 5.2 backend template implementing `action-call@1` over PostgreSQL 16 with Django database sessions and CSRF protection.

## Prerequisites

- Python 3.12 (`.python-version`)
- [uv](https://docs.astral.sh/uv/)
- Docker (for local PostgreSQL)

## Local development

```bash
cp .env.example .env
docker compose up -d --wait
uv sync --frozen
uv run python manage.py migrate
uv run python manage.py runserver 127.0.0.1:8000
```

The backend listens on `127.0.0.1:8000` (`runserver`), while the paired Next.js dev server runs on `http://localhost:3000` (or `http://127.0.0.1:3000`) and proxies `/api/*` to it. When `DEBUG=true` and `CSRF_TRUSTED_ORIGINS` is unset, Django trusts both `http://localhost:3000` and `http://127.0.0.1:3000` automatically; production (`DEBUG=false`) trusts no other origin unless `CSRF_TRUSTED_ORIGINS` lists it (see the proxy notes under Routes).

Stop local PostgreSQL when finished:

```bash
docker compose down
```

## Commands

These match `.github/workflows/ci.yml`:

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

Run migrations explicitly (never at server start-up):

```bash
uv run python manage.py migrate
```

## Routes

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/api/healthz` | Public | Constant health check returning `{"ok": true}` |
| GET | `/api/v1/me` | Session | Returns current user and customer memberships; sets `csrftoken` even on 401 |
| POST | `/api/v1/login` | Public + CSRF | Starts a DB session and rotates the CSRF token; answers 429 with `Retry-After` after repeated failures |
| POST | `/api/v1/logout` | Session + CSRF | Ends the current DB session |
| POST | `/api/v1/call` | Session + CSRF + `X-Customer-Id` | Action endpoint (`action-call@1`) |

The method check runs before CSRF verification, so a method a route does not accept answers 405 with `{"detail": "This method is not allowed."}` and the `Allow` header even without a CSRF token. A state-changing method the route does accept (such as `POST` on `/api/v1/login`, `/api/v1/logout`, or `/api/v1/call`) still requires a valid CSRF token and answers 403 `{"detail": "CSRF verification failed."}` without `Allow` when the token is missing or invalid.

Failed sign-ins are counted in the database, so every copy of the service shares the count. Within `SIGN_IN_FAILURE_WINDOW_SECONDS` (default 900), a username with `SIGN_IN_FAILURES_PER_USERNAME` failures (default 5) or a client address with `SIGN_IN_FAILURES_PER_ADDRESS` failures (default 20) is refused with 429, whether the username exists or not. A successful sign-in resets that username's count, while the address count keeps those failures. The limit is checked before the password and a failure is recorded after it, so parallel attempts may overshoot a limit by the number in flight but none is refused while an attempt remains.

`SIGN_IN_TRUSTED_PROXY_HOPS` says how many proxies in front of the service append to `X-Forwarded-For` (default 1 when deployed, 0 otherwise). With 0 the client address is `REMOTE_ADDR`. With N the client address is the Nth entry from the right of `X-Forwarded-For`, so entries a caller writes on the left change nothing. When that entry is missing or is not an IP address, the request skips the address limit and the username limit still applies. Set it to the number of proxies that actually append to the header: too high lets a caller choose their address, too low counts every client behind the last proxy together.

Django accepts a write whose `Origin` matches the scheme and host the request reached it with, and `CSRF_TRUSTED_ORIGINS` lists every other origin the browser shows. A proxy that ends TLS hands Django plain HTTP, so a sign-in from `https://app.example.com` gets 403 until one of these holds:

- `TRUST_FORWARDED_PROTO=true`, which sets `SECURE_PROXY_SSL_HEADER` to `X-Forwarded-Proto: https`, and has Gunicorn (`config/gunicorn.py`) trust that one header too. With the flag off, Gunicorn trusts no forwarded scheme header either. Gunicorn reads the flag from the environment the process is started with, never from the `.env` file Django loads locally, so export it there. Turn it on only where the proxy overwrites `X-Forwarded-Proto` on every request and drops any copy the client sent, and record that in the deployment's documentation, because a client-set header that reaches Django marks plain HTTP as secure. It defaults to `false`, and being deployed (`K_SERVICE` set) does not turn it on.
- `CSRF_TRUSTED_ORIGINS` lists the public origin, such as `https://app.example.com` (never a wildcard). Django then still sees plain HTTP and sends no `Strict-Transport-Security`, so the proxy sends that header itself.

A deployment (`K_SERVICE` set) refuses to start while `PGHOST`, `PGDATABASE`, `PGUSER` or `PGPASSWORD` is missing. Hora Cloud hands all four to every service. A local run falls back to the database of `compose.yaml`, except for its port and password. A deployment also refuses to start without `ALLOWED_HOSTS`, and without both `CSRF_TRUSTED_ORIGINS` and `TRUST_FORWARDED_PROTO`, because nobody could sign in to it.

The app takes no file upload. `app/uploads.py` drops every file of a form, because the CSRF check reads the form of a caller nobody knows yet.

When `DEBUG=true`, `DEV_LOGIN=true`, and `K_SERVICE` is unset, `/api/dev/login`, `/api/dev/login/choose`, and `/api/dev/logout` are also mounted for local role switching. `/api/dev/logout` signs the browser out entirely, ending any Django session as well as the development identity.

`SESSION_COOKIE_NAME` names the session cookie (default `sessionid`), and the development cookies take their names from it (`<name>_dev_as` and `<name>_dev_logged_out`). A browser keeps cookies per host and ignores the port, so a second local stack on `127.0.0.1`, such as an acceptance stack, sets its own name (for example `SESSION_COOKIE_NAME=acceptance_sessionid`) to keep its sign-in apart from development's.

After upgrading from a build that named the development cookies `app_dev_as` and `app_dev_logged_out`, the new names no longer read them. To stay signed out, sign out once on the upgraded stack (`POST /api/dev/logout`). Clearing the old cookies alone is not enough when `DEV_LOGIN_AS` is set, because the default identity then applies again.

## Layout

| Path | Purpose |
|---|---|
| `config/` | Settings, test settings, URL routing, WSGI entry point, Gunicorn config |
| `app/` | Models, authentication, action endpoint, validators, contracts, stubs, audit logging, dev login |
| `tests/` | pytest-django test suite |
| `Dockerfile` | Production container image listening on `$PORT` |
| `hora-cloud.yaml` | Example multi-service Hora Cloud app definition (`web` main + `api` path `/api`). Replace the placeholder image repositories (`example/app-web`, `example/app-api`) during `/hora-setup` or before deployment. |
| `compose.yaml` | Local PostgreSQL 16 service bound to `127.0.0.1:55433` |
