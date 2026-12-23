FROM ghcr.io/astral-sh/uv:0.13.15 AS uv

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_NO_MANAGED_PYTHON=1 \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

COPY --from=uv /uv /uvx /usr/local/bin/

COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --frozen --no-dev --no-install-project

COPY manage.py ./
COPY config ./config
COPY app ./app

RUN useradd --create-home --uid 10001 app \
    && chown -R app:app /app

USER app

CMD ["gunicorn", "-c", "config/gunicorn.py", "config.wsgi:application"]
