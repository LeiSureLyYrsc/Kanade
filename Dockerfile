# syntax=docker/dockerfile:1
# Kanade production image: wheel-installed app + locked production deps,
# Alembic migrations and deploy helpers. No source checkout, tests, caches,
# env files or secrets baked in.

# --------------------------------------------------------------------------- #
# Build stage: resolve the lock, build the wheel (build isolation pins
# hatchling==1.27.0 from pyproject; uv verifies uv.lock with --locked).
# --------------------------------------------------------------------------- #
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS build
WORKDIR /build

COPY pyproject.toml uv.lock ./
COPY src ./src

# --no-emit-project: export deps only; the wheel is installed explicitly below.
# Requires uv >= 0.4.
RUN uv build --wheel --out-dir /dist \
    && uv export --locked --no-dev --no-emit-project \
        --format requirements-txt --output-file /dist/requirements.txt

# --------------------------------------------------------------------------- #
# Runtime stage: system Python 3.12 (matches requires-python >=3.12,<3.13),
# non-root user, no compilers or build tooling.
# --------------------------------------------------------------------------- #
FROM python:3.12-slim-bookworm AS runtime
LABEL org.opencontainers.image.source="https://github.com/LeiSureLyYrsc/Kanade"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN groupadd --system kanade \
    && useradd --system --gid kanade --home-dir /app kanade

# Locked production requirements first, then the wheel with --no-deps so the
# locked hashes are never mixed with an unhashed artifact in one invocation.
COPY --from=build /dist/requirements.txt /tmp/kanade-requirements.txt
COPY --from=build /dist/kanade-*.whl /tmp/
RUN pip install --requirement /tmp/kanade-requirements.txt \
    && pip install --no-deps /tmp/kanade-*.whl \
    && rm -f /tmp/kanade-requirements.txt /tmp/kanade-*.whl

# Alembic runtime inputs (see alembic.ini: script_location = %(here)s/migrations).
COPY alembic.ini ./
COPY migrations ./migrations

# Container helpers (entrypoint, health probe). No secrets or bootstrap scripts.
COPY deploy/entrypoint.sh /usr/local/bin/kanade-entrypoint
COPY deploy/healthcheck.py /usr/local/bin/kanade-healthcheck
# Normalize line endings and force exec bits so a Windows checkout cannot
# produce CRLF shell scripts or missing +x.
RUN set -eux; \
    sed -i 's/\r$//' /usr/local/bin/kanade-entrypoint; \
    chmod 0755 /usr/local/bin/kanade-entrypoint

USER kanade
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "/usr/local/bin/kanade-healthcheck"]

# Subcommands: serve (default) | migrate [alembic args]; anything else is exec'd verbatim.
ENTRYPOINT ["/usr/local/bin/kanade-entrypoint"]
CMD ["serve"]
