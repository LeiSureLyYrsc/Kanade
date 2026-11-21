#!/usr/bin/env bash
# CI-only: runner-side smoke test for the Kanade image via the real,
# unmodified docker-compose.yml. Must run AFTER the image is built and loaded
# locally (ghcr.io/leisurelyyrsc/kanade:latest) and BEFORE any registry push.
#
#   usage: smoke-compose.sh
#
# Required environment (throwaway CI values, never printed):
#   KANADE_DOMAIN        e.g. localhost (Caddy issues an internal CA for it)
#   KANADE_DATABASE_URL  e.g. postgresql+psycopg://kanade:<pw>@db:5432/kanade
#   KANADE_SECRET        >= 32 random bytes as text
#   POSTGRES_PASSWORD    throwaway database password
#
# The Compose file (owned by the Docker lane) provides services db / migrate /
# app / proxy with postgres:17-alpine, Caddy automatic internal TLS on 443,
# and required external configuration. This script only consumes it.
#
# Assertions (all over https://localhost through the copied Caddy root CA):
#   config --quiet, up --wait with --pull never, migrations current, admin
#   bootstrap via kanade.cli --password-stdin, POST /v1/admin/web/login ->
#   204 with a Secure/HttpOnly/SameSite=strict __Host- cookie (value never
#   printed), GET /v1/admin/web/session, GET /admin/ice and static assets.
set -euo pipefail

for var in KANADE_DOMAIN KANADE_DATABASE_URL KANADE_SECRET POSTGRES_PASSWORD; do
  [ -n "${!var:-}" ] || { echo "missing required env: $var" >&2; exit 1; }
done

BASE="https://${KANADE_DOMAIN}"
WORK="$(mktemp -d)"
chmod 700 "$WORK"
umask 077
ADMIN_LOGIN="smoke-admin"
ADMIN_PASSWORD="$(openssl rand -hex 24)"
[ -n "$ADMIN_PASSWORD" ]

compose() {
  docker compose "$@"
}

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "==> smoke test failed (${status}); dumping service logs" >&2
    compose logs db migrate app proxy || true
  fi
  echo "==> tearing down compose stack"
  compose down -v --remove-orphans || true
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

echo "==> validating compose configuration"
compose config --quiet
echo "compose config OK"

echo "==> pulling only the public db/proxy images (app/migrate stay local)"
compose pull db proxy

echo "==> starting the stack (local image, never pulled)"
compose up -d --wait --wait-timeout 180 --pull never

echo "==> verifying migrations are current from the app image"
migrate_id="$(compose ps -a -q migrate)"
[ -n "$migrate_id" ]
[ "$(docker inspect -f '{{.State.Status}}:{{.State.ExitCode}}' "$migrate_id")" = exited:0 ]
migrations="$(compose exec -T app alembic current)"
printf '%s\n' "$migrations" | grep -Fq '(head)'

echo "==> bootstrapping ${ADMIN_LOGIN} via kanade.cli"
printf '%s\n' "$ADMIN_PASSWORD" | compose exec -T app \
  python -m kanade.cli user create \
  --login "$ADMIN_LOGIN" --role admin --password-stdin

echo "==> copying the Caddy internal root CA from the proxy container"
compose cp proxy:/data/caddy/pki/authorities/local/root.crt "$WORK/caddy-root.crt"

code() { # <method> <path> [extra curl args...]
  local method="$1" path="$2"
  shift 2
  curl --cacert "$WORK/caddy-root.crt" --max-time 15 -sS -o /dev/null -w '%{http_code}' \
    -X "$method" "$BASE$path" "$@"
}

echo "==> verifying pages and TLS"
[ "$(code GET /login)" = 200 ]
[ "$(code GET /)" = 303 ]

echo "==> logging in over HTTPS (cookie value is never printed)"
printf '{"login":"%s","password":"%s"}' "$ADMIN_LOGIN" "$ADMIN_PASSWORD" > "$WORK/login.json"
[ "$(code POST /v1/admin/web/login \
    -H 'Content-Type: application/json' \
    -H "Origin: ${BASE}" \
    --data @"$WORK/login.json" \
    -D "$WORK/login-headers.txt" -c "$WORK/cookies.txt")" = 204 ]
COOKIE_LINE="$(grep -i '^set-cookie: __Host-kanade_admin=' "$WORK/login-headers.txt")"
[ -n "$COOKIE_LINE" ]
printf '%s' "$COOKIE_LINE" | grep -qi 'Secure'
printf '%s' "$COOKIE_LINE" | grep -qi 'HttpOnly'
printf '%s' "$COOKIE_LINE" | grep -qi 'SameSite=strict'
unset COOKIE_LINE

echo "==> verifying the live session, admin page and assets"
SESSION_BODY="$(curl --cacert "$WORK/caddy-root.crt" --max-time 15 -fsS -b "$WORK/cookies.txt" "$BASE/v1/admin/web/session")"
printf '%s' "$SESSION_BODY" | grep -q '"csrf_token"'
unset SESSION_BODY

[ "$(code GET /admin/ice -b "$WORK/cookies.txt")" = 200 ]
[ "$(code GET /web/admin.js)" = 200 ]
[ "$(code GET /web/admin.css)" = 200 ]

echo "smoke test OK: compose stack serves TLS WebUI with a live admin session"
