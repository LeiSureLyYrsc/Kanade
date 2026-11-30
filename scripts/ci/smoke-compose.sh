#!/usr/bin/env bash
# CI only: exercise the production loopback mapping through a separate host-network TLS proxy.
set -euo pipefail

for var in KANADE_DATABASE_URL KANADE_SECRET POSTGRES_PASSWORD; do
  [ -n "${!var:-}" ] || { echo "missing required env: $var" >&2; exit 1; }
done

export COMPOSE_PROJECT_NAME="kanade-smoke-$$"
export KANADE_PORT="${KANADE_PORT:-8000}"
SMOKE_TLS_PORT=18443
BASE="https://localhost:$SMOKE_TLS_PORT"
proxy_id=''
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
    compose logs db migrate app || true
  fi
  echo "==> tearing down compose stack"
  if [ -n "$proxy_id" ]; then docker rm -fv "$proxy_id" >/dev/null || true; fi
  compose down -v --remove-orphans || true
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

echo "==> validating compose configuration"
compose config --quiet
compose config --format json | jq -e '
  (.services | keys) == ["app", "db", "migrate"] and
  (.services.db.ports // []) == [] and (.services.migrate.ports // []) == [] and
  (.services.app.ports | length) == 1 and
  (.services.app.ports[0] | .host_ip == "127.0.0.1" and .target == 8000 and .published == env.KANADE_PORT) and
  .services.app.image == .services.migrate.image and
  .services.app.environment.KANADE_PROXY_IP == .networks.edge.ipam.config[0].gateway
' >/dev/null
echo "compose config OK"

echo "==> pulling only the public db/proxy images (app/migrate stay local)"
compose pull db

echo "==> starting the stack (local image, never pulled)"
compose up -d --wait --wait-timeout 180 --pull never

proxy_id="$(docker run -d --network host -e KANADE_PORT -e SMOKE_TLS_PORT="$SMOKE_TLS_PORT" \
  -v "$PWD/scripts/ci/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2-alpine)"

echo "==> verifying migrations are current from the app image"
migrate_id="$(compose ps -a -q migrate)"
[ -n "$migrate_id" ]
[ "$(docker inspect -f '{{.State.Status}}:{{.State.ExitCode}}' "$migrate_id")" = exited:0 ]
migrations="$(compose exec -T app alembic current)"
printf '%s\n' "$migrations" | grep -Fq '(head)'

echo "==> bootstrapping ${ADMIN_LOGIN} via kanade.cli"
init_status=0
compose exec -T app python -m kanade.cli init-admin --check || init_status=$?
[ "$init_status" -eq 3 ] || { echo 'fresh database did not report setup required' >&2; exit 1; }
printf '%s\n' "$ADMIN_PASSWORD" | compose exec -T app \
  python -m kanade.cli user create \
  --login "$ADMIN_LOGIN" --role admin --password-stdin
init_status=0
compose exec -T app python -m kanade.cli init-admin --check || init_status=$?
[ "$init_status" -eq 3 ]
compose exec -T app python -m kanade.cli owner claim --login "$ADMIN_LOGIN"
compose exec -T app python -m kanade.cli init-admin --check
# Already initialized: no password prompt, no new administrator.
compose exec -T app python -m kanade.cli init-admin </dev/null

echo "==> copying the Caddy internal root CA from the proxy container"
for attempt in {1..30}; do
  if docker cp "$proxy_id:/data/caddy/pki/authorities/local/root.crt" "$WORK/caddy-root.crt" &&
     curl --silent --fail --max-time 2 --cacert "$WORK/caddy-root.crt" "$BASE/" >/dev/null; then break; fi
  sleep 1
done

# Direct in-container loopback is not the trusted bridge gateway. Forging XFP
# must not make an HTTPS Origin match the actual HTTP request.
compose exec -T app python - <<'PY'
import http.client
conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=5)
conn.request("POST", "/v1/account/web/login", '{"login":"probe","password":"unused"}',
             {"Content-Type":"application/json", "Origin":"https://localhost",
              "Host":"localhost", "X-Forwarded-Proto":"https"})
r = conn.getresponse()
assert r.status == 403 and b'origin_mismatch' in r.read()
PY

code() { # <method> <path> [extra curl args...]
  local method="$1" path="$2"
  shift 2
  curl --cacert "$WORK/caddy-root.crt" --max-time 15 -sS -o /dev/null -w '%{http_code}' \
    -X "$method" "$BASE$path" "$@"
}

echo "==> verifying pages and TLS"
[ "$(code GET /)" = 200 ]
for alias in /login /account /account/login /admin /admin/accounts /admin/ice; do
  [ "$(code GET "$alias" -D "$WORK/headers")" = 303 ]
  tr -d '\r' < "$WORK/headers" | grep -iqx 'location: /'
done
for asset in account.css account.js admin.css admin.js; do
  [ "$(code GET "/web/$asset")" = 200 ]
done

echo "==> logging in over HTTPS (cookie value is never printed)"
printf '{"login":"%s","password":"%s"}' "$ADMIN_LOGIN" "$ADMIN_PASSWORD" > "$WORK/login.json"
[ "$(code POST /v1/account/web/login \
    -H 'Content-Type: application/json' \
    -H "Origin: ${BASE}" \
    --data @"$WORK/login.json" \
    -D "$WORK/login-headers.txt" -c "$WORK/cookies.txt")" = 204 ]
COOKIE_LINE="$(grep -i '^set-cookie: __Host-kanade_account=' "$WORK/login-headers.txt")"
[ -n "$COOKIE_LINE" ]
printf '%s' "$COOKIE_LINE" | grep -qi 'Secure'
printf '%s' "$COOKIE_LINE" | grep -qi 'HttpOnly'
printf '%s' "$COOKIE_LINE" | grep -qi 'SameSite=strict'
unset COOKIE_LINE

echo "==> verifying the live session, admin page and assets"
SESSION_BODY="$(curl --cacert "$WORK/caddy-root.crt" --max-time 15 -fsS -b "$WORK/cookies.txt" "$BASE/v1/account/web/session")"
CSRF="$(jq -er 'select(.role == "owner") | .csrf_token | select(length > 0)' <<<"$SESSION_BODY")"
unset SESSION_BODY

[ "$(code GET / -b "$WORK/cookies.txt")" = 200 ]
[ "$(code GET /devices -b "$WORK/cookies.txt")" = 200 ]
[ "$(code GET /authorize -b "$WORK/cookies.txt")" = 200 ]
[ "$(code GET /admin -b "$WORK/cookies.txt")" = 200 ]
[ "$(code GET /admin/accounts -b "$WORK/cookies.txt")" = 200 ]
[ "$(code GET /admin/ice -b "$WORK/cookies.txt")" = 200 ]
[ "$(code PATCH /v1/admin/ice-services/default -b "$WORK/cookies.txt" \
    -H "Origin: $BASE" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
    --data '{"stun_enabled":false}')" = 200 ]
[ "$(code POST /v1/account/web/logout -b "$WORK/cookies.txt" \
    -H "Origin: $BASE" -H "X-CSRF-Token: $CSRF")" = 204 ]
# Replay the pre-logout jar: the session is revoked on the server.
[ "$(code GET /v1/account/web/session -b "$WORK/cookies.txt")" = 401 ]
[ "$(code GET /v1/admin/ice-servers -b "$WORK/cookies.txt")" = 401 ]
[ "$(code PATCH /v1/admin/ice-services/default -b "$WORK/cookies.txt" \
    -H "Origin: $BASE" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
    --data '{"stun_enabled":true}')" = 401 ]
[ "$(code GET /admin/ice -b "$WORK/cookies.txt")" = 303 ]

# Exercise the same account over the existing plain HTTP loopback mapping.
BASE="http://127.0.0.1:$KANADE_PORT"
[ "$(code POST /v1/account/web/login -H "Origin: $BASE" -H 'Content-Type: application/json' \
    --data @"$WORK/login.json" -D "$WORK/http-headers" -c "$WORK/http-cookies")" = 204 ]
HTTP_COOKIE="$(grep -i '^set-cookie: kanade_lan_account=' "$WORK/http-headers")"
[[ "${HTTP_COOKIE,,}" == *httponly* && "${HTTP_COOKIE,,}" == *samesite=strict* && "${HTTP_COOKIE,,}" != *secure* ]]
[ "$(code GET /admin/ice -b "$WORK/http-cookies")" = 200 ]

echo "smoke test OK: unified portal, proxy trust, ICE write, logout and LAN session"
