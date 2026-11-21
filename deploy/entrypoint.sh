#!/bin/sh
# Kanade container entrypoint / subcommand dispatcher.
#
# Subcommands:
#   serve   (default) run the ASGI app behind the TLS proxy
#   migrate run Alembic (e.g. "migrate upgrade head"); one-shot safe
#   <other> exec verbatim (e.g. "docker compose exec app python -m kanade.cli ...")
#
# Configuration comes from the container environment (docker-compose passes
# KANADE_DATABASE_URL / KANADE_SECRET directly; never from files in the image).
# The app refuses admin writes unless the request scheme is https, so uvicorn
# must honor X-Forwarded-Proto -- but only from the TLS proxy. The proxy has a
# fixed IPv4 on the dedicated edge network (see docker-compose.yml); this
# script validates that KANADE_PROXY_IP is a literal IPv4 and fails closed
# otherwise. No DNS resolution at startup (avoids the proxy-not-created-yet
# deadlock and guarantees trust is limited to that one address).
set -eu

cmd="${1:-serve}"
case "$cmd" in
    serve)
        shift
        proxy_ip="${KANADE_PROXY_IP:-}"
        if [ -z "$proxy_ip" ]; then
            echo "kanade-entrypoint: KANADE_PROXY_IP is not set; refusing to start without a verified proxy address" >&2
            exit 1
        fi
        if ! python -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$proxy_ip" >/dev/null 2>&1; then
            echo "kanade-entrypoint: KANADE_PROXY_IP=$proxy_ip is not a valid IPv4 address" >&2
            exit 1
        fi
        echo "kanade-entrypoint: trusting forwarded headers from $proxy_ip only"
        exec uvicorn \
            --proxy-headers \
            --forwarded-allow-ips "$proxy_ip" \
            --host 0.0.0.0 \
            --port "${KANADE_PORT:-8000}" \
            kanade.main:app "$@"
        ;;
    migrate)
        shift
        exec python -m alembic "$@"
        ;;
    *)
        exec "$@"
        ;;
esac
