#!/usr/bin/env bash
# CI-only: stage deployment files for the kanade-deployment artifact.
#
# Tight, explicit allowlist (no blanket directory copies):
#   required: docker-compose.yml, docs/deployment.md, deploy/Caddyfile
#   optional: docs/ice-admin.md
#
# Fail-closed: any missing required file fails the job instead of producing a
# partial artifact. Runs on Linux CI runners only (bash), never on developer
# Windows hosts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$ROOT/deployment"

rm -rf "$OUT"
mkdir -p "$OUT"

missing=0

require() {
  if [ -f "$ROOT/$1" ]; then
    mkdir -p "$OUT/$(dirname "$1")"
    cp "$ROOT/$1" "$OUT/$1"
    echo "staged (required): $1"
  else
    echo "MISSING required deployment file: $1" >&2
    missing=1
  fi
}

optional() {
  if [ -f "$ROOT/$1" ]; then
    mkdir -p "$OUT/$(dirname "$1")"
    cp "$ROOT/$1" "$OUT/$1"
    echo "staged (optional): $1"
  else
    echo "note: optional deployment file absent: $1"
  fi
}

require docker-compose.yml
require docs/deployment.md
require deploy/Caddyfile
optional docs/ice-admin.md

if [ "$missing" -ne 0 ]; then
  echo "deployment staging failed: required files missing" >&2
  exit 1
fi

count=$(find "$OUT" -type f | wc -l)
echo "deployment staging OK: $count file(s)"
[ "$count" -ge 3 ]
