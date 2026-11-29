#!/usr/bin/env bash
# CI-only: stage deployment files for the kanade-deployment artifact.
#
# Both release workflows use this explicit allowlist. Never include the CI proxy.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${1:-$ROOT/deployment}"
# Refuse to merge with stale artifact contents or delete operator files.
mkdir -p "$OUT"
[ -z "$(ls -A "$OUT")" ] || { echo "staging directory must be empty" >&2; exit 1; }
files=(
  README.md docker-compose.yml deploy/compose.online-test.yml
  docs/{deployment,account-roles,ice-admin,online-mode-test.zh,online-lab-inputs}.md
  docs/{companion,isolated-run,lan-acceptance,m2a-rem2-sidecar-ipc,m2a-windows-acceptance}.md
  scripts/lab/check_inputs.py scripts/windows/README.md
)
for file in "${files[@]}"; do
  mkdir -p "$OUT/$(dirname "$file")"
  cp "$ROOT/$file" "$OUT/$file"
done
echo "deployment staging OK: ${#files[@]} files"
