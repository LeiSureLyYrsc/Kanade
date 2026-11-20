#!/bin/sh
# Inside an already isolated Linux build VM only. All guest-writable storage,
# including its OS, swap and snapshots, must be backed by host D: or remote.
set -eu
: "${KANADE_TEST_DATABASE_URL:?set a disposable PostgreSQL URL ending in _test}"
case "$KANADE_TEST_DATABASE_URL" in postgresql+psycopg://*/?*_test) ;; *) echo 'expected a dedicated *_test PostgreSQL URL' >&2; exit 2;; esac
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
root=${KANADE_VERIFY_ROOT:-$(dirname "$repo")/build/kanade}
mkdir -p "$root/tmp" "$root/home" "$root/test-results" "$root/dist"
export HOME="$root/home" TMPDIR="$root/tmp" UV_CACHE_DIR="$root/uv" UV_PROJECT_ENVIRONMENT="$repo/.venv"
export UV_PYTHON_DOWNLOADS=never PYTHONNOUSERSITE=1 PYTHONPATH="$repo/src" PYTHONPYCACHEPREFIX="$root/pycache"
py=${KANADE_PYTHON:-python3.12}
if [ ! -f uv.lock ]; then
    echo 'Missing uv.lock; in the isolated VM generate the initial lock with uv --no-config lock --python python3.12.' >&2
    exit 2
fi
uv --no-config sync --locked --no-build --no-install-project --python "$py"
".venv/bin/python" -m pytest --basetemp="$root/tmp/pytest" --junitxml="$root/test-results/pytest.xml" "$@"
uv --no-config build --wheel --no-build-isolation --python "$repo/.venv/bin/python" --out-dir "$root/dist"
