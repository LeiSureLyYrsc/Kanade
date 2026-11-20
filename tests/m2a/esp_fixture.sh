#!/bin/sh
set -eu
exec sh "$(dirname "$0")/../../agents/m2a/lib/m2a-common.sh" "$@"