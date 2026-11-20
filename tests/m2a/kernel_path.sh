#!/bin/sh
# Always exercise the same implementation as the full VM replay.
set -eu
exec sh "$(dirname "$0")/../../agents/m2a/m2a-proto.sh"