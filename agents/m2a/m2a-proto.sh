#!/bin/sh
# Explicitly isolated, single lifecycle; never accepts an address or a port.
set -eu
[ "$#" -eq 0 ] && [ "$(id -u)" -eq 0 ] || exit 2
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
lib="$root/agents/m2a/lib"; here="$root/tests/m2a"
[ "$(stat -f -c %T /run)" = tmpfs ] && [ "$(stat -f -c %T /tmp)" = tmpfs ] || { echo 'private tmpfs required' >&2; exit 2; }
[ "$(ip -o link show | wc -l)" = 1 ] && test -z "$(ip route show default)" || exit 2
c=k2a-map-client h=k2a-map-host
. "$lib/m2a-net.sh"
prepare_pair
# A wildcard UDP owner at the last port forces rollback of all five previous
# acquisitions. The foreign owner remains live and receives its own datagram.
ip netns exec "$c" python3 -B "$here/kernel_probe.py" conflict

activate
umask 077
for id in a b; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout "/tmp/$id-key" -out "/tmp/$id-cert" -days 1 -subj /CN=localhost \
      -addext subjectAltName=IP:127.0.0.1 >/dev/null 2>&1
done
ip netns exec "$h" python3 -B "$here/kernel_probe.py" host > /tmp/k2a-host &
server=$!
i=0; until grep -qx READY /tmp/k2a-host; do kill -0 "$server"; i=$((i+1)); [ "$i" -lt 100 ]; sleep .1; done
ip netns exec "$h" python3 -B "$here/wire_observer.py" --iface hv --seconds 7 > /tmp/k2a-media-outer &
wire=$!
ip netns exec "$c" python3 -B "$here/kernel_probe.py" client
wait "$wire"
cat /tmp/k2a-media-outer
grep -Eq 'rx proto=50 n=[1-9][0-9]*' /tmp/k2a-media-outer
if grep -Eq 'proto=(6|17) ' /tmp/k2a-media-outer; then echo 'Clear media transport escaped' >&2; exit 1; fi

# Keep the original Foundation substitute running, with unchanged certificate.
# conntrack NAT survives rule changes: close the authenticated path FIRST.
ip netns exec "$c" python3 -B "$here/kernel_probe.py" live > /tmp/k2a-live &
client=$!
i=0; until grep -qx ESTABLISHED /tmp/k2a-live; do kill -0 "$client"; i=$((i+1)); [ "$i" -lt 100 ]; sleep .1; done
deactivate
touch /tmp/k2a-path-closed
wait "$client"
cat /tmp/k2a-live
