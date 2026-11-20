#!/bin/sh
# Transport-only negative control. No Moonlight, Foundation or proxy involved.
set -eu
here=$(dirname "$0")
c=esp-check-client h=esp-check-host
ip netns add "$c"
ip netns add "$h"
ip -n "$c" link add cv type veth peer name hv netns "$h"
for ns in "$c" "$h"; do ip -n "$ns" link set lo up; done
ip -n "$c" addr add 10.203.77.2/30 dev cv
ip -n "$h" addr add 10.203.77.1/30 dev hv
ip -n "$c" link set cv up mtu 1500
ip -n "$h" link set hv up mtu 1500
sh "$here/esp_fixture.sh" "$c" "$h" cv hv

# A peer-side raw socket counts the actual arrivals; no dependence on clocks
# between machines. ICMP has the same 8-byte transport header budget as UDP.
ip netns exec "$h" python3 -B "$here/wire_observer.py" --iface hv --seconds 3 > /tmp/esp-check.txt &
observer=$!
# Probe repeatedly during the observer window (not just before its socket bind).
ip netns exec "$c" ping -n -M do -c 12 -i 0.2 -s 1408 -w 6 10.203.77.1 >/dev/null
wait "$observer"
cat /tmp/esp-check.txt
grep -Eq 'rx proto=50 n=[1-9][0-9]* max_len=1472 max_frag_off=0 mf=0' /tmp/esp-check.txt
if grep -Eq 'proto=(1|6|17) ' /tmp/esp-check.txt; then echo 'Plaintext IPv4 transport observed' >&2; exit 1; fi

# Keep required policies, invalidate the test-only sender SA. It must fail,
# while leaving the peer and the directly connected veth reachable at L2.
ip -n "$c" xfrm state delete src 10.203.77.2 dst 10.203.77.1 proto esp spi 20481
if ip netns exec "$c" ping -n -c 1 -W 1 -w 2 10.203.77.1 >/dev/null 2>&1; then
    echo 'ESP failed open' >&2; exit 1
fi
echo 'PASS transport fixture: authenticated ESP on veth; required SA removal blocks traffic'
