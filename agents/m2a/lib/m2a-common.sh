#!/bin/sh
# Two temporary, directly attached netns. Only for the D-backed replay harness.
# Usage: sh esp_fixture.sh CLIENT_NS HOST_NS CLIENT_VETH HOST_VETH
# Uses fixed pre-installed ESP transport SAs; no key exchange, files or IP dump.
set -eu
set +x
[ "$#" = 4 ] && [ "$(id -u)" = 0 ] || exit 64
client=$1 host=$2 cif=$3 hif=$4
check_endpoint() {
    ns=$1 iface=$2 addr=$3
    test -n "$ns" && test -n "$iface" && test "$iface" != lo
    # Do not change a general-purpose namespace. Only a loopback + one veth,
    # no default route, and the exact test address on the selected interface.
    test "$(ip -n "$ns" -o link show | wc -l)" = 2
    test -z "$(ip -n "$ns" -4 route show default)"
    test -z "$(ip -n "$ns" -6 route show default)"
    ip -n "$ns" link show dev "$iface" type veth | grep -q 'mtu '
    ip -n "$ns" -4 -o address show dev "$iface" | grep -Fq " inet $addr/30 "
}
c=10.203.77.2 h=10.203.77.1
check_endpoint "$client" "$cif" "$c"
check_endpoint "$host" "$hif" "$h"
# Keep ephemeral fixture keys off command lines and out of errors/logs. Pass
# iproute2 its commands over stdin; the keys die with these namespaces.
seal() {
    from=$1 to=$2 spi=$3 outbound=$4 inbound=$5
    key=$(openssl rand -hex 20)
    for ns in "$outbound" "$inbound"; do
        printf 'xfrm state add src %s dst %s proto esp spi %s reqid %s mode transport replay-window 32 aead rfc4106(gcm(aes)) 0x%s 128\n' "$from" "$to" "$spi" "$spi" "$key" |
            ip -n "$ns" -batch - 2>/dev/null || { echo 'ESP SA install failed' >&2; exit 1; }
    done
    unset key
    ip -n "$outbound" xfrm policy add dir out src "$from/32" dst "$to/32" tmpl src "$from" dst "$to" proto esp reqid "$spi" mode transport level required
    ip -n "$inbound" xfrm policy add dir in src "$from/32" dst "$to/32" tmpl src "$from" dst "$to" proto esp reqid "$spi" mode transport level required
}
seal "$c" "$h" 20481 "$client" "$host"
seal "$h" "$c" 20482 "$host" "$client"
echo 'ESP fixture: two required directional policies; fixed endpoints'
