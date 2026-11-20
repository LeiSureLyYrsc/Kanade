# Internal, scoped to the fixture namespaces.
prepare_pair() {
ip netns add "$c"
ip netns add "$h"
ip -n "$c" link add cv type veth peer name hv netns "$h"
ip -n "$c" addr add 10.203.77.2/30 dev cv
ip -n "$h" addr add 10.203.77.1/30 dev hv
ip -n "$c" link set cv up mtu 1500
ip -n "$h" link set hv up mtu 1500
for ns in "$c" "$h"; do
    ip -n "$ns" link set lo up
    ip netns exec "$ns" sysctl -qw net.ipv4.conf.all.route_localnet=1
done
sh "$lib/m2a-common.sh" "$c" "$h" cv hv

}
activate() {
# The namespaces have no default route, and policy is mandatory before NAT is
# enabled. Do not use these rules in the guest's or a workstation's default ns.
ip netns exec "$h" nft -f - <<'NFT'
table ip m2a {
 chain pre { type nat hook prerouting priority dstnat; policy accept;
   ip saddr 10.203.77.2 ip daddr 10.203.77.1 tcp dport {47984,47989,48010} dnat to 127.0.0.1
   ip saddr 10.203.77.2 ip daddr 10.203.77.1 udp dport {47998,47999,48000} dnat to 127.0.0.1
 }
 chain input { type filter hook input priority filter; policy drop;
   iifname lo accept
   ip saddr 10.203.77.2 ip daddr 10.203.77.1 ip protocol esp accept
   ipsec in reqid 20481 ip daddr 127.0.0.1 tcp dport {47984,47989,48010} accept
   ipsec in reqid 20481 ip daddr 127.0.0.1 udp dport {47998,47999,48000} accept
 }
}
NFT
ip netns exec "$c" python3 -B "$root/tests/m2a/kernel_probe.py" reserve > /tmp/k2a-bound &
holder=$!
i=0; until grep -qx READY /tmp/k2a-bound; do kill -0 "$holder"; i=$((i+1)); [ "$i" -lt 100 ]; sleep .1; done
ip netns exec "$c" nft -f - <<'NFT'
table ip m2a {
 chain out { type nat hook output priority dstnat; policy accept;
   ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {47984,47989,48010} dnat to 10.203.77.1
   ip saddr 127.0.0.1 ip daddr 127.0.0.1 udp dport {47998,47999,48000} dnat to 10.203.77.1
 }
 chain post { type nat hook postrouting priority srcnat; policy accept;
   oifname cv ip saddr 127.0.0.1 ip daddr 10.203.77.1 snat to 10.203.77.2
 }
}
NFT
}
deactivate() {
ip -n "$c" link set cv down
ip -n "$h" link set hv down
kill "$holder"
ip netns exec "$c" nft delete table ip m2a
ip netns exec "$h" nft delete table ip m2a
}
