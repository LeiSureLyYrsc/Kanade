"""Guest-only passive outer-IPv4 observer for one fixture veth (M2a).

Run inside the netns the fixture created. ``check`` refuses unless the named link
is a veth (``ip -j -d link``), the namespace holds only ``lo`` plus veth links (an
``xfrm`` link needs ``--allow-ipsec``), and it has no IPv4/IPv6 default route.

Each frame is read as 34 bytes: Ethernet plus the fixed 20-byte IPv4 header of an
untagged frame. VLAN frames never arrive (socket bound to ETH_P_IP), IP options
are never read. No payload is copied; addresses are not retained or printed.
Counters are IPPROTO, direction, max total length, max fragment offset and MF --
enough to attribute a big-packet run to ESP (50) or WireGuard UDP (17) blind.
"""
from __future__ import annotations

import argparse, json, socket, subprocess, sys, time

ETH_P_IP = 0x0800
FRAME = 34  # 14 Ethernet + 20 fixed IPv4 header: no VLAN, no IP options
PACKET_OUTGOING = 4


class Refused(RuntimeError):
    """A precondition failed. Never raised for "no traffic seen"."""


def _ip(*args: str) -> list:
    done = subprocess.run(["ip", "-j", *args], capture_output=True, text=True)
    if done.returncode:
        raise Refused("ip -j %s: %s" % (" ".join(args), done.stderr.strip()))
    return json.loads(done.stdout or "[]")


def check(iface: str, allow_ipsec: bool = False) -> None:
    """Refuse anything but one veth in a loopback-plus-fixture namespace."""
    kinds = {l["ifname"]: (l.get("linkinfo") or {}).get("info_kind") for l in _ip("-d", "link", "show")}
    if kinds.get(iface) != "veth":
        raise Refused("%s kind=%r, expected veth" % (iface, kinds.get(iface)))
    allowed = {"veth", "xfrm"} if allow_ipsec else {"veth"}
    bad = sorted(n for n, k in kinds.items() if n not in ("lo", iface) and k not in allowed)
    if bad:
        raise Refused("namespace holds non-fixture links: %s" % bad)
    if any(_ip(f, "route", "show", "default") for f in ("-4", "-6")):
        raise Refused("the namespace has a default route")


def observe(iface: str, seconds: float = 5.0, allow_ipsec: bool = False) -> dict:
    """Count outer IPv4 frames; counters only, never bytes.

    Maps ``(direction, ipproto)`` to ``[count, max_total_len, max_frag_off, mf]``.
    """
    check(iface, allow_ipsec)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
    stats: dict = {}
    try:
        sock.bind((iface, 0))
        if sock.getsockname()[0] != iface:
            raise Refused("bind did not land on %s" % iface)
        sock.settimeout(0.2)
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                frame, addr = sock.recvfrom(FRAME)
            except socket.timeout:
                continue
            if len(frame) < FRAME or frame[14] >> 4 != 4 or (frame[14] & 0xF) < 5:
                continue
            total, frag = int.from_bytes(frame[16:18], "big"), int.from_bytes(frame[20:22], "big")
            entry = stats.setdefault(("tx" if addr[2] == PACKET_OUTGOING else "rx", frame[23]), [0, 0, 0, 0])
            entry[0] += 1
            if total >= 20:  # a GSO frame may declare 0; never treat that as a size
                entry[1] = max(entry[1], total)
            entry[2] = max(entry[2], frag & 0x1FFF)
            entry[3] += frag >> 13 & 1
    finally:
        sock.close()
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="outer-IPv4 counters for one fixture veth")
    parser.add_argument("--iface", required=True, help="the single veth under test")
    parser.add_argument("--seconds", type=float, default=5.0)
    parser.add_argument("--allow-ipsec", action="store_true", help="tolerate an xfrm link")
    args = parser.parse_args(argv)
    try:
        stats = observe(args.iface, args.seconds, args.allow_ipsec)
    except (Refused, OSError) as exc:
        print("wire-observer: refused: %s" % exc, file=sys.stderr)
        return 2
    print("wire-observer iface=%s window=%.1fs" % (args.iface, args.seconds))
    if not stats:
        print("  no outer IPv4 seen"); return 3
    for (direction, proto), (count, max_len, max_off, mf) in sorted(stats.items()):
        print("  %s proto=%d n=%d max_len=%d max_frag_off=%d mf=%d"
              % (direction, proto, count, max_len, max_off, mf))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
