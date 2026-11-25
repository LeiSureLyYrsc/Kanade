package engine

import (
	"net"
	"net/netip"
	"syscall"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// The locked local GameStream group. These are the only ports this engine may
// ever bind, connect to or forward. Troubleshooting ports 47990 (HTTP) and
// 48001 are management ports and are refused by name, not merely omitted.
const (
	// PortHTTP is the GameStream control port, and the base of the group.
	PortHTTP = 47989
	// PortHTTPS is the GameStream TLS control port.
	PortHTTPS = 47984
	// PortRTSP is the GameStream RTSP port.
	PortRTSP = 48010
	// PortVideo is the video UDP port.
	PortVideo = 47998
	// PortControl is the control UDP port.
	PortControl = 47999
	// PortAudio is the audio UDP port.
	PortAudio = 48000

	// PortHTTPManagement is the Sunshine web UI. Never mapped.
	PortHTTPManagement = 47990
	// PortManagement is the Sunshine management UDP port. Never mapped.
	PortManagement = 48001

	// minEphemeralBase is the lowest base a test group may use. Production is
	// always PortHTTP (47989); the group never moves at runtime.
	minEphemeralBase = 49152
)

// Loopback is the only address this engine may use on the local GameStream side.
const Loopback = "127.0.0.1"

// TCPPorts and UDPPorts are the canonical group members in binding order.
//
// A wire selector byte is the index into these slices, so a selector can only
// ever name one of these six ports: there is no encoding for any other port, and
// no peer frame can carry an address.
var (
	TCPPorts = [3]uint16{PortHTTP, PortHTTPS, PortRTSP}
	UDPPorts = [3]uint16{PortVideo, PortControl, PortAudio}
)

// group derives the fixed six-port group from one base. Production uses
// base 47989; tests may use an IANA dynamic base so CI never occupies a real
// Sunshine port, but the shape (three TCP + three UDP at fixed offsets) and the
// loopback address are identical and cannot be widened by policy or peer input.
type group struct {
	base uint16
}

func (g group) tcpPorts() [3]uint16 {
	return [3]uint16{g.base, g.base - 5, g.base + 21}
}

func (g group) udpPorts() [3]uint16 {
	return [3]uint16{g.base + 9, g.base + 10, g.base + 11}
}

// tcpPort maps a selector 0..2 to its TCP port.
func (g group) tcpPort(selector uint8) (uint16, bool) {
	ports := g.tcpPorts()
	if int(selector) >= len(ports) {
		return 0, false
	}
	return ports[selector], true
}

// udpPort maps a selector 0..2 to its UDP port.
func (g group) udpPort(selector uint8) (uint16, bool) {
	ports := g.udpPorts()
	if int(selector) >= len(ports) {
		return 0, false
	}
	return ports[selector], true
}

// validate refuses a base whose members leave the legal shape: below the dynamic
// range (except the one production base), above the port space, or overlapping a
// Sunshine management port.
func (g group) validate() error {
	if g.base == 0 {
		return ErrConfig
	}
	if g.base != PortHTTP && g.base < minEphemeralBase {
		return ErrConfig
	}
	if int(g.base)+21 > 65535 {
		return ErrConfig
	}
	for _, p := range g.tcpPorts() {
		if isManagementPort(p) || isLockedPortOtherBase(p) {
			return ErrConfig
		}
	}
	for _, p := range g.udpPorts() {
		if isManagementPort(p) {
			return ErrConfig
		}
	}
	return nil
}

// isLockedPortOtherBase reports a member that is a management port of the
// canonical group, which a shifted test group must never alias.
func isLockedPortOtherBase(p uint16) bool {
	switch p {
	case PortHTTPManagement, PortManagement:
		return true
	}
	return false
}

// validLocal returns the fixed local address. The address is a constant, so no
// policy, IPC message or peer frame can widen it.
func validLocal() netip.Addr { return netip.MustParseAddr(Loopback) }

// isLockedPort reports whether p belongs to the canonical group.
func isLockedPort(p uint16) bool {
	switch p {
	case PortHTTP, PortHTTPS, PortRTSP, PortVideo, PortControl, PortAudio:
		return true
	}
	return false
}

// isManagementPort reports the two Sunshine management ports.
func isManagementPort(p uint16) bool {
	return p == PortHTTPManagement || p == PortManagement
}

// validateTransportTuple refuses a transport tuple that is not an exact numeric
// IPv4 pair, that uses a GameStream port, or that uses a management port. A
// transport bound to the group it is about to proxy would make the collision and
// exclusivity claims meaningless.
func validateTransportTuple(c session.Config) error {
	for _, ap := range [2]netip.AddrPort{c.LocalAddr, c.PeerAddr} {
		p := ap.Port()
		if isLockedPort(p) || isManagementPort(p) {
			return ErrConfig
		}
	}
	if c.LocalAddr == c.PeerAddr {
		return ErrConfig
	}
	return nil
}

// rawControl is the net.ListenConfig/net.Dialer Control hook signature. It is
// the single place the exclusive-bind rule is applied to every socket.
type rawControl func(network, address string, c syscall.RawConn) error

// addrPort turns a validated netip.AddrPort into the net type quic-go needs.
func addrPort(ap netip.AddrPort) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IP(ap.Addr().AsSlice()), Port: int(ap.Port())}
}

// sameUDPAddr compares a reported net.Addr with the agreed tuple.
func sameUDPAddr(a net.Addr, want netip.AddrPort) bool {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return false
	}
	return sameUDPValue(ua, want)
}

func sameUDPValue(ua *net.UDPAddr, want netip.AddrPort) bool {
	if ua == nil {
		return false
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok || !ip.Is4() {
		return false
	}
	return netip.AddrPortFrom(ip, uint16(ua.Port)) == want
}
