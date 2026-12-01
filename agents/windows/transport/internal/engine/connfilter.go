//go:build windows

package engine

import (
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// pinnedPacketConn is the only socket quic-go ever sees.
//
// Both roles know both tuples out of band, so this wrapper enforces them
// *before* a byte reaches the QUIC stack:
//
//   - ReadFrom loops until a datagram arrives from the exact agreed peer tuple
//     and silently drops everything else. A forged Initial from any other source
//     is therefore never processed, so quic-go never sends a reply to it — which
//     is what makes "no reply attempts to any other source" true independently of
//     the handshake, and independently of the order Accept/Dial happen in.
//   - WriteTo refuses any destination other than that same tuple, so even an
//     internal migration attempt cannot emit a packet to a third address.
//
// The wrapper deliberately does not implement OOBCapablePacketConn: ECN, GSO and
// DF-based DPLPMTUD are traded away so that source filtering is unconditional and
// visible in one place. QUIC then stays at its initial packet size, whose worst
// case DATAGRAM payload (1241 bytes) still comfortably exceeds the 730-byte frame
// this overlay emits.
type pinnedPacketConn struct {
	conn *net.UDPConn
	peer atomic.Pointer[netip.AddrPort]
	// dropped counts datagrams refused because they came from, or were aimed at,
	// a tuple that is not the agreed one. It is diagnostic only.
	dropped atomic.Uint64
}

func newPinnedPacketConn(conn *net.UDPConn, peer netip.AddrPort) *pinnedPacketConn {
	p := &pinnedPacketConn{conn: conn}
	p.setPeer(peer)
	return p
}

func (p *pinnedPacketConn) setPeer(peer netip.AddrPort) {
	p.peer.Store(&peer)
}

func (p *pinnedPacketConn) expected() (netip.AddrPort, bool) {
	got := p.peer.Load()
	if got == nil {
		return netip.AddrPort{}, false
	}
	return *got, true
}

// ReadFrom returns only datagrams from the agreed peer.
func (p *pinnedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := p.conn.ReadFrom(b)
		if err != nil {
			return n, addr, err
		}
		want, ok := p.expected()
		if !ok || !sameUDPAddr(addr, want) {
			p.dropped.Add(1)
			continue
		}
		return n, addr, nil
	}
}

// WriteTo refuses any destination other than the agreed peer.
func (p *pinnedPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	want, ok := p.expected()
	if !ok || !sameUDPAddr(addr, want) {
		p.dropped.Add(1)
		return 0, ErrEndpoint
	}
	return p.conn.WriteTo(b, addr)
}

// Close closes the underlying socket.
func (p *pinnedPacketConn) Close() error { return p.conn.Close() }

// LocalAddr reports the bound local tuple.
func (p *pinnedPacketConn) LocalAddr() net.Addr { return p.conn.LocalAddr() }

// SetDeadline is required by net.PacketConn and forwarded unchanged.
func (p *pinnedPacketConn) SetDeadline(t time.Time) error { return p.conn.SetDeadline(t) }

// SetReadDeadline is required by net.PacketConn and forwarded unchanged.
func (p *pinnedPacketConn) SetReadDeadline(t time.Time) error { return p.conn.SetReadDeadline(t) }

// SetWriteDeadline is required by net.PacketConn and forwarded unchanged.
func (p *pinnedPacketConn) SetWriteDeadline(t time.Time) error { return p.conn.SetWriteDeadline(t) }

// Forward buffer tuning without exposing the raw socket (which would bypass
// filtering); quic-go otherwise emits a process-global socket tuning warning.
func (p *pinnedPacketConn) SetReadBuffer(n int) error  { return p.conn.SetReadBuffer(n) }
func (p *pinnedPacketConn) SetWriteBuffer(n int) error { return p.conn.SetWriteBuffer(n) }

// Drops reports how many datagrams were refused by the filter.
func (p *pinnedPacketConn) Drops() uint64 { return p.dropped.Load() }
