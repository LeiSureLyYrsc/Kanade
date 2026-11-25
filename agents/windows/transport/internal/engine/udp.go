//go:build windows && kanade_transport

package engine

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// Datagram pipelines.
//
// Every datagram is one native GameStream message, encapsulated as one or two
// frames (see envelope.go) carrying only a selector byte. No address, no
// peer-chosen length beyond the fixed geometry, and no allocation proportional to
// a peer-declared size: the reassembler allocates only chunks whose length it
// validated against the canonical split.
//
// Windows UDP source widening is refused explicitly. On the client the first local
// source seen on a selector is pinned and every later datagram from any other
// source is dropped; replies go only to that pinned source. On the host the
// sockets are connected, so the kernel fixes the tuple and a stray sender cannot
// inject a reply.

// udpPin is the pinned local peer of one client-side selector.
type udpPin struct {
	mu     sync.Mutex
	addr   *net.UDPAddr
	locked bool
}

// allow returns true when candidate is the pinned address, adopting it only if
// nothing has been pinned yet. It never widens.
func (p *udpPin) allow(candidate net.Addr) bool {
	key, ok := canonicalAddr(candidate)
	if !ok {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.locked {
		ua, ok := candidate.(*net.UDPAddr)
		if !ok {
			return false
		}
		p.addr = &net.UDPAddr{IP: append(net.IP(nil), ua.IP...), Port: ua.Port, Zone: ""}
		p.locked = true
		return true
	}
	if p.addr == nil {
		return false
	}
	have, ok := canonicalAddr(p.addr)
	if !ok {
		return false
	}
	return have == key
}

// get returns a copy of the pinned address, if any.
func (p *udpPin) get() (*net.UDPAddr, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.locked || p.addr == nil {
		return nil, false
	}
	return &net.UDPAddr{IP: append(net.IP(nil), p.addr.IP...), Port: p.addr.Port}, true
}

// canonicalAddr reduces an addr to a comparable IPv4:port, refusing IPv6.
func canonicalAddr(a net.Addr) (netip.AddrPort, bool) {
	ua, ok := a.(*net.UDPAddr)
	if !ok || ua == nil {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok || !ip.Is4() || ua.Port <= 0 || ua.Port > 65535 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, uint16(ua.Port)), true
}

// clientPins holds one pin per UDP selector for the client role.
type clientPins [3]udpPin

func (e *engine) pinsFor(sel uint8) *udpPin {
	if int(sel) >= len(e.clientPins) {
		return nil
	}
	return &e.clientPins[sel]
}

// localUDPToPeer reads local Moonlight datagrams on one selector and forwards
// them to the peer as encapsulated QUIC DATAGRAMs.
func (e *engine) localUDPToPeer(ctx context.Context, conn *quic.Conn, pc *net.UDPConn, sel uint8, gate *session.Gate) error {
	seq := &messageIDSeq{}
	pin := e.pinsFor(sel)
	if pin == nil {
		return ErrSelector
	}
	buf := make([]byte, 64*1024)
	for {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if !gate.Active() {
			return ErrNotAuthorized
		}
		_ = pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, from, err := pc.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			return ErrSocket
		}
		if n == 0 {
			continue
		}
		// Pin the first allowed source; never widen.
		if !pin.allow(from) {
			continue
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])
		if err := e.sendEncapsulated(conn, sel, payload, seq, gate); err != nil {
			// Oversize is a bounded, classified failure: drop this datagram,
			// never resize it and never fall back to a stream.
			if err == ErrOversize {
				continue
			}
			return err
		}
	}
}

// sendEncapsulated fragments one native datagram and sends it, re-checking the
// gate immediately before every send. If the gate closes between fragments the
// remainder is not sent, so the peer simply never completes the message.
func (e *engine) sendEncapsulated(conn *quic.Conn, sel uint8, payload []byte, seq *messageIDSeq, gate *session.Gate) error {
	count, err := FragmentCount(len(payload))
	if err != nil {
		return err
	}
	id, ok := seq.Take()
	if !ok {
		// Id space exhausted: end the run rather than reuse an id.
		return ErrIDExhausted
	}
	chunks, err := SplitPayload(payload)
	if err != nil {
		return err
	}
	frame := make([]byte, EnvelopeHeaderLen+FragmentChunkLimit)
	for i, chunk := range chunks {
		if !gate.Active() {
			return ErrNotAuthorized
		}
		out, err := EncodeFragment(frame[:EnvelopeHeaderLen+len(chunk)], sel, id, uint8(i), uint8(count), uint16(len(payload)), chunk)
		if err != nil {
			return err
		}
		if err := conn.SendDatagram(out); err != nil {
			return err
		}
	}
	return nil
}

// receivePeerUDP receives encapsulated datagrams from the peer, reassembles them
// and writes each completed native datagram to the matching local socket.
//
// On the client, destination is resolved from the pinned source and a datagram is
// dropped while nothing is pinned, so a peer frame can never be broadcast or
// injected into another association. On the host, each socket is connected, so a
// plain Write is addressed by the kernel.
func (e *engine) receivePeerUDP(ctx context.Context, conn *quic.Conn, group *groupSockets, hostDst [3]*net.UDPConn, gate *session.Gate) error {
	reasm := newReassembler(nil)
	client := hostDst == [3]*net.UDPConn{}
	var listeners [3]*net.UDPConn
	if client {
		for sel := uint8(0); sel < 3; sel++ {
			pc, ok := group.UDPConn(sel)
			if !ok {
				return ErrSocket
			}
			listeners[sel] = pc
		}
	}

	for {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if !gate.Active() {
			return ErrNotAuthorized
		}
		frame, err := conn.ReceiveDatagram(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			return ErrClosed
		}
		if !gate.Active() {
			return ErrNotAuthorized
		}
		frag, err := ParseFragment(frame)
		if err != nil {
			// Malformed input is dropped, counted and never allocated for.
			continue
		}
		payload, done, err := reasm.Push(frag)
		if err != nil || !done {
			continue
		}
		if !gate.Active() {
			return ErrNotAuthorized
		}

		if client {
			pc := listeners[frag.Selector]
			pin := e.pinsFor(frag.Selector)
			if pc == nil || pin == nil {
				continue
			}
			target, ok := pin.get()
			if !ok {
				// Nothing pinned yet: drop rather than broadcast.
				continue
			}
			_ = pc.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = pc.WriteToUDP(payload, target)
			continue
		}

		pc := hostDst[frag.Selector]
		if pc == nil {
			continue
		}
		_ = pc.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = pc.Write(payload)
	}
}

// localUDPToPeerGroup forwards the host's connected UDP sockets to the peer.
func (e *engine) localUDPToPeerGroup(ctx context.Context, conn *quic.Conn, group *groupSockets, gate *session.Gate) error {
	type src struct {
		sel uint8
		pc  *net.UDPConn
		seq *messageIDSeq
		buf []byte
	}
	var srcs []src
	for sel := uint8(0); sel < 3; sel++ {
		pc, ok := group.UDPConn(sel)
		if !ok {
			return ErrSocket
		}
		srcs = append(srcs, src{sel: sel, pc: pc, seq: &messageIDSeq{}, buf: make([]byte, 64*1024)})
	}
	// One goroutine per selector keeps blocking reads simple and bounded. The
	// first terminal result cancels the siblings.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, len(srcs))
	var once sync.Once
	report := func(err error) {
		once.Do(func() {
			cancel()
			errs <- err
		})
	}
	for i := range srcs {
		s := srcs[i]
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			for {
				if ctx.Err() != nil {
					report(context.Cause(ctx))
					return
				}
				if !gate.Active() {
					report(ErrNotAuthorized)
					return
				}
				_ = s.pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				n, err := s.pc.Read(s.buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					if ctx.Err() != nil {
						report(context.Cause(ctx))
						return
					}
					report(ErrSocket)
					return
				}
				if n == 0 {
					continue
				}
				payload := make([]byte, n)
				copy(payload, s.buf[:n])
				if err := e.sendEncapsulated(conn, s.sel, payload, s.seq, gate); err != nil {
					if err == ErrOversize {
						continue
					}
					report(err)
					return
				}
			}
		}()
	}
	return <-errs
}

// watchEndpoint ends the run if the QUIC peer ever moves to another tuple. QUIC
// allows migration; this deployment refuses it rather than re-authorizing a new
// path, and the socket filter already refuses the packets.
func (e *engine) watchEndpoint(ctx context.Context, conn *quic.Conn, cfg session.Config) {
	ticker := time.NewTicker(endpointWatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-conn.Context().Done():
			return
		case <-ticker.C:
			if !sameUDPAddr(conn.RemoteAddr(), cfg.PeerAddr) || !sameUDPAddr(conn.LocalAddr(), cfg.LocalAddr) {
				e.terminate(ErrEndpoint)
				_ = conn.CloseWithError(0, "")
				return
			}
		}
	}
}
