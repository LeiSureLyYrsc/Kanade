//go:build windows

package engine

import (
	"context"
	"net"
	"strconv"
	"sync"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// testOnlyGroupBase lets the tests of this package move the six-port group into
// the IANA dynamic range so a CI runner never occupies a real Sunshine port.
// Production code never writes it and no IPC field, flag, environment variable or
// peer message can reach it, so a shipped binary always uses PortHTTP.
//
// It is kept for the tests that exercise a bare group, and the engine's own
// groupBase field is what Ready consults.
var testOnlyGroupBase uint16

func effectiveGroupBase() uint16 {
	if testOnlyGroupBase != 0 {
		return testOnlyGroupBase
	}
	return PortHTTP
}

// groupSockets is the bound six-port group of one role.
//
// The client role owns the three TCP listeners and the three bound UDP sockets
// that stand in for Sunshine on 127.0.0.1. The host role owns three sockets
// connected to the real Foundation and dials TCP per stream; it must not bind the
// group, because the Foundation process already owns those ports.
type groupSockets struct {
	g    group
	role session.Role
	lc   *net.ListenConfig
	dl   *net.Dialer

	mu   sync.Mutex
	tcp  [3]net.Listener
	udp  [3]*net.UDPConn
	dead bool
}

// bindGroup binds or dials the whole group, or nothing: every member is created
// through hooks carrying the exclusive-bind rule, and any failure closes the
// members already created so a partial reservation can never be left behind.
func bindGroup(ctx context.Context, g group, role session.Role) (*groupSockets, error) {
	if err := g.validate(); err != nil {
		return nil, err
	}
	if role != session.RoleClient && role != session.RoleHost {
		return nil, ErrConfig
	}
	s := &groupSockets{
		g:    g,
		role: role,
		lc:   &net.ListenConfig{Control: listenControl()},
		dl:   &net.Dialer{Control: exclusiveControl()},
	}
	var err error
	if role == session.RoleClient {
		err = s.bindClient(ctx)
	} else {
		// Never bind the group on the host: Foundation already owns it there.
		err = s.dialHost(ctx)
	}
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *groupSockets) bindClient(ctx context.Context) error {
	for i, p := range s.g.tcpPorts() {
		ln, err := s.lc.Listen(ctx, "tcp4", net.JoinHostPort(Loopback, strconv.Itoa(int(p))))
		if err != nil {
			return ErrSocket
		}
		s.tcp[i] = ln
	}
	for i, p := range s.g.udpPorts() {
		pc, err := s.lc.ListenPacket(ctx, "udp4", net.JoinHostPort(Loopback, strconv.Itoa(int(p))))
		if err != nil {
			return ErrSocket
		}
		udp, ok := pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			return ErrSocket
		}
		s.udp[i] = udp
	}
	return nil
}

func (s *groupSockets) dialHost(ctx context.Context) error {
	for i, p := range s.g.udpPorts() {
		conn, err := s.dl.DialContext(ctx, "udp4", net.JoinHostPort(Loopback, strconv.Itoa(int(p))))
		if err != nil {
			return ErrSocket
		}
		udp, ok := conn.(*net.UDPConn)
		if !ok {
			_ = conn.Close()
			return ErrSocket
		}
		// A connected UDP socket: the kernel sends only to this tuple and accepts
		// only datagrams from it, so the host side cannot be widened even by a
		// stray local sender.
		s.udp[i] = udp
	}
	return nil
}

// ListenTCP returns one bound listener on the client side.
func (s *groupSockets) ListenTCP(selector uint8) (net.Listener, bool) {
	if int(selector) >= len(s.tcp) || s.tcp[selector] == nil {
		return nil, false
	}
	return s.tcp[selector], true
}

// UDP returns one group socket. On the client it is a bound listener; on the host
// it is a connected socket aimed at the fixed loopback target.
func (s *groupSockets) UDP(selector uint8) (net.PacketConn, bool) {
	if int(selector) >= len(s.udp) || s.udp[selector] == nil {
		return nil, false
	}
	return s.udp[selector], true
}

// UDPConn returns one typed group socket for the host side, where the socket is
// connected and therefore read/written with Read/Write.
func (s *groupSockets) UDPConn(selector uint8) (*net.UDPConn, bool) {
	if int(selector) >= len(s.udp) || s.udp[selector] == nil {
		return nil, false
	}
	return s.udp[selector], true
}

// connectedUDP returns the host's three connected sockets.
func (s *groupSockets) connectedUDP() [3]*net.UDPConn {
	var out [3]*net.UDPConn
	for i := range s.udp {
		out[i] = s.udp[i]
	}
	return out
}

// DialTCP opens the host-side stream target. The address is derived from the
// selector and the fixed loopback constant, never from a message.
func (s *groupSockets) DialTCP(ctx context.Context, selector uint8) (net.Conn, error) {
	p, ok := s.g.tcpPort(selector)
	if !ok {
		return nil, ErrSelector
	}
	conn, err := s.dl.DialContext(ctx, "tcp4", net.JoinHostPort(Loopback, strconv.Itoa(int(p))))
	if err != nil {
		return nil, ErrSocket
	}
	return conn, nil
}

// Close releases every member. It is idempotent and tolerant of a partial group.
func (s *groupSockets) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead {
		return nil
	}
	s.dead = true
	for i, ln := range s.tcp {
		if ln != nil {
			_ = ln.Close()
			s.tcp[i] = nil
		}
	}
	for i, pc := range s.udp {
		if pc != nil {
			_ = pc.Close()
			s.udp[i] = nil
		}
	}
	return nil
}
