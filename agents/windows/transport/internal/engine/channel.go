//go:build windows && kanade_transport

package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// New is the single entry point the IPC side wires into session.EngineFactory.
// It performs no I/O: everything that touches a socket or a peer happens in
// Preflight/Start/Ready/Serve, in that order.
func New() (session.Engine, error) { return &engine{closedDone: make(chan struct{})}, nil }

// Factory is the value to assign to app.Service.EngineFactory.
func Factory() (session.Engine, error) { return New() }

// groupBaseOrDefault is the six-port base this instance uses. The production
// base is fixed; only an in-package test may move it, and no IPC message, flag or
// peer input can reach the field.
func (e *engine) groupBaseOrDefault() uint16 {
	if e.groupBase != 0 {
		return e.groupBase
	}
	return PortHTTP
}

// handshakeBudget bounds a whole verified handshake. It carries no lease and
// opens no GameStream port.
const handshakeBudget = 20 * time.Second

// readyBudget bounds the peer-readiness exchange after authorization.
const readyBudget = 10 * time.Second

// endpointWatchInterval is how often Serve re-checks that the QUIC peer is still
// the agreed tuple, on top of the socket-level filter.
const endpointWatchInterval = 200 * time.Millisecond

// relayConnCap caps concurrent TCP relays per end.
const relayConnCap = 12

// quicKeyLen is the length of a QUIC stateless-reset key.
const quicKeyLen = 32

// engine is the reviewed transport implementation of session.Engine.
type engine struct {
	mu          sync.Mutex
	policy      session.Policy
	id          *identity
	pinned      *pinnedPacketConn
	transport   *quic.Transport
	conn        *quic.Conn
	group       *groupSockets
	exporter    [ExporterLen]byte
	exported    bool
	ready       bool
	closed      bool
	closedDone  chan struct{}
	ops         sync.WaitGroup
	startCancel context.CancelFunc

	// clientPins is the per-selector local UDP source pin of the client role.
	clientPins clientPins
	// groupBase is the six-port base. Zero means the production base (PortHTTP).
	// Only in-package tests set it; no IPC field, flag or peer input reaches it.
	groupBase uint16
	// runCtx is created in Ready and cancelled by Close, by Serve on a terminal
	// error, and by the endpoint watcher.
	runCtx context.Context
	cancel context.CancelCauseFunc
	// errCh carries the first terminal result of the relay workers. It is
	// receive-only: only the relay workers send on it.
	errCh <-chan error
	wg    sync.WaitGroup
}

// Preflight derives the identity from the immutable policy. It opens no socket,
// dials nothing and sends nothing.
func (e *engine) Preflight(policy session.Policy) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrClosed
	}
	if e.id != nil {
		return ErrOrder
	}
	if policy.Gate == nil {
		// A policy without a gate could never be authorized; refuse now rather
		// than build a channel that can never be used.
		return ErrConfig
	}
	id, err := newIdentity(policy)
	if err != nil {
		return err
	}
	e.policy = policy
	e.id = id
	return nil
}

// Start performs the verified handshake and returns only when the peer is
// authenticated on the pinned key, TLS 1.3 and ALPN completed without 0-RTT or
// resumption, and the connection sits on the exact agreed IPv4 tuple.
//
// It binds this end's transport tuple only; it never opens a GameStream port.
func (e *engine) Start() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return ErrClosed
	}
	if e.id == nil {
		e.mu.Unlock()
		return ErrOrder
	}
	if e.conn != nil || e.pinned != nil {
		e.mu.Unlock()
		return ErrOrder
	}
	cfg := e.policy.Config
	id := e.id
	ctx, cancel := context.WithTimeout(context.Background(), handshakeBudget)
	e.startCancel = cancel
	e.ops.Add(1)
	e.mu.Unlock()
	defer e.ops.Done()
	defer cancel()

	// The transport socket is exclusive too, for the same reason as the group.
	lc := &net.ListenConfig{Control: listenControl()}
	pc, err := lc.ListenPacket(ctx, "udp4", cfg.LocalAddr.String())
	if err != nil {
		return ErrSocket
	}
	udp, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return ErrSocket
	}

	// The filter is armed with the agreed peer before any read can happen, so
	// there is no window in which an unfiltered reply is possible.
	pinned := newPinnedPacketConn(udp, cfg.PeerAddr)
	transport := &quic.Transport{Conn: pinned}
	if len(id.reset) == quicKeyLen {
		var key quic.StatelessResetKey
		copy(key[:], id.reset)
		transport.StatelessResetKey = &key
	}
	quicConf := &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       60 * time.Second,
		MaxIncomingStreams:   2 * relayConnCap,
		// Exactly one peer-initiated unidirectional stream is allowed: the
		// one-shot readiness report. Relay traffic uses bidirectional streams
		// only, so the two can never be confused, and a peer that opens a third
		// uni stream is refused by the transport limit.
		MaxIncomingUniStreams: 1,
		EnableDatagrams:       true,
		Allow0RTT:             false,
	}
	release := func() { releaseTransport(transport, pinned) }

	// Publish the sockets before blocking, so Close can always release them even
	// while a handshake is in flight. A Close that lands between the check and
	// the publish is handled by re-checking under the same lock.
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		release()
		return ErrClosed
	}
	e.pinned = pinned
	e.transport = transport
	e.mu.Unlock()

	conn, hsErr := e.handshake(ctx, cfg, id, transport, pinned, quicConf)
	if hsErr != nil {
		release()
		e.mu.Lock()
		if e.pinned == pinned {
			e.pinned = nil
		}
		if e.transport == transport {
			e.transport = nil
		}
		e.mu.Unlock()
		return hsErr
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		_ = conn.CloseWithError(0, "")
		release()
		return ErrClosed
	}
	e.conn = conn
	e.mu.Unlock()
	return nil
}

// releaseTransport closes in the documented order: established connections are
// the caller's, then the transport, then the caller-owned UDP socket, which
// Transport.Close does not necessarily close.
func releaseTransport(t *quic.Transport, p *pinnedPacketConn) {
	if t != nil {
		_ = t.Close()
	}
	if p != nil {
		_ = p.Close()
	}
}

// handshake runs Dial or Listen/Accept, then enforces every connection property
// the activation depends on.
func (e *engine) handshake(ctx context.Context, cfg session.Config, id *identity, transport *quic.Transport, pinned *pinnedPacketConn, quicConf *quic.Config) (*quic.Conn, error) {
	var conn *quic.Conn
	if cfg.Role == session.RoleHost {
		ln, err := transport.Listen(id.serverConfig(), quicConf)
		if err != nil {
			return nil, ErrHandshake
		}
		// Transport.Listen documents that closing the listener leaves already
		// established connections unaffected, so one Accept plus an immediate
		// close is exactly the "single connection, no more" rule. The
		// package-level quic.Listen has different close semantics and is not used.
		conn, err = ln.Accept(ctx)
		_ = ln.Close()
		if err != nil {
			return nil, ErrHandshake
		}
	} else {
		var err error
		conn, err = transport.Dial(ctx, addrPort(cfg.PeerAddr), id.clientConfig(), quicConf)
		if err != nil {
			return nil, ErrHandshake
		}
	}

	if !sameUDPAddr(conn.LocalAddr(), cfg.LocalAddr) || !sameUDPAddr(conn.RemoteAddr(), cfg.PeerAddr) {
		_ = conn.CloseWithError(0, "")
		return nil, ErrEndpoint
	}
	if want, ok := pinned.expected(); !ok || want != cfg.PeerAddr {
		_ = conn.CloseWithError(0, "")
		return nil, ErrEndpoint
	}

	state := conn.ConnectionState()
	if !state.TLS.HandshakeComplete || state.TLS.Version != tls.VersionTLS13 || state.TLS.NegotiatedProtocol != ALPN || state.Used0RTT {
		_ = conn.CloseWithError(0, "")
		return nil, ErrHandshake
	}
	if state.TLS.DidResume {
		_ = conn.CloseWithError(0, "")
		return nil, ErrHandshake
	}
	// The pin hook runs before QUIC marks the handshake complete, so on the
	// established connection the old predicate is re-asserted here, where
	// HandshakeComplete is now checked explicitly and the same pinned-key
	// equality is required.
	if err := id.verifyPin(state.TLS); err != nil {
		_ = conn.CloseWithError(0, "")
		return nil, ErrHandshake
	}
	if !state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote {
		_ = conn.CloseWithError(0, "")
		return nil, ErrDatagrams
	}
	return conn, nil
}

// Exporter returns the TLS exporter of the one connection, bound to the session
// id as context. It is valid only after Start returned nil.
func (e *engine) Exporter() ([ExporterLen]byte, error) {
	e.mu.Lock()
	conn := e.conn
	closed := e.closed
	sessionID := e.policy.Config.SessionID
	e.mu.Unlock()
	if closed {
		return [ExporterLen]byte{}, ErrClosed
	}
	if conn == nil {
		return [ExporterLen]byte{}, ErrOrder
	}
	return e.deriveExporter(conn, sessionID)
}

// deriveExporter computes and caches the exporter digest for the connection.
func (e *engine) deriveExporter(conn *quic.Conn, sessionID string) ([ExporterLen]byte, error) {
	// ConnectionState returns a value and ExportKeyingMaterial has a pointer
	// receiver, so it must be called on an addressable local.
	tlsState := conn.ConnectionState().TLS
	contextBytes := ExporterContext(sessionID)
	material, err := tlsState.ExportKeyingMaterial(ExporterLabel, contextBytes[:], ExporterLen)
	if err != nil || len(material) != ExporterLen {
		return [ExporterLen]byte{}, ErrHandshake
	}
	var out [ExporterLen]byte
	copy(out[:], material)

	e.mu.Lock()
	e.exporter = out
	e.exported = true
	e.mu.Unlock()
	return out, nil
}

// Ready is called only after `authorize`, i.e. after both ends recorded activation
// on the same exporter. It
//
//  1. refuses to run at all unless the independent local gate is live;
//  2. binds (client) or dials (host) the fixed six-port group, rolling the whole
//     group back on any conflict;
//  3. exchanges a gate-gated readiness frame with the peer over the existing
//     authenticated connection, and returns only when *both* ends reported their
//     own worker ready.
//
// Step 3 is what stops this end from advertising readiness to its supervisor
// while the peer's data plane cannot yet forward, which would let a client-side
// map report "ready" and then be reset before authorization is observed.
func (e *engine) Ready() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return ErrClosed
	}
	if e.conn == nil || e.id == nil {
		e.mu.Unlock()
		return ErrOrder
	}
	if e.group != nil || e.ready {
		e.mu.Unlock()
		return ErrOrder
	}
	gate := e.policy.Gate
	cfg := e.policy.Config
	conn := e.conn
	exporter, exported := e.exporter, e.exported
	e.ops.Add(1)
	e.mu.Unlock()
	defer e.ops.Done()

	if gate == nil || !gate.Active() {
		return ErrNotAuthorized
	}
	if !exported {
		// The IPC runner always calls Exporter before Ready; deriving here keeps
		// the engine correct for any other caller without weakening the check.
		derived, err := e.deriveExporter(conn, cfg.SessionID)
		if err != nil {
			return err
		}
		exporter = derived
	}

	g := group{base: e.groupBaseOrDefault()}
	sockets, err := bindGroup(context.Background(), g, cfg.Role)
	if err != nil {
		return err
	}

	// The workers start before the readiness exchange so the frame means "my
	// workers are running". Nothing can reach the peer yet: no local endpoint is
	// advertised to Moonlight/Foundation until Ready returns to the IPC runner.
	runCtx, runCancel := context.WithCancelCause(context.Background())
	errCh := e.startPipelines(runCtx, conn, sockets, gate, cfg)

	if err := e.exchangeReady(conn, cfg, exporter, gate); err != nil {
		runCancel(err)
		// Close the group first so blocking Accept/Read calls unwind, then wait a
		// bounded moment for the workers to finish.
		_ = sockets.Close()
		e.awaitWorkers()
		return err
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		runCancel(ErrClosed)
		_ = sockets.Close()
		e.awaitWorkers()
		return ErrClosed
	}
	e.group = sockets
	e.ready = true
	e.runCtx = runCtx
	e.cancel = runCancel
	e.errCh = errCh
	e.mu.Unlock()
	return nil
}

// readyMagic frames a readiness report. It is only ever written on the existing
// mutual-TLS connection, after authorization, and it echoes the exporter so a
// report from a different connection cannot be replayed.
var readyMagic = [7]byte{'K', 'R', 'D', 'Y', 'v', '1', 0}

// readyFrameLen is magic + role byte + 32-byte exporter digest.
const readyFrameLen = len(readyMagic) + 1 + ExporterLen

// exchangeReady proves both ends are on the same authenticated connection and
// have both reached the point of being able to forward.
//
// Both ends open a one-shot *unidirectional* stream and write their report, then
// both accept the peer's unidirectional stream and read it. Writes and reads use
// different stream types, so two ends starting at the same time can never
// deadlock and neither has to know who "goes first". Each report is 40 bytes, far
// below any flow-control window. A bidirectional stream is deliberately not used:
// relay traffic owns those, and a readiness report must never be mistakeable for
// a relay header.
func (e *engine) exchangeReady(conn *quic.Conn, cfg session.Config, exporter [ExporterLen]byte, gate *session.Gate) error {
	if !gate.Active() {
		return ErrNotAuthorized
	}
	ctx, cancel := context.WithTimeout(context.Background(), readyBudget)
	defer cancel()

	send, err := conn.OpenUniStreamSync(ctx)
	if err != nil {
		return ErrPeerReady
	}
	if !gate.Active() {
		send.CancelWrite(1)
		return ErrNotAuthorized
	}
	_ = send.SetWriteDeadline(time.Now().Add(readyBudget))
	if _, err := send.Write(readyFrame(cfg.Role, exporter)); err != nil {
		send.CancelWrite(1)
		return ErrPeerReady
	}
	// FIN the report so the peer's Read returns promptly.
	if err := send.Close(); err != nil {
		return ErrPeerReady
	}

	recv, err := conn.AcceptUniStream(ctx)
	if err != nil {
		return ErrPeerReady
	}
	peer := make([]byte, readyFrameLen)
	_ = recv.SetReadDeadline(time.Now().Add(readyBudget))
	if _, err := readFull(recv, peer); err != nil {
		recv.CancelRead(1)
		return ErrPeerReady
	}
	if !gate.Active() {
		return ErrNotAuthorized
	}
	return verifyReadyFrame(peer, cfg.Role, exporter)
}

func readyFrame(role session.Role, exporter [ExporterLen]byte) []byte {
	out := make([]byte, 0, readyFrameLen)
	out = append(out, readyMagic[:]...)
	out = append(out, roleByte(role))
	out = append(out, exporter[:]...)
	return out
}

func roleByte(role session.Role) byte {
	if role == session.RoleHost {
		return 2
	}
	return 1
}

// verifyReadyFrame requires the peer's report to be the mirror image of ours:
// same version, the opposite role, and the same exporter digest we computed. A
// different digest means the two ends are not on the same connection, which is
// exactly the condition the activation binding is supposed to exclude.
func verifyReadyFrame(frame []byte, role session.Role, exporter [ExporterLen]byte) error {
	if len(frame) != readyFrameLen {
		return ErrPeerReady
	}
	for i := range readyMagic {
		if frame[i] != readyMagic[i] {
			return ErrPeerReady
		}
	}
	want := byte(1)
	if role == session.RoleClient {
		want = 2
	}
	if frame[len(readyMagic)] != want {
		return ErrPeerReady
	}
	digest := frame[len(readyMagic)+1:]
	for i := 0; i < ExporterLen; i++ {
		if digest[i] != exporter[i] {
			return ErrPeerReady
		}
	}
	return nil
}

// readFull fills b or reports the first error. It is generic over the QUIC
// bidirectional and unidirectional receive sides.
//
// A QUIC ReceiveStream returns data and io.EOF in the same Read when the FIN
// arrives with the final bytes, so like io.ReadFull this reports success once
// the buffer is full, even if that last Read also carried the EOF.
func readFull(r interface{ Read([]byte) (int, error) }, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := r.Read(b[n:])
		n += m
		if err != nil {
			if errors.Is(err, io.EOF) && n == len(b) {
				return n, nil
			}
			return n, err
		}
		if m == 0 {
			return n, ErrEnvelope
		}
	}
	return n, nil
}

// compile-time proof that both QUIC receive sides satisfy readFull.
var (
	_ = func(s *quic.ReceiveStream) { _, _ = readFull(s, nil) }
	_ = func(s *quic.Stream) { _, _ = readFull(s, nil) }
)
