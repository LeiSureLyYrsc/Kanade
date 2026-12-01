//go:build windows && kanade_transport

package engine

import (
	"context"
	"net"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// stream prefix that opens a relay stream. It names the port family and the
// selector only; it can never carry an address.
var streamOpenMagic = [6]byte{'K', 'S', 'T', 'R', 1, 0}

// startPipelines starts every relay worker of this role and returns the channel
// on which the first terminal result will arrive.
//
// It is called from Ready *before* the readiness frame is exchanged, so the frame
// means "my workers are running", not "I am about to start them". Serving still
// cannot send a GameStream byte to the peer until the peer's readiness frame has
// been verified, because no local endpoint is advertised before Ready returns.
func (e *engine) startPipelines(ctx context.Context, conn *quic.Conn, group *groupSockets, gate *session.Gate, cfg session.Config) <-chan error {
	if cfg.Role == session.RoleClient {
		return e.startClientPipelines(ctx, conn, group, gate)
	}
	return e.startHostPipelines(ctx, conn, group, gate)
}

// startClientPipelines accepts local Moonlight connections on the three TCP ports
// and carries them to the peer, and forwards the three local UDP sockets.
func (e *engine) startClientPipelines(ctx context.Context, conn *quic.Conn, group *groupSockets, gate *session.Gate) <-chan error {
	// Three accept loops + three UDP readers + one datagram receiver + margin.
	errCh := make(chan error, 8)

	for sel := uint8(0); sel < 3; sel++ {
		ln, ok := group.ListenTCP(sel)
		if !ok {
			errCh <- ErrSocket
			return errCh
		}
		e.wg.Add(1)
		go func(sel uint8, ln net.Listener) {
			defer e.wg.Done()
			errCh <- e.acceptLoop(ctx, conn, ln, sel, gate)
		}(sel, ln)

		pc, ok := group.UDPConn(sel)
		if !ok {
			errCh <- ErrSocket
			return errCh
		}
		e.wg.Add(1)
		go func(sel uint8, pc *net.UDPConn) {
			defer e.wg.Done()
			errCh <- e.localUDPToPeer(ctx, conn, pc, sel, gate)
		}(sel, pc)
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		errCh <- e.receivePeerUDP(ctx, conn, group, [3]*net.UDPConn{}, gate)
	}()
	return errCh
}

// startHostPipelines dials the fixed local Foundation endpoints per stream and
// attaches the three connected UDP sockets to the peer's datagrams.
func (e *engine) startHostPipelines(ctx context.Context, conn *quic.Conn, group *groupSockets, gate *session.Gate) <-chan error {
	errCh := make(chan error, 4)

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		errCh <- e.acceptPeerStreams(ctx, conn, group, gate)
	}()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		errCh <- e.localUDPToPeerGroup(ctx, conn, group, gate)
	}()
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		errCh <- e.receivePeerUDP(ctx, conn, group, group.connectedUDP(), gate)
	}()
	return errCh
}

// Serve waits for the run to end. The relay workers themselves were started by
// Ready; Serve is the blocking "keep running until told otherwise" half of the
// Engine contract, which is why it can return here without starting anything.
func (e *engine) Serve() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return ErrClosed
	}
	if !e.ready || e.group == nil || e.conn == nil || e.runCtx == nil || e.cancel == nil {
		e.mu.Unlock()
		return ErrOrder
	}
	conn := e.conn
	gate := e.policy.Gate
	cfg := e.policy.Config
	ctx := e.runCtx
	errCh := e.errCh
	e.ops.Add(1)
	e.mu.Unlock()
	defer e.ops.Done()

	if gate == nil || !gate.Active() {
		return ErrNotAuthorized
	}
	if errCh == nil {
		return ErrOrder
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.watchEndpoint(ctx, conn, cfg)
	}()

	return e.waitServe(ctx, conn, gate, errCh)
}

// waitServe blocks until the run ends for a definite reason.
func (e *engine) waitServe(ctx context.Context, conn *quic.Conn, gate *session.Gate, errCh <-chan error) error {
	ticker := time.NewTicker(endpointWatchInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case err := <-errCh:
			if err == nil {
				// A pipeline returning cleanly still ends the run: nothing is left
				// to relay, so the mapping must not look active.
				e.terminate(ErrClosed)
				return ErrClosed
			}
			e.terminate(err)
			return err
		case <-conn.Context().Done():
			return ErrClosed
		case <-ticker.C:
			if gate == nil || !gate.Active() {
				e.terminate(ErrNotAuthorized)
				return ErrNotAuthorized
			}
		}
	}
}

// terminate cancels the run once, so every worker stops together.
func (e *engine) terminate(cause error) {
	e.mu.Lock()
	cancel := e.cancel
	e.mu.Unlock()
	if cancel != nil {
		cancel(cause)
	}
}

// acceptLoop accepts one local TCP connection at a time and carries it.
func (e *engine) acceptLoop(ctx context.Context, conn *quic.Conn, ln net.Listener, sel uint8, gate *session.Gate) error {
	sem := make(chan struct{}, relayConnCap)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			return ErrSocket
		}
		select {
		case sem <- struct{}{}:
		default:
			// Over the per-end cap: refuse rather than queue unbounded work.
			_ = c.Close()
			continue
		}
		e.wg.Add(1)
		go func(c net.Conn) {
			defer e.wg.Done()
			defer func() { <-sem }()
			e.relayLocalToPeer(ctx, conn, c, sel, gate)
		}(c)
	}
}

// relayLocalToPeer opens one QUIC stream, sends the selector prefix, then copies
// both directions with half-close semantics.
func (e *engine) relayLocalToPeer(ctx context.Context, conn *quic.Conn, local net.Conn, sel uint8, gate *session.Gate) {
	defer func() { _ = local.Close() }()
	if !gate.Active() {
		return
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return
	}
	prefix := streamOpenMagic
	prefix[5] = sel
	_ = stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := stream.Write(prefix[:]); err != nil {
		_ = stream.Close()
		return
	}
	_ = stream.SetWriteDeadline(time.Time{})

	e.pumpTCP(ctx, local, stream, gate)
}

// pumpTCP copies until both directions finish. A local EOF becomes a stream Close
// (FIN) rather than a reset, so the peer sees a half-close and can still write
// back; a peer EOF becomes a TCP CloseWrite on the local socket.
func (e *engine) pumpTCP(ctx context.Context, local net.Conn, stream *quic.Stream, gate *session.Gate) {
	// Closing QUIC does not wake a TCP read on an idle local application.
	wakeDone := make(chan struct{})
	stopWake := context.AfterFunc(ctx, func() {
		_ = local.Close()
		stream.CancelRead(1)
		stream.CancelWrite(1)
		close(wakeDone)
	})
	defer func() {
		if !stopWake() {
			<-wakeDone
		}
	}()
	var wg sync.WaitGroup
	wg.Add(2)

	// local -> stream
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			if ctx.Err() != nil || !gate.Active() {
				stream.CancelWrite(1)
				return
			}
			n, err := local.Read(buf)
			if n > 0 {
				if !gate.Active() {
					stream.CancelWrite(1)
					return
				}
				_ = stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, werr := stream.Write(buf[:n]); werr != nil {
					stream.CancelWrite(1)
					return
				}
			}
			if err != nil {
				// FIN, not reset: the reverse direction stays usable.
				_ = stream.Close()
				return
			}
		}
	}()

	// stream -> local
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			if ctx.Err() != nil || !gate.Active() {
				stream.CancelRead(1)
				return
			}
			n, err := stream.Read(buf)
			if n > 0 {
				if !gate.Active() {
					stream.CancelRead(1)
					return
				}
				_ = local.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, werr := local.Write(buf[:n]); werr != nil {
					stream.CancelRead(1)
					return
				}
			}
			if err != nil {
				if cw, ok := local.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				return
			}
		}
	}()

	wg.Wait()
	_ = stream.Close()
}

// acceptPeerStreams handles the host side of the relay: read the selector, dial
// the fixed loopback target, then pump.
func (e *engine) acceptPeerStreams(ctx context.Context, conn *quic.Conn, group *groupSockets, gate *session.Gate) error {
	for {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if !gate.Active() {
			return ErrNotAuthorized
		}
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			return ErrClosed
		}
		e.wg.Add(1)
		go func(stream *quic.Stream) {
			defer e.wg.Done()
			e.hostStream(ctx, stream, group, gate)
		}(stream)
	}
}

func (e *engine) hostStream(ctx context.Context, stream *quic.Stream, group *groupSockets, gate *session.Gate) {
	defer func() { _ = stream.Close() }()
	_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
	prefix := make([]byte, len(streamOpenMagic))
	if _, err := readFull(stream, prefix); err != nil {
		stream.CancelRead(1)
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	for i := 0; i < len(streamOpenMagic)-1; i++ {
		if prefix[i] != streamOpenMagic[i] {
			stream.CancelRead(1)
			return
		}
	}
	sel := prefix[len(streamOpenMagic)-1]
	if sel >= 3 {
		stream.CancelRead(1)
		return
	}
	if !gate.Active() {
		stream.CancelRead(1)
		return
	}
	local, err := group.DialTCP(ctx, sel)
	if err != nil {
		stream.CancelRead(1)
		return
	}
	defer func() { _ = local.Close() }()

	e.pumpTCP(ctx, local, stream, gate)
}
