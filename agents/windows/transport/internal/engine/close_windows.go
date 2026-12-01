//go:build windows && kanade_transport

package engine

import (
	"sync"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// Close tears down the run. It is idempotent and order tolerant: it may be called
// before Preflight, between Preflight and Start, while a handshake is running or
// during Serve, and always releases every socket it created.
//
// Nothing is re-attached afterwards: the pointers are cleared under the lock
// before any Close call, so a late Start cannot resurrect a closed engine.
func (e *engine) Close() error {
	e.mu.Lock()
	if e.closed {
		done := e.closedDone
		e.mu.Unlock()
		<-done
		return nil
	}
	if e.closedDone == nil {
		e.closedDone = make(chan struct{})
	}
	defer close(e.closedDone)
	e.closed = true
	conn := e.conn
	transport := e.transport
	pinned := e.pinned
	group := e.group
	cancel := e.cancel
	startCancel := e.startCancel
	e.conn = nil
	e.transport = nil
	e.pinned = nil
	e.group = nil
	e.cancel = nil
	e.startCancel = nil
	e.errCh = nil
	e.runCtx = nil
	e.mu.Unlock()

	if startCancel != nil {
		startCancel()
	}
	if cancel != nil {
		cancel(ErrClosed)
	}
	if conn != nil {
		// 0x00 is this application's "clean local shutdown" code; the peer must
		// treat it as end-of-run, not as a retryable error.
		_ = conn.CloseWithError(0, "")
	}
	if transport != nil {
		_ = transport.Close()
	}
	if pinned != nil {
		_ = pinned.Close()
	}
	if group != nil {
		_ = group.Close()
	}

	// Closing the connection and group wakes network I/O. First join the
	// operations that can start workers, then join the workers themselves.
	e.ops.Wait()
	e.awaitWorkers()

	// Best-effort hygiene: drop the derived private key material.
	e.mu.Lock()
	id := e.id
	e.id = nil
	e.policy = session.Policy{}
	clear(e.exporter[:])
	e.mu.Unlock()
	if id != nil {
		for i := range id.priv {
			id.priv[i] = 0
		}
	}
	return nil
}

// awaitWorkers requires the caller to have stopped new root workers.
func (e *engine) awaitWorkers() {
	e.wg.Wait()
}

// workers exposes the wait group to package tests.
func (e *engine) workers() *sync.WaitGroup { return &e.wg }
