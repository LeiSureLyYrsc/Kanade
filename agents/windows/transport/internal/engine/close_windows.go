//go:build windows && kanade_transport

package engine

import (
	"sync"
	"time"
)

// closeGrace bounds how long Close and a failed Ready wait for relay goroutines.
const closeGrace = 3 * time.Second

// Close tears down the run. It is idempotent and order tolerant: it may be called
// before Preflight, between Preflight and Start, while a handshake is running or
// during Serve, and always releases every socket it created.
//
// Nothing is re-attached afterwards: the pointers are cleared under the lock
// before any Close call, so a late Start cannot resurrect a closed engine.
func (e *engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	conn := e.conn
	transport := e.transport
	pinned := e.pinned
	group := e.group
	cancel := e.cancel
	e.conn = nil
	e.transport = nil
	e.pinned = nil
	e.group = nil
	e.cancel = nil
	e.errCh = nil
	e.runCtx = nil
	e.mu.Unlock()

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

	// Wait for the workers, but never block process exit indefinitely.
	e.awaitWorkers()

	// Best-effort hygiene: drop the derived private key material.
	e.mu.Lock()
	id := e.id
	e.mu.Unlock()
	if id != nil {
		for i := range id.priv {
			id.priv[i] = 0
		}
	}
	return nil
}

// awaitWorkers waits for relay goroutines to stop, but never indefinitely.
func (e *engine) awaitWorkers() {
	done := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(closeGrace):
	}
}

// workers exposes the wait group to package tests.
func (e *engine) workers() *sync.WaitGroup { return &e.wg }
