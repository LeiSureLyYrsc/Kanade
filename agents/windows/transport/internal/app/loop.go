package app

import (
	"io"
	"sync"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/ipc"
)

// Link is the parent connection the Controller writes to. The read side is
// driven separately by the Runner over its own io.Reader, so the write path
// only needs Write and Close. ipc.Conn satisfies it; tests use an in-memory
// double.
type Link interface {
	io.Writer
	io.Closer
}

// ParentExitSignal closes when the parent process is gone. It is the last line of
// defence against an orphaned sidecar relaying without a supervisor.
type ParentExitSignal <-chan struct{}

// Controller owns the single writer to the pipe. Exactly one frame may be in
// flight: the mutex is what keeps two writers from interleaving a header and a
// payload on a byte-mode pipe.
type Controller struct {
	mu     sync.Mutex
	link   Link
	closed bool
}

// NewController wraps a link.
func NewController(link Link) *Controller { return &Controller{link: link} }

// Send writes one framed message. It never retries: a partial write means the
// pipe is broken and the process must exit.
func (c *Controller) Send(payload []byte) error {
	frame, err := ipc.EncodeFrame(payload)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrLinkClosed
	}
	if _, err := c.link.Write(frame); err != nil {
		c.closed = true
		return err
	}
	return nil
}

// Close marks the link unusable and closes it. Idempotent.
func (c *Controller) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.link.Close()
}
