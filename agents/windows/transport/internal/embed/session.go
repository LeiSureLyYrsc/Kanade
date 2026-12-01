// Package embed owns the in-process control link. None of its queues contain
// caller memory; the link has no OS handles or external control endpoints.
package embed

import (
	"io"
	"sync"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/app"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/ipc"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

const (
	MaxFrame  = ipc.MaxFrameBytes
	queueSize = 8
	Terminal  = -1
	Invalid   = -2
	Full      = -3
)

type Manager struct {
	mu      sync.Mutex
	factory session.EngineFactory
	clock   session.Clock
	last    uint64
	active  *run
}

type run struct {
	id     uint64
	input  chan []byte
	output [][]byte // guarded by Manager.mu
	stop   chan struct{}
	done   chan struct{}
}

func New(factory session.EngineFactory, clock session.Clock) *Manager {
	return &Manager{factory: factory, clock: clock}
}

func (m *Manager) Open() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.factory == nil || m.active != nil || m.last == ^uint64(0) {
		return 0
	}
	engine, err := m.factory()
	if err != nil || engine == nil {
		return 0
	}
	m.last++
	r := &run{id: m.last, input: make(chan []byte, queueSize), stop: make(chan struct{}), done: make(chan struct{})}
	m.active = r
	go m.drive(r, engine)
	return r.id
}

func (m *Manager) drive(r *run, engine session.Engine) {
	runner := app.NewEmbeddedRunner(m.clock, engine, r.stop, func(quit <-chan struct{}) ([]byte, error) {
		select {
		case <-r.stop:
			return nil, io.EOF
		case <-quit:
			return nil, io.EOF
		case p := <-r.input:
			return p, nil
		}
	}, func(p []byte) error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if !r.live() || len(p) > MaxFrame || len(r.output) == queueSize {
			return io.ErrClosedPipe
		}
		r.output = append(r.output, p)
		return nil
	})
	runner.Run()
	m.mu.Lock()
	r.output = nil
	for len(r.input) != 0 {
		clear(<-r.input)
	}
	close(r.done)
	m.mu.Unlock()
}

// live is called under Manager.mu, as are all state transitions.
func (r *run) live() bool {
	select {
	case <-r.stop:
		return false
	case <-r.done:
		return false
	default:
		return true
	}
}

func (m *Manager) Send(h uint64, payload []byte) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.active
	if r == nil || r.id != h || !r.live() {
		return Terminal
	}
	if len(payload) == 0 || len(payload) > MaxFrame {
		return Invalid
	}
	if len(r.input) == cap(r.input) {
		return Full
	}
	r.input <- append([]byte(nil), payload...)
	return 0
}

func (m *Manager) Poll(h uint64, out []byte) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.active
	if r == nil || r.id != h || !r.live() {
		return Terminal
	}
	if len(r.output) == 0 {
		return 0
	}
	p := r.output[0]
	if len(out) < len(p) {
		return Invalid
	}
	n := copy(out, p)
	r.output[0] = nil
	r.output = r.output[1:]
	return n
}

func (m *Manager) Close(h uint64) {
	m.mu.Lock()
	r := m.active
	if r == nil || r.id != h {
		m.mu.Unlock()
		return
	}
	select {
	case <-r.stop:
	default:
		close(r.stop)
	}
	m.mu.Unlock()
	<-r.done
	m.mu.Lock()
	if m.active == r {
		m.active = nil
	}
	m.mu.Unlock()
}
