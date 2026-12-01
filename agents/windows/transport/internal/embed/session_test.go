package embed

import (
	"bytes"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/protocol"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

type testEngine struct {
	preflight func() error
	start     func() error
	closed    chan struct{}
	served    chan struct{}
	joined    chan struct{}
}

func (e *testEngine) Preflight(session.Policy) error { return e.preflight() }
func (e *testEngine) Start() error                   { return e.start() }
func (e *testEngine) Exporter() ([32]byte, error)    { return [32]byte{1}, nil }
func (e *testEngine) Ready() error                   { return nil }
func (e *testEngine) Serve() error {
	close(e.served)
	<-e.closed
	close(e.joined)
	return nil
}
func (e *testEngine) Close() error { close(e.closed); return nil }

func newTestEngine() *testEngine {
	ok := func() error { return nil }
	return &testEngine{ok, ok, make(chan struct{}), make(chan struct{}), make(chan struct{})}
}

const sid = "12345678-0000-4000-8000-000000000001"
const rid = "12345678-0000-4000-8000-000000000002"

func startPayload(t *testing.T) []byte {
	t.Helper()
	p, err := protocol.Encode(&protocol.Msg{
		Type: protocol.TypeStart, Version: 1, SessionID: sid, RunID: rid, Role: protocol.RoleHost,
		LocalAddr: netip.MustParseAddrPort("127.0.0.1:51001"), PeerAddr: netip.MustParseAddrPort("127.0.0.1:51002"),
		LocalSeed: [32]byte{1}, PeerKey: [32]byte{2},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func await(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out")
	}
}

func poll(t *testing.T, m *Manager, h uint64, out []byte) int {
	t.Helper()
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		if n := m.Poll(h, out); n != 0 {
			return n
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("poll timed out")
	return 0
}

func TestABIStageOrderExpiryAndRestart(t *testing.T) {
	clock := &session.ManualClock{}
	var e *testEngine
	m := New(func() (session.Engine, error) { e = newTestEngine(); return e, nil }, clock)
	h := m.Open()
	if h == 0 || m.Open() != 0 || m.Poll(h, nil) != 0 {
		t.Fatal("open semantics")
	}
	if m.Send(h, nil) != Invalid || m.Send(h, make([]byte, MaxFrame+1)) != Invalid {
		t.Fatal("size validation")
	}
	p := startPayload(t)
	if m.Send(h, p) != 0 {
		t.Fatal("start")
	}
	clear(p) // the borrowed send buffer may be immediately reused
	if poll(t, m, h, nil) != Invalid {
		t.Fatal("short output must leave event queued")
	}
	var out [MaxFrame]byte
	get := func(kind string) {
		t.Helper()
		n := poll(t, m, h, out[:])
		if n <= 0 {
			t.Fatalf("missing event %s", kind)
		}
		msg, err := protocol.Parse(out[:n])
		if err != nil || msg.Type != kind || msg.SessionID != sid || msg.RunID != rid {
			t.Fatalf("invalid %s event", kind)
		}
	}
	get(protocol.TypePrepared)
	get(protocol.TypeChannel)
	grant, err := protocol.Encode(&protocol.Msg{Type: protocol.TypeAuthorize, Version: 1, SessionID: sid, RunID: rid, DeadlineMillis: 500})
	if err != nil || m.Send(h, grant) != 0 {
		t.Fatal("authorize")
	}
	get(protocol.TypeReady)
	await(t, e.served)
	clock.Advance(501)
	if poll(t, m, h, out[:]) != Terminal {
		t.Fatal("expiry must be terminal after ready")
	}
	await(t, e.joined)
	if m.Open() != 0 {
		t.Fatal("terminal handle still owned until close")
	}
	m.Close(h)
	m.Close(h)
	other := m.Open()
	if other == 0 || other == h {
		t.Fatal("restart used stale handle")
	}
	m.Close(h)
	if m.Poll(other, out[:]) != 0 || m.Send(h, grant) != Terminal {
		t.Fatal("stale operation affected new handle")
	}
	m.Close(other)
}

func TestCloseDuringHandshakeJoinsAndDrains(t *testing.T) {
	e := newTestEngine()
	entered, left := make(chan struct{}), make(chan struct{})
	e.start = func() error {
		close(entered)
		<-e.closed
		close(left)
		return errors.New("stopped")
	}
	m := New(func() (session.Engine, error) { return e, nil }, &session.ManualClock{})
	h := m.Open()
	if m.Send(h, startPayload(t)) != 0 {
		t.Fatal("start")
	}
	await(t, entered)
	var both sync.WaitGroup
	both.Add(2)
	for i := 0; i < 2; i++ {
		go func() { defer both.Done(); m.Close(h) }()
	}
	done := make(chan struct{})
	go func() { both.Wait(); close(done) }()
	await(t, done)
	select {
	case <-left:
	default:
		t.Fatal("close returned before handshake worker")
	}
	if m.Poll(h, make([]byte, MaxFrame)) != Terminal {
		t.Fatal("stale poll")
	}
}

func TestBoundedInputAndTerminalSchemaError(t *testing.T) {
	e := newTestEngine()
	entered, unblock := make(chan struct{}), make(chan struct{})
	e.preflight = func() error { close(entered); <-unblock; return nil }
	m := New(func() (session.Engine, error) { return e, nil }, &session.ManualClock{})
	h := m.Open()
	if m.Send(h, startPayload(t)) != 0 {
		t.Fatal("start")
	}
	await(t, entered)
	defer m.Close(h)
	var once sync.Once
	release := func() { once.Do(func() { close(unblock) }) }
	defer release()
	p := bytes.Repeat([]byte{' '}, MaxFrame)
	for i := 0; i < queueSize; i++ {
		if m.Send(h, p) != 0 {
			t.Fatal("send before queue is full")
		}
	}
	// The parser can hold a terminal error outside the queue; it never parses
	// further messages, so after at most one more send the queue is full.
	full := false
	for i := 0; i < 2; i++ {
		n := m.Send(h, p)
		if n == Full {
			full = true
			break
		}
		if n != 0 {
			t.Fatalf("unexpected send status: %d", n)
		}
	}
	if !full {
		t.Fatal("queue did not bound input")
	}
	release()
	var out [MaxFrame]byte
	for {
		n := poll(t, m, h, out[:])
		if n == Terminal {
			break
		}
		if n < 0 {
			t.Fatalf("unexpected poll status: %d", n)
		}
	}
}
