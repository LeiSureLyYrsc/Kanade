package app

import (
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/ipc"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/protocol"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

const (
	testSession = "3f1a0f5e-0c1b-4f2e-9a77-0d1e2c3b4a59"
	testRun     = "8c9d0b1a-2e3f-4a5b-8c9d-0e1f2a3b4c5d"
)

// fakeEngine models a transport library. Every blocking call selects on `closed`
// as well as its own block, so Close reliably unblocks an in-flight operation,
// which is the same property a real engine must have.
type fakeEngine struct {
	mu sync.Mutex

	preflightCalls int
	startCalls     int
	readyCalls     int
	serveCalls     int
	closeCalls     int

	preflightErr error
	startErr     error
	readyErr     error

	startBlock chan struct{}
	readyBlock chan struct{}

	exporter [32]byte

	closed     chan struct{}
	closedOnce sync.Once
	events     []string
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{closed: make(chan struct{})}
}

func (f *fakeEngine) record(name string) {
	f.mu.Lock()
	f.events = append(f.events, name)
	f.mu.Unlock()
}

// setStartBlock installs a blocking handshake. It takes the lock so a test that
// configures the engine after NewRunner does not race with the engine call.
func (f *fakeEngine) setStartBlock(block chan struct{}) {
	f.mu.Lock()
	f.startBlock = block
	f.mu.Unlock()
}

func (f *fakeEngine) wait(block chan struct{}) {
	if block == nil {
		return
	}
	select {
	case <-block:
	case <-f.closed:
	}
}

func (f *fakeEngine) Preflight(session.Policy) error {
	f.mu.Lock()
	f.preflightCalls++
	err := f.preflightErr
	f.mu.Unlock()
	f.record("preflight")
	return err
}

func (f *fakeEngine) Start() error {
	f.mu.Lock()
	f.startCalls++
	block := f.startBlock
	err := f.startErr
	f.mu.Unlock()
	f.record("start")
	f.wait(block)
	return err
}

func (f *fakeEngine) Exporter() ([32]byte, error) {
	f.record("exporter")
	return f.exporter, nil
}

func (f *fakeEngine) Ready() error {
	f.mu.Lock()
	f.readyCalls++
	block := f.readyBlock
	err := f.readyErr
	f.mu.Unlock()
	f.record("ready")
	f.wait(block)
	return err
}

// Serve blocks until Close, which is what a real relay does when its sockets are
// torn down.
func (f *fakeEngine) Serve() error {
	f.mu.Lock()
	f.serveCalls++
	f.mu.Unlock()
	f.record("serve")
	<-f.closed
	return nil
}

func (f *fakeEngine) Close() error {
	f.mu.Lock()
	f.closeCalls++
	f.mu.Unlock()
	f.record("close")
	f.closedOnce.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeEngine) eventList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

func (f *fakeEngine) calls() (start, ready, serve, closed int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.startCalls, f.readyCalls, f.serveCalls, f.closeCalls
}

// harness is an in-memory duplex pipe plus a fake engine, so the runner is driven
// frame by frame with no real socket and no real transport.
type harness struct {
	t      *testing.T
	engine *fakeEngine
	runner *Runner

	parentReader *io.PipeReader // runner writes here, the test reads
	parentWriter *io.PipeWriter
	runnerReader *io.PipeReader // the test writes here, the runner reads
	runnerWriter *io.PipeWriter

	frames chan *protocol.Msg
	readEr chan error
	done   chan ExitCode
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{
		t:      t,
		engine: newFakeEngine(),
		frames: make(chan *protocol.Msg, 8),
		readEr: make(chan error, 4),
		done:   make(chan ExitCode, 1),
	}
	h.engine.exporter[0] = 0x11

	h.runnerReader, h.runnerWriter = io.Pipe()
	h.parentReader, h.parentWriter = io.Pipe()

	ctl := NewController(h.parentWriter)
	h.runner = NewRunner(ctl, &session.ManualClock{}, h.engine, nil, h.runnerReader)

	go func() {
		for {
			payload, err := ipc.ReadFrame(h.parentReader)
			if err != nil {
				select {
				case h.readEr <- err:
				default:
				}
				return
			}
			msg, err := protocol.Parse(payload)
			if err != nil {
				select {
				case h.readEr <- err:
				default:
				}
				return
			}
			h.frames <- msg
		}
	}()
	go func() { h.done <- h.runner.Run() }()

	t.Cleanup(func() {
		_ = h.runnerWriter.Close()
		_ = h.parentWriter.Close()
		_ = h.parentReader.Close()
	})
	return h
}

func seedOf(b byte) (out [32]byte) {
	for i := range out {
		out[i] = b
	}
	return out
}

func (h *harness) startMsg(role protocol.Role) []byte {
	h.t.Helper()
	payload, err := protocol.Encode(&protocol.Msg{
		Type:      protocol.TypeStart,
		SessionID: testSession,
		RunID:     testRun,
		Role:      role,
		LocalAddr: netip.MustParseAddrPort("127.0.0.1:47989"),
		PeerAddr:  netip.MustParseAddrPort("10.1.2.3:47989"),
		LocalSeed: seedOf(1),
		PeerKey:   seedOf(2),
	})
	if err != nil {
		h.t.Fatalf("encode start: %v", err)
	}
	return payload
}

func (h *harness) send(payload []byte) {
	h.t.Helper()
	frame, err := ipc.EncodeFrame(payload)
	if err != nil {
		h.t.Fatalf("frame: %v", err)
	}
	if _, err := h.runnerWriter.Write(frame); err != nil {
		h.t.Fatalf("write: %v", err)
	}
}

func (h *harness) sendMsg(msg *protocol.Msg) {
	h.t.Helper()
	payload, err := protocol.Encode(msg)
	if err != nil {
		h.t.Fatalf("encode: %v", err)
	}
	h.send(payload)
}

func (h *harness) authorize(deadline uint64) *protocol.Msg {
	return &protocol.Msg{
		Type:           protocol.TypeAuthorize,
		SessionID:      testSession,
		RunID:          testRun,
		DeadlineMillis: deadline,
	}
}

func (h *harness) expect(timeout time.Duration) *protocol.Msg {
	h.t.Helper()
	select {
	case msg := <-h.frames:
		return msg
	case err := <-h.readEr:
		h.t.Fatalf("read error before expected frame: %v", err)
	case <-time.After(timeout):
		h.t.Fatal("timed out waiting for a frame from the sidecar")
	}
	return nil
}

// expectNothing asserts no frame arrives within d: this is how "must not claim
// the next milestone yet" is tested.
func (h *harness) expectNothing(d time.Duration) {
	h.t.Helper()
	select {
	case msg := <-h.frames:
		h.t.Fatalf("unexpected frame %q", msg.Type)
	case <-time.After(d):
	}
}

func (h *harness) exit(timeout time.Duration) ExitCode {
	h.t.Helper()
	select {
	case code := <-h.done:
		return code
	case <-time.After(timeout):
		h.t.Fatal("runner did not exit")
	}
	return -1
}

// waitForEngineEvent polls the engine event list until name appears, so an
// assertion about an asynchronously started goroutine does not depend on
// scheduler timing. It fails the test if the event never arrives.
func (h *harness) waitForEngineEvent(name string, timeout time.Duration) {
	h.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, e := range h.engine.eventList() {
			if e == name {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.t.Fatalf("engine event %q never arrived: %v", name, h.engine.eventList())
}

// TestPreparedThenHandshakeThenChannel pins the assigned order, and in particular
// that the handshake does NOT wait for `authorize`. That is the deadlock fix: the
// parent needs the exporter before it can activate.
func TestPreparedThenHandshakeThenChannel(t *testing.T) {
	h := newHarness(t)
	h.send(h.startMsg(protocol.RoleClient))

	prepared := h.expect(time.Second)
	if prepared.Type != protocol.TypePrepared {
		t.Fatalf("first frame must be prepared, got %q", prepared.Type)
	}

	channel := h.expect(time.Second)
	if channel.Type != protocol.TypeChannel {
		t.Fatalf("second frame must be channel, got %q", channel.Type)
	}
	if channel.Exporter != h.engine.exporter {
		t.Fatal("channel must carry the engine exporter")
	}

	// No `ready` before `authorize`.
	h.expectNothing(150 * time.Millisecond)

	start, ready, serve, _ := h.engine.calls()
	if start != 1 {
		t.Fatalf("handshake must run exactly once before authorize, got %d", start)
	}
	if ready != 0 || serve != 0 {
		t.Fatalf("no group listen or relay before authorize (ready=%d serve=%d)", ready, serve)
	}

	events := h.engine.eventList()
	wantPrefix := []string{"preflight", "start", "exporter"}
	if len(events) < len(wantPrefix) {
		t.Fatalf("engine events: %v", events)
	}
	for i, want := range wantPrefix {
		if events[i] != want {
			t.Fatalf("engine order %v does not start with %v", events, wantPrefix)
		}
	}

	_ = h.runnerWriter.Close()
	if code := h.exit(3 * time.Second); code != ExitPipe {
		t.Fatalf("EOF must be pipe exit, got %v", code)
	}
}

// TestAuthorizeBeforeChannelIsRefused is the authorization-bypass test: an early
// authorization must be a protocol violation, not an accepted extension.
func TestAuthorizeBeforeChannelIsRefused(t *testing.T) {
	h := newHarness(t)
	h.engine.setStartBlock(make(chan struct{})) // hold the handshake open

	h.send(h.startMsg(protocol.RoleHost))
	if msg := h.expect(time.Second); msg.Type != protocol.TypePrepared {
		t.Fatalf("want prepared, got %q", msg.Type)
	}

	h.sendMsg(h.authorize(30_000))

	if code := h.exit(3 * time.Second); code != ExitProtocol {
		t.Fatalf("early authorize must fail closed with protocol, got %v", code)
	}
	_, ready, serve, _ := h.engine.calls()
	if ready != 0 || serve != 0 {
		t.Fatal("a refused authorize must never reach group listen or relay")
	}
}

// TestRenewBeforeAuthorizeIsRefused pins that renew cannot bootstrap a window.
func TestRenewBeforeAuthorizeIsRefused(t *testing.T) {
	h := newHarness(t)
	h.engine.setStartBlock(make(chan struct{}))

	h.send(h.startMsg(protocol.RoleClient))
	_ = h.expect(time.Second) // prepared

	h.sendMsg(&protocol.Msg{Type: protocol.TypeRenew, SessionID: testSession, RunID: testRun, DeadlineMillis: 60_000})
	if code := h.exit(3 * time.Second); code != ExitProtocol {
		t.Fatalf("renew before authorize must be protocol, got %v", code)
	}
}

// TestReadyOnlyAfterAuthorize drives the full path and asserts ready is last,
// after the group listen, which is itself after authorize.
func TestReadyOnlyAfterAuthorize(t *testing.T) {
	h := newHarness(t)
	h.send(h.startMsg(protocol.RoleHost))
	if msg := h.expect(time.Second); msg.Type != protocol.TypePrepared {
		t.Fatalf("want prepared, got %q", msg.Type)
	}
	if msg := h.expect(time.Second); msg.Type != protocol.TypeChannel {
		t.Fatalf("want channel, got %q", msg.Type)
	}

	// The gate clock is manual at 0, so an absolute deadline of 30 s is valid.
	h.sendMsg(h.authorize(30_000))

	if msg := h.expect(time.Second); msg.Type != protocol.TypeReady {
		t.Fatalf("want ready, got %q", msg.Type)
	}
	_, ready, _, _ := h.engine.calls()
	if ready != 1 {
		t.Fatalf("group listen must run exactly once, got %d", ready)
	}

	events := h.engine.eventList()
	index := func(name string) int {
		for i, e := range events {
			if e == name {
				return i
			}
		}
		return -1
	}
	// Serve runs on its own goroutine after the ready frame is sent, so wait
	// for its first event instead of racing its scheduling.
	h.waitForEngineEvent("serve", 2*time.Second)
	events = h.engine.eventList()
	exporterAt, readyAt, serveAt := index("exporter"), index("ready"), index("serve")
	if exporterAt < 0 || readyAt < 0 || serveAt < 0 {
		t.Fatalf("missing engine events: %v", events)
	}
	if !(exporterAt < readyAt && readyAt < serveAt) {
		t.Fatalf("order must be exporter < ready < serve, got %v", events)
	}

	h.sendMsg(&protocol.Msg{Type: protocol.TypeStop, SessionID: testSession, RunID: testRun})
	if code := h.exit(3 * time.Second); code != ExitStop {
		t.Fatalf("want stop, got %v", code)
	}
}

// TestStopDuringHandshakeIsHonoured shows the handshake is bounded by parent
// control, not only by its own budget, and that no milestone is claimed.
func TestStopDuringHandshakeIsHonoured(t *testing.T) {
	h := newHarness(t)
	h.engine.setStartBlock(make(chan struct{}))

	h.send(h.startMsg(protocol.RoleClient))
	_ = h.expect(time.Second) // prepared

	h.sendMsg(&protocol.Msg{Type: protocol.TypeStop, SessionID: testSession, RunID: testRun})
	if code := h.exit(3 * time.Second); code != ExitStop {
		t.Fatalf("stop during handshake must be honoured, got %v", code)
	}
	_, ready, serve, _ := h.engine.calls()
	if ready != 0 || serve != 0 {
		t.Fatal("a stopped handshake must never reach group listen or relay")
	}
	h.expectNothing(80 * time.Millisecond)
}

func TestStopBeforeStart(t *testing.T) {
	h := newHarness(t)
	h.sendMsg(&protocol.Msg{Type: protocol.TypeStop, SessionID: testSession, RunID: testRun})
	if code := h.exit(2 * time.Second); code != ExitProtocol {
		t.Fatalf("stop as first message must be protocol, got %v", code)
	}
}

func TestFailedPreflightNeverPrepares(t *testing.T) {
	h := newHarness(t)
	h.engine.preflightErr = errors.New("no key material")
	h.send(h.startMsg(protocol.RoleClient))
	if code := h.exit(2 * time.Second); code != ExitEngine {
		t.Fatalf("failed preflight must exit engine, got %v", code)
	}
	start, _, _, _ := h.engine.calls()
	if start != 0 {
		t.Fatal("no handshake after a failed preflight")
	}
	h.expectNothing(80 * time.Millisecond)
}

func TestHandshakeFailureNeverClaimsChannel(t *testing.T) {
	h := newHarness(t)
	h.engine.startErr = errors.New("peer certificate rejected")
	h.send(h.startMsg(protocol.RoleClient))
	if msg := h.expect(time.Second); msg.Type != protocol.TypePrepared {
		t.Fatalf("want prepared, got %q", msg.Type)
	}
	if code := h.exit(2 * time.Second); code != ExitHandshake {
		t.Fatalf("want handshake exit, got %v", code)
	}
	h.expectNothing(100 * time.Millisecond)
}

func TestGenerationMismatchClosesRun(t *testing.T) {
	h := newHarness(t)
	h.send(h.startMsg(protocol.RoleClient))
	_ = h.expect(time.Second) // prepared
	_ = h.expect(time.Second) // channel

	h.sendMsg(&protocol.Msg{
		Type:           protocol.TypeAuthorize,
		SessionID:      testSession,
		RunID:          "11111111-1111-4111-8111-111111111111",
		DeadlineMillis: 30_000,
	})
	if code := h.exit(2 * time.Second); code != ExitProtocol {
		t.Fatalf("generation mismatch must be protocol, got %v", code)
	}
}

func TestMalformedFrameClosesWithoutResync(t *testing.T) {
	h := newHarness(t)
	h.send(h.startMsg(protocol.RoleClient))
	_ = h.expect(time.Second)
	_ = h.expect(time.Second)

	h.send([]byte(`{"type":"renew"}`))
	if code := h.exit(2 * time.Second); code != ExitProtocol {
		t.Fatalf("a schema violation must be protocol, got %v", code)
	}
}

func TestPipeEOFClosesRun(t *testing.T) {
	h := newHarness(t)
	h.send(h.startMsg(protocol.RoleClient))
	_ = h.expect(time.Second)
	_ = h.expect(time.Second)

	_ = h.runnerWriter.Close()
	if code := h.exit(2 * time.Second); code != ExitPipe {
		t.Fatalf("EOF must be pipe exit, got %v", code)
	}
}

func TestNilEngineRefusesToRun(t *testing.T) {
	runnerReader, runnerWriter := io.Pipe()
	defer runnerWriter.Close()
	defer runnerReader.Close()
	parentReader, parentWriter := io.Pipe()
	defer parentReader.Close()
	defer parentWriter.Close()

	ctl := NewController(parentWriter)
	runner := NewRunner(ctl, &session.ManualClock{}, nil, nil, runnerReader)
	if code := runner.Run(); code != ExitEngine {
		t.Fatalf("a build without a transport must exit engine, got %v", code)
	}
}

func TestDeadlineBeyondWindowIsRefused(t *testing.T) {
	h := newHarness(t)
	h.send(h.startMsg(protocol.RoleHost))
	_ = h.expect(time.Second)
	_ = h.expect(time.Second)

	// 90 001 ms is one millisecond over the cap.
	h.sendMsg(h.authorize(90_001))
	if code := h.exit(2 * time.Second); code != ExitProtocol {
		t.Fatalf("an over-long window must be protocol, got %v", code)
	}
	_, ready, _, _ := h.engine.calls()
	if ready != 0 {
		t.Fatal("an over-long window must never reach group listen")
	}
}

func TestRenewAfterAuthorizeExtends(t *testing.T) {
	h := newHarness(t)
	h.send(h.startMsg(protocol.RoleHost))
	_ = h.expect(time.Second) // prepared
	_ = h.expect(time.Second) // channel
	h.sendMsg(h.authorize(30_000))
	_ = h.expect(time.Second) // ready

	// Strictly later and still bounded: accepted.
	h.sendMsg(&protocol.Msg{Type: protocol.TypeRenew, SessionID: testSession, RunID: testRun, DeadlineMillis: 60_000})
	// Same deadline: refused, and the refusal is terminal.
	h.sendMsg(&protocol.Msg{Type: protocol.TypeRenew, SessionID: testSession, RunID: testRun, DeadlineMillis: 60_000})
	if code := h.exit(2 * time.Second); code != ExitProtocol {
		t.Fatalf("a non-advancing renew must be protocol, got %v", code)
	}
}

func TestNilExitSignalIsFine(t *testing.T) {
	// A nil ParentExitSignal must mean "no external signal wired", not a
	// nil-channel panic.
	h := newHarness(t)
	h.send(h.startMsg(protocol.RoleHost))
	_ = h.expect(time.Second)
	_ = h.expect(time.Second)
	h.sendMsg(h.authorize(30_000))
	_ = h.expect(time.Second) // ready
	h.sendMsg(&protocol.Msg{Type: protocol.TypeStop, SessionID: testSession, RunID: testRun})
	if code := h.exit(2 * time.Second); code != ExitStop {
		t.Fatalf("want stop, got %v", code)
	}
}
