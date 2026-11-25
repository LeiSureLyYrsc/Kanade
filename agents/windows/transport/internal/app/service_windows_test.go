//go:build windows

package app

import (
	"bytes"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/ipc"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/protocol"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// TestLiveParentHelper is not a test: it is the live-but-unrelated process the
// wrong-parent-PID gate test spawns. It blocks reading its stdin until the
// parent closes the write end, so it cannot die early the way `cmd /c timeout`
// can when it is started without a console. In a normal test run (env unset)
// it simply skips.
func TestLiveParentHelper(t *testing.T) {
	if os.Getenv("KANADE_LIVE_PARENT_HELPER") != "1" {
		t.Skip("helper process for TestServiceRefusesWrongParentPID")
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// TestServiceEndToEnd drives the whole foreground process in-process against a
// real named pipe: DACL creation, client PID verification, the parent-exit watch,
// framing, the protocol order and teardown.
//
// It is the only test here that touches real OS objects, and it still opens no
// network socket and no Moonlight port. The engine is a double, because the
// reviewed transport library is a separate lane.
func TestServiceEndToEnd(t *testing.T) {
	name, err := ipc.NewPipeName()
	if err != nil {
		t.Fatal(err)
	}

	var logBuf syncBuffer
	engine := newFakeEngine()
	engine.exporter[3] = 0x42

	service := &Service{
		Args:          Args{PipeName: name, ParentPID: uint32(os.Getpid())},
		EngineFactory: func() (session.Engine, error) { return engine, nil },
		Log:           &logBuf,
		AcceptTimeout: 10 * time.Second,
	}

	result := make(chan ExitCode, 1)
	go func() { result <- service.Run() }()

	conn := dialWithRetry(t, name)
	defer conn.Close()

	// The client must also verify the server pid before trusting it.
	if err := conn.ValidateServer(uint32(os.Getpid())); err != nil {
		t.Fatalf("server pid check: %v", err)
	}

	write := func(msg *protocol.Msg) {
		payload, err := protocol.Encode(msg)
		if err != nil {
			t.Fatalf("encode %s: %v", msg.Type, err)
		}
		frame, err := ipc.EncodeFrame(payload)
		if err != nil {
			t.Fatalf("frame %s: %v", msg.Type, err)
		}
		if _, err := conn.Write(frame); err != nil {
			t.Fatalf("write %s: %v", msg.Type, err)
		}
	}
	read := func() *protocol.Msg {
		payload, err := ipc.ReadFrame(conn)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		msg, err := protocol.Parse(payload)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return msg
	}

	write(&protocol.Msg{
		Type:      protocol.TypeStart,
		SessionID: testSession,
		RunID:     testRun,
		Role:      protocol.RoleClient,
		LocalAddr: netip.MustParseAddrPort("127.0.0.1:47989"),
		PeerAddr:  netip.MustParseAddrPort("10.9.8.7:47989"),
		LocalSeed: seedOf(9),
		PeerKey:   seedOf(8),
	})

	if msg := read(); msg.Type != protocol.TypePrepared {
		t.Fatalf("want prepared, got %q", msg.Type)
	}
	if msg := read(); msg.Type != protocol.TypeChannel {
		t.Fatalf("want channel, got %q", msg.Type)
	}

	// An absolute deadline from the real GetTickCount64 clock, 30 s out.
	clock := session.NewSystemClock()
	write(&protocol.Msg{
		Type:           protocol.TypeAuthorize,
		SessionID:      testSession,
		RunID:          testRun,
		DeadlineMillis: clock.Ticks() + 30_000,
	})
	if msg := read(); msg.Type != protocol.TypeReady {
		t.Fatalf("want ready, got %q", msg.Type)
	}

	write(&protocol.Msg{Type: protocol.TypeStop, SessionID: testSession, RunID: testRun})
	select {
	case code := <-result:
		if code != ExitStop {
			t.Fatalf("want stop, got %v", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("service did not exit after stop")
	}

	// The one stderr line must be a fixed token with no secret material.
	text := logBuf.String()
	if text != SummariseForStderr(ExitStop) {
		t.Fatalf("unexpected log output: %q", text)
	}
	for _, banned := range []string{"127.0.0.1", "10.9.8.7", "S-1-", `\\.\pipe`} {
		if strings.Contains(text, banned) {
			t.Fatalf("log leaked %q", banned)
		}
	}
}

// TestServiceRefusesWrongParentPID proves the PID gate is checked at accept time,
// before any frame is read and before the engine is touched.
//
// The expected pid is a *live* unrelated process, so this exercises the PID
// comparison itself rather than the parent-already-gone path.
func TestServiceRefusesWrongParentPID(t *testing.T) {
	// The expected pid is a *live* unrelated process, so this exercises the
	// PID comparison itself rather than the parent-already-gone path. The
	// helper is this same test binary blocked on its stdin pipe; the write
	// end stays open until cleanup, so the helper cannot exit before the
	// service observes the PID mismatch.
	other := exec.Command(os.Args[0], "-test.run=^TestLiveParentHelper$")
	other.Env = append(os.Environ(), "KANADE_LIVE_PARENT_HELPER=1")
	otherStdin, err := other.StdinPipe()
	if err != nil {
		t.Fatalf("helper stdin pipe: %v", err)
	}
	if err := other.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	defer func() {
		_ = otherStdin.Close() // helper sees EOF and exits on its own
		_ = other.Process.Kill()
		_ = other.Wait()
	}()

	name, err := ipc.NewPipeName()
	if err != nil {
		t.Fatal(err)
	}
	var logBuf syncBuffer
	engine := newFakeEngine()

	service := &Service{
		// A live process that is certainly not the connecting client.
		Args:          Args{PipeName: name, ParentPID: uint32(other.Process.Pid)},
		EngineFactory: func() (session.Engine, error) { return engine, nil },
		Log:           &logBuf,
		AcceptTimeout: 10 * time.Second,
	}
	result := make(chan ExitCode, 1)
	go func() { result <- service.Run() }()

	conn := dialWithRetry(t, name)
	defer conn.Close()

	select {
	case code := <-result:
		if code != ExitPeerPID {
			t.Fatalf("want peer_pid, got %v", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("service did not refuse a mismatched parent pid")
	}

	engine.mu.Lock()
	preflight, start := engine.preflightCalls, engine.startCalls
	engine.mu.Unlock()
	if preflight != 0 || start != 0 {
		t.Fatal("no engine work may happen before the peer pid is verified")
	}
	if logBuf.String() != SummariseForStderr(ExitPeerPID) {
		t.Fatalf("unexpected log: %q", logBuf.String())
	}
}

// TestServiceRefusesMissingParent pins the other side of the same gate: a pid
// that does not exist is "parent gone", so the process must not even create a
// pipe and wait.
func TestServiceRefusesMissingParent(t *testing.T) {
	name, err := ipc.NewPipeName()
	if err != nil {
		t.Fatal(err)
	}
	var logBuf syncBuffer
	service := &Service{
		Args:          Args{PipeName: name, ParentPID: uint32(os.Getpid()) + 4_000_000},
		EngineFactory: func() (session.Engine, error) { return newFakeEngine(), nil },
		Log:           &logBuf,
		AcceptTimeout: 5 * time.Second,
	}
	if code := service.Run(); code != ExitParentExit {
		t.Fatalf("a missing parent must exit parent_exit, got %v", code)
	}
}

// TestServiceWithoutEngineCreatesNoPipe asserts that an unbuilt transport refuses
// before an IPC endpoint exists.
func TestServiceWithoutEngineCreatesNoPipe(t *testing.T) {
	name, err := ipc.NewPipeName()
	if err != nil {
		t.Fatal(err)
	}
	var logBuf syncBuffer
	service := &Service{
		Args:          Args{PipeName: name, ParentPID: uint32(os.Getpid())},
		EngineFactory: nil,
		Log:           &logBuf,
	}
	if code := service.Run(); code != ExitEngine {
		t.Fatalf("want engine, got %v", code)
	}
	if conn, err := ipc.Dial(name); err == nil {
		_ = conn.Close()
		t.Fatal("no pipe may exist for a build without a transport")
	}
}

// TestServiceParentExitClosesPipe proves the pipe-loss path: the pipe is closed
// under the runner and the process exits with the pipe classification, with the
// engine closed so no socket survives.
func TestServiceParentExitClosesPipe(t *testing.T) {
	name, err := ipc.NewPipeName()
	if err != nil {
		t.Fatal(err)
	}
	var logBuf syncBuffer
	engine := newFakeEngine()

	service := &Service{
		Args:          Args{PipeName: name, ParentPID: uint32(os.Getpid())},
		EngineFactory: func() (session.Engine, error) { return engine, nil },
		Log:           &logBuf,
		AcceptTimeout: 5 * time.Second,
	}
	result := make(chan ExitCode, 1)
	go func() { result <- service.Run() }()

	conn := dialWithRetry(t, name)
	// Close immediately: this is the parent vanishing.
	_ = conn.Close()

	select {
	case code := <-result:
		// The parent process is still alive, so this is a broken link rather
		// than parent exit; the point is that it exits promptly and does not
		// linger.
		if code != ExitPipe {
			t.Fatalf("want pipe, got %v", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("service did not exit when its pipe was lost")
	}
	engine.mu.Lock()
	closed := engine.closeCalls
	engine.mu.Unlock()
	if closed == 0 {
		t.Fatal("the engine must be closed on pipe loss")
	}
}

// dialWithRetry waits for the service to create its instance, then connects.
func dialWithRetry(t *testing.T, name string) *ipc.Conn {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := ipc.Dial(name)
		if err == nil {
			return conn
		}
		lastErr = err
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("dial: %v", lastErr)
	return nil
}

// syncBuffer is a concurrency-safe buffer for the single log line.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
