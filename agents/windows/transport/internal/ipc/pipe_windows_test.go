//go:build windows

package ipc

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests create real named pipes on the local machine. They are isolated:
// every name is freshly random, the pipes are single-instance and single-client,
// and nothing here opens a network connection or touches a locked Moonlight port.

func TestPipeNameIsRandomHex(t *testing.T) {
	seen := make(map[string]struct{}, 64)
	for i := 0; i < 64; i++ {
		name, err := NewPipeName()
		if err != nil {
			t.Fatal(err)
		}
		if len(name) != PipeNameHexLen {
			t.Fatalf("name %q is not %d chars", name, PipeNameHexLen)
		}
		for j := 0; j < len(name); j++ {
			c := name[j]
			if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
				t.Fatalf("name %q is not lowercase hex", name)
			}
		}
		if _, dup := seen[name]; dup {
			t.Fatal("pipe name repeated")
		}
		seen[name] = struct{}{}
	}
}

func TestPipePathShape(t *testing.T) {
	name := strings.Repeat("ab", 16)
	path, err := PipePath(name)
	if err != nil {
		t.Fatal(err)
	}
	want := `\\.\pipe\Kanade-REM2-` + name
	if path != want {
		t.Fatalf("want %q, got %q", want, path)
	}
	if strings.ContainsRune(path, 0) {
		t.Fatal("path must not contain NUL")
	}

	for _, bad := range []string{
		"",
		strings.ToUpper(name),
		name[:31],
		name + "a",
		"../" + name[3:],
		name[:31] + "-",
	} {
		if _, err := PipePath(bad); !errors.Is(err, ErrPipeNameInvalid) {
			t.Fatalf("name %q must be refused", bad)
		}
	}
}

// TestLiveDACLIsCurrentUserOnly is the SID isolation test: the DACL on the real
// handle must be protected and grant exactly one SID, the current user's.
func TestLiveDACLIsCurrentUserOnly(t *testing.T) {
	name, err := NewPipeName()
	if err != nil {
		t.Fatal(err)
	}
	server, err := Listen(name)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer server.Close()

	report, err := server.Security()
	if err != nil {
		t.Fatalf("security: %v", err)
	}
	if !report.Present {
		t.Fatal("pipe must have an explicit DACL")
	}
	if report.NullDACL {
		t.Fatal("a null DACL would grant everyone; refused")
	}
	if !report.Protected {
		t.Fatal("DACL must be protected so inherited ACEs cannot widen it")
	}
	if len(report.Allowed) != 1 {
		t.Fatalf("exactly one allowed ACE expected, got %+v", report.Allowed)
	}
	self := report.OwnerSID
	if self == "" {
		t.Fatal("owner SID must be readable")
	}
	if report.Allowed[0].SID != self {
		t.Fatalf("ACE grants %q but owner is %q", report.Allowed[0].SID, self)
	}
	if !strings.HasPrefix(self, "S-1-") {
		t.Fatalf("unexpected SID shape: %q", self)
	}
	// The reported SID must match what the token says, not merely the owner
	// field (which we also set ourselves).
	if server.CurrentUserSID() != self {
		t.Fatalf("token SID %q != DACL owner %q", server.CurrentUserSID(), self)
	}
	// Everyone (S-1-1-0), authenticated users and anonymous must never appear.
	for _, banned := range []string{"S-1-1-0", "S-1-5-11", "S-1-5-7", "S-1-5-4"} {
		if strings.Contains(report.Allowed[0].SID, banned) {
			t.Fatalf("DACL grants %s", banned)
		}
	}
}

// TestRemoteClientsRejected pins the mode flag. PIPE_REJECT_REMOTE_CLIENTS is
// asserted on the value handed to CreateNamedPipeW; the live mode is not
// queryable through GetNamedPipeInfo.
func TestRemoteClientsRejected(t *testing.T) {
	name, err := NewPipeName()
	if err != nil {
		t.Fatal(err)
	}
	server, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	if server.PipeMode()&FlagRejectRemoteClients == 0 {
		t.Fatal("PIPE_REJECT_REMOTE_CLIENTS must be set")
	}
	if server.OpenMode()&FlagFirstPipeInstance == 0 {
		t.Fatal("FILE_FLAG_FIRST_PIPE_INSTANCE must be set")
	}
	if server.OpenMode()&FlagOverlapped == 0 {
		// Without an overlapped handle a pending read serializes against
		// writes on the same Conn and the protocol loop deadlocks.
		t.Fatal("FILE_FLAG_OVERLAPPED must be set so reads and writes can overlap")
	}

	info, err := server.Info()
	if err != nil {
		t.Fatalf("pipe info: %v", err)
	}
	if info.MaxInstances != pipeMaxInstances {
		t.Fatalf("exactly %d instance allowed, got %d", pipeMaxInstances, info.MaxInstances)
	}
}

// TestSecondInstanceFails proves the name cannot be squatted or duplicated.
func TestSecondInstanceFails(t *testing.T) {
	name, err := NewPipeName()
	if err != nil {
		t.Fatal(err)
	}
	first, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	second, err := Listen(name)
	if err == nil {
		_ = second.Close()
		t.Fatal("a second instance on the same name must fail")
	}
}

// TestClientPIDIsVerified covers the accepted and the refused client.
func TestClientPIDIsVerified(t *testing.T) {
	t.Run("accepted", func(t *testing.T) {
		name, err := NewPipeName()
		if err != nil {
			t.Fatal(err)
		}
		server, err := Listen(name)
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()

		// The test binary is the client in a second goroutine.
		type dialResult struct {
			conn *Conn
			err  error
		}
		results := make(chan dialResult, 1)
		go func() {
			conn, err := Dial(name)
			results <- dialResult{conn, err}
		}()

		conn, err := server.AcceptWithin(uint32(os.Getpid()), 10*time.Second, nil)
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		defer conn.Close()

		dialed := <-results
		if dialed.err != nil {
			t.Fatalf("dial: %v", dialed.err)
		}
		defer dialed.conn.Close()

		// The same kernel query must be refused on the Server after handover
		// (its liveHandle fails closed), and answered by the Conn that now owns
		// the handle.
		if _, err := server.ClientPID(); !errors.Is(err, ErrPeerPIDMismatch) {
			t.Fatalf("server-side pid query after handover must be refused, got %v", err)
		}
		pid, err := conn.ClientPID()
		if err != nil {
			t.Fatal(err)
		}
		if pid != uint32(os.Getpid()) {
			t.Fatalf("client pid %d != %d", pid, os.Getpid())
		}
		if err := dialed.conn.ValidateServer(uint32(os.Getpid())); err != nil {
			t.Fatalf("client-side server pid check: %v", err)
		}
	})

	t.Run("refused", func(t *testing.T) {
		name, err := NewPipeName()
		if err != nil {
			t.Fatal(err)
		}
		server, err := Listen(name)
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()

		go func() {
			if conn, err := Dial(name); err == nil {
				// Hold the connection open so the server can inspect the pid
				// rather than seeing a closed pipe.
				time.Sleep(2 * time.Second)
				_ = conn.Close()
			}
		}()

		// A pid that is definitely not the client: pick something implausible.
		wrong := uint32(os.Getpid()) + 4_000_000
		conn, err := server.AcceptWithin(wrong, 5*time.Second, nil)
		if err == nil {
			_ = conn.Close()
			t.Fatal("a mismatched client pid must be refused")
		}
		if !errors.Is(err, ErrPeerPIDMismatch) {
			t.Fatalf("want ErrPeerPIDMismatch, got %v", err)
		}
	})
}

// TestAcceptAbortedWhenParentGone proves the abort channel releases the accept
// wait instead of blocking until the timeout, and that it does so without closing
// the handle under the blocked call.
func TestAcceptAbortedWhenParentGone(t *testing.T) {
	name, err := NewPipeName()
	if err != nil {
		t.Fatal(err)
	}
	server, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	abort := make(chan struct{})
	close(abort)

	start := time.Now()
	if _, err := server.AcceptWithin(uint32(os.Getpid()), 30*time.Second, abort); !errors.Is(err, ErrAcceptAborted) {
		t.Fatalf("want ErrAcceptAborted, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("abort must not wait for the timeout: %v", elapsed)
	}
	// The server must be unusable, so a second accept cannot quietly succeed on
	// a half-torn-down pipe.
	if _, err := server.AcceptWithin(uint32(os.Getpid()), time.Second, nil); err == nil {
		t.Fatal("an abandoned server must not accept again")
	}
}

// TestAcceptedHandleIsHandedOver pins the ownership transfer: a successful accept
// gives the handle to the connection, so closing the server must not close it.
func TestAcceptedHandleIsHandedOver(t *testing.T) {
	name, err := NewPipeName()
	if err != nil {
		t.Fatal(err)
	}
	server, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan *Conn, 1)
	go func() {
		conn, err := Dial(name)
		if err != nil {
			done <- nil
			return
		}
		done <- conn
	}()

	conn, err := server.AcceptWithin(uint32(os.Getpid()), 10*time.Second, nil)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if !server.HandedOver() {
		t.Fatal("a successful accept must hand the handle over")
	}
	// Closing the server must be a no-op for a handed-over handle.
	if err := server.Close(); err != nil {
		t.Fatalf("server close after handover: %v", err)
	}

	client := <-done
	if client == nil {
		t.Fatal("dial failed")
	}
	defer client.Close()
	defer conn.Close()

	// The pair must still be usable: proof the handle survived the close.
	frame, err := EncodeFrame([]byte(`{"type":"stop"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(frame); err != nil {
		t.Fatalf("write after server close: %v", err)
	}
	got, err := ReadFrame(conn)
	if err != nil {
		t.Fatalf("read after server close: %v", err)
	}
	if string(got) != `{"type":"stop"}` {
		t.Fatalf("payload: %q", got)
	}
}

// TestAcceptTimeout proves a silent path fails closed instead of hanging.
func TestAcceptTimeout(t *testing.T) {
	name, err := NewPipeName()
	if err != nil {
		t.Fatal(err)
	}
	server, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	start := time.Now()
	if _, err := server.AcceptWithin(uint32(os.Getpid()), 250*time.Millisecond, nil); !errors.Is(err, ErrAcceptTimeout) {
		t.Fatalf("want ErrAcceptTimeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("accept did not respect its timeout: %v", elapsed)
	}
}

// TestParentExitDetection uses a real child process so WatchProcess is exercised
// end to end rather than against a guess.
func TestParentExitDetection(t *testing.T) {
	if _, err := exec.LookPath("cmd.exe"); err != nil {
		t.Skip("cmd.exe unavailable")
	}
	cmd := exec.Command("cmd.exe", "/c", "exit", "0")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := uint32(cmd.Process.Pid)

	done, _, err := WatchProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("parent exit was not detected")
	}
	_ = cmd.Wait()
}

func TestWatchProcessOfDeadPIDFiresImmediately(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/c", "exit", "0")
	if err := cmd.Start(); err != nil {
		t.Skip("cmd.exe unavailable")
	}
	pid := uint32(cmd.Process.Pid)
	_ = cmd.Wait()

	done, _, err := WatchProcess(pid)
	if err != nil {
		t.Fatalf("a dead pid must not be an error: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a dead pid must be reported immediately")
	}
}

// dialResult helper: keeps the accepted-path test readable.
type dialResult struct {
	conn *Conn
	err  error
}

// TestPipeErrorCarriesNoPayload keeps the diagnostic surface fixed.
func TestPipeErrorCarriesNoPayload(t *testing.T) {
	err := &PipeError{Op: "CreateNamedPipeW", Errno: syscall.Errno(errPipeConnected)}
	text := err.Error()
	if strings.Contains(text, `\\.\pipe\`) {
		t.Fatal("error must not contain a pipe path")
	}
	if !strings.Contains(text, "win32 535") {
		t.Fatalf("want the Win32 code, got %q", text)
	}
}
