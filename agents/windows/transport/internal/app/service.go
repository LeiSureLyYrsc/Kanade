package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/ipc"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// Service is the whole foreground process: argument validation, pipe creation,
// client verification, then the protocol runner.
//
// It is foreground-only. There is no service registration, no autostart, no
// daemonisation and no persistence of any kind.
type Service struct {
	Args          Args
	EngineFactory session.EngineFactory
	Clock         session.Clock
	// Log receives at most one fixed classification line. It must never receive
	// payload, key, SID or exporter text. Defaults to os.Stderr.
	Log io.Writer
	// AcceptTimeout bounds the wait for the parent to connect.
	AcceptTimeout time.Duration
}

// Run performs the process lifecycle and returns the exit classification.
func (s *Service) Run() ExitCode {
	if s.EngineFactory == nil {
		// Refuse before touching the pipe: a build without a reviewed transport
		// must not create an IPC endpoint that implies a working data path.
		s.log(ExitEngine)
		return ExitEngine
	}
	clock := s.Clock
	if clock == nil {
		clock = session.NewSystemClock()
	}

	// Watch the parent *before* accepting: a parent that dies while we wait for a
	// connection must not leave us blocked in ConnectNamedPipe until the timeout.
	exit, _, err := ipc.WatchProcess(s.Args.ParentPID)
	if err != nil {
		s.log(ExitParentExit)
		return ExitParentExit
	}

	server, err := ipc.Listen(s.Args.PipeName)
	if err != nil {
		s.log(ExitPipe)
		return ExitPipe
	}
	defer func() { _ = server.Close() }()

	// The parent is the only permitted client. GetNamedPipeClientProcessId is
	// checked inside AcceptWithin, before a single byte is read.
	timeout := s.AcceptTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	conn, err := server.AcceptWithin(s.Args.ParentPID, timeout, exit)
	if err != nil {
		switch {
		case errors.Is(err, ipc.ErrPeerPIDMismatch):
			s.log(ExitPeerPID)
			return ExitPeerPID
		case errors.Is(err, ipc.ErrAcceptAborted):
			s.log(ExitParentExit)
			return ExitParentExit
		}
		s.log(ExitPipe)
		return ExitPipe
	}
	defer func() { _ = conn.Close() }()

	engine, err := s.EngineFactory()
	if err != nil {
		s.log(ExitEngine)
		return ExitEngine
	}

	ctl := NewController(conn)
	runner := NewRunner(ctl, clock, engine, exit, conn)
	code := runner.Run()
	s.log(code)
	return code
}

// log writes the single fixed classification line, and nothing else.
func (s *Service) log(code ExitCode) {
	out := s.Log
	if out == nil {
		out = os.Stderr
	}
	_, _ = fmt.Fprint(out, SummariseForStderr(code))
}
