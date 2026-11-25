package session

import (
	"errors"
	"sync"
)

// Phase is the observable lifecycle of one process. It only moves forward.
//
//	boot -> bound -> prepared -> channelled -> ready
//
// The order matters and is not merely cosmetic: `channelled` means the verified
// handshake completed and the exporter was reported, which is what the parent
// needs in order to activate. `ready` means the fixed six-port group is actually
// listening, which may only happen after `authorize` (both activations recorded
// upstream).
type Phase int

const (
	PhaseBoot        Phase = iota // arguments parsed, nothing bound
	PhaseBound                    // pipe created and client verified
	PhasePrepared                 // `prepared` sent; engine preflight ok
	PhaseChannelled               // verified handshake done, `channel` sent
	PhaseReady                    // authorized and the six-port group is listening
	PhaseStopped                  // terminal: requested stop or peer loss
	PhaseFailed                   // terminal: something was refused or broke
)

// String keeps diagnostics fixed and secret-free.
func (p Phase) String() string {
	switch p {
	case PhaseBoot:
		return "boot"
	case PhaseBound:
		return "bound"
	case PhasePrepared:
		return "prepared"
	case PhaseChannelled:
		return "channelled"
	case PhaseReady:
		return "ready"
	case PhaseStopped:
		return "stopped"
	case PhaseFailed:
		return "failed"
	}
	return "unknown"
}

// Failure is a fixed classification. There is deliberately no free-form message
// field: nothing derived from payload bytes can reach stdout/stderr.
type Failure string

const (
	FailArgument      Failure = "argument"
	FailPipe          Failure = "pipe"
	FailPeerPID       Failure = "peer_pid"
	FailProtocol      Failure = "protocol"
	FailGeneration    Failure = "generation"
	FailHandshake     Failure = "handshake"
	FailEngine        Failure = "engine"
	FailParentExit    Failure = "parent_exit"
	FailStopRequested Failure = "stop_requested"
)

// TerminalError reports a refused transition. Its text is one fixed token.
type TerminalError struct {
	Failure Failure
}

func (e *TerminalError) Error() string { return "session: " + string(e.Failure) }

// ErrGenerationChange is returned when a message carries a different
// session/run id than the immutable bootstrap.
var ErrGenerationChange = errors.New("session: message belongs to a different generation")

// State is the single-writer state machine.
//
// Only these forward transitions exist:
//
//	boot -> bound -> prepared -> channelled -> ready
//
// Everything may move to stopped/failed, which are terminal. `prepared`,
// `channel` and `ready` are process messages and are sent exactly once each.
// `authorize` is accepted exactly once and only from `channelled`; `renew` is
// accepted only after that authorization. A replay fails closed rather than
// being idempotent, because a second `authorize` would otherwise be an
// unbounded extension.
type State struct {
	mu      sync.Mutex
	phase   Phase
	failure Failure
	cfg     Config

	prepared   bool
	channelled bool
	authorized bool
	ready      bool
}

// NewState starts in PhaseBoot with a validated config.
func NewState(cfg Config) (*State, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &State{phase: PhaseBoot, cfg: cfg}, nil
}

// Phase returns the current phase.
func (s *State) Phase() Phase {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.phase
}

// Failure returns the terminal classification, or "" while not terminal.
func (s *State) Failure() Failure {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failure
}

// Config returns the immutable bootstrap.
func (s *State) Config() Config { return s.cfg }

// CheckGeneration refuses a message bound to another session/run.
func (s *State) CheckGeneration(sessionID, runID string) error {
	if sessionID != s.cfg.SessionID || runID != s.cfg.RunID {
		s.Fail(FailGeneration)
		return ErrGenerationChange
	}
	if s.Terminal() {
		return &TerminalError{Failure: FailGeneration}
	}
	return nil
}

// MarkBound moves boot -> bound after the client PID has been verified.
func (s *State) MarkBound() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase != PhaseBoot {
		return s.failLocked(FailProtocol)
	}
	s.phase = PhaseBound
	return nil
}

// MarkPrepared moves bound -> prepared exactly once, after engine preflight.
func (s *State) MarkPrepared() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase != PhaseBound || s.prepared {
		return s.failLocked(FailProtocol)
	}
	s.prepared = true
	s.phase = PhasePrepared
	return nil
}

// MarkChannelled moves prepared -> channelled exactly once, after a verified
// handshake and a read exporter. It grants no forwarding by itself.
func (s *State) MarkChannelled() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase != PhasePrepared || s.channelled {
		return s.failLocked(FailHandshake)
	}
	s.channelled = true
	s.phase = PhaseChannelled
	return nil
}

// Authorize records the single authorization and arms the gate. It is accepted
// only after `channel`, because the parent can only compute a meaningful deadline
// once both ends activated on the same exporter.
func (s *State) Authorize(deadline uint64, gate *Gate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terminal() {
		return &TerminalError{Failure: s.failure}
	}
	if s.phase != PhaseChannelled || s.authorized {
		// An early authorize is the bypass this ordering exists to prevent, and a
		// second one would be an unbounded extension. Both fail closed.
		return s.failLocked(FailProtocol)
	}
	if gate == nil {
		return s.failLocked(FailProtocol)
	}
	if err := gate.Arm(deadline); err != nil {
		return s.failLocked(FailProtocol)
	}
	s.authorized = true
	return nil
}

// MarkReady moves channelled -> ready exactly once, after the six-port group is
// listening. It requires a live authorization: there is no "ready without
// authorize".
func (s *State) MarkReady(gate *Gate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase != PhaseChannelled || !s.authorized || s.ready {
		return s.failLocked(FailProtocol)
	}
	if gate == nil || !gate.Active() {
		return s.failLocked(FailProtocol)
	}
	s.ready = true
	s.phase = PhaseReady
	return nil
}

// Stop records the requested terminal transition.
func (s *State) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terminal() {
		return
	}
	s.markTerminalLocked(FailStopRequested, PhaseStopped)
}

// Fail records a terminal failure. The first classification wins, so the
// underlying cause is not overwritten by the cascade that follows it.
func (s *State) Fail(f Failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.terminal() {
		return
	}
	s.failure = f
	s.phase = PhaseFailed
}

// Alive reports whether relaying is currently allowed: authorized, not terminal
// and inside the local gate. It is the single product-side definition of "the
// data plane may continue", so the relay loop and the engine seam cannot drift.
func (s *State) Alive(gate *Gate) bool {
	s.mu.Lock()
	phase := s.phase
	authorized := s.authorized
	s.mu.Unlock()
	if !authorized || phase == PhaseStopped || phase == PhaseFailed {
		return false
	}
	if gate == nil {
		return false
	}
	return gate.Active()
}

// Terminal reports whether the state is final.
func (s *State) Terminal() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.terminal()
}

func (s *State) failLocked(f Failure) error {
	s.markTerminalLocked(f, PhaseFailed)
	return &TerminalError{Failure: f}
}

func (s *State) markTerminalLocked(f Failure, phase Phase) {
	if s.failure == "" {
		s.failure = f
	}
	s.phase = phase
}

func (s *State) terminal() bool {
	return s.phase == PhaseStopped || s.phase == PhaseFailed
}
