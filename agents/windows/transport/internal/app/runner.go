package app

import (
	"errors"
	"io"
	"sync"
	"time"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/ipc"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/protocol"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// readFrame is a package variable so the loop can be driven over an in-memory
// link with exactly the bytes a pipe carries.
var readFrame = ipc.ReadFrame

// Timing bounds. None of these enables forwarding; they only bound waits.
const (
	// HandshakeBudget bounds the verified handshake. It must not carry a lease:
	// the parent has not authorized anything yet at this point.
	HandshakeBudget = 20 * time.Second
	// AuthorizeBudget bounds the wait for `authorize` after `channel`. Both
	// ends must activate on the same exporter within this window or the
	// process fails closed.
	AuthorizeBudget = 60 * time.Second
	// WatchdogInterval is the expiry check period. It is far below the 90 s cap
	// so expiry is acted on promptly even with no renewals at all.
	WatchdogInterval = 100 * time.Millisecond
)

// Termination causes, each mapping to exactly one ExitCode.
var (
	// ErrLinkClosed is "the pipe went away" (EOF, broken pipe, close).
	ErrLinkClosed = errors.New("app: parent link closed")
	// ErrParentGone is "the parent process exited".
	ErrParentGone = errors.New("app: parent process exited")
	// ErrStopped is a granted `stop`.
	ErrStopped = errors.New("app: stop requested")
	// ErrExpired is the local authorization window closing.
	ErrExpired = errors.New("app: authorization window expired")
	// ErrProtocol is any framing or schema violation.
	ErrProtocol = errors.New("app: protocol violation")
	// ErrGeneration is a message bound to another session/run.
	ErrGeneration = errors.New("app: message generation does not match this process")
	// ErrHandshake is a failed or unverifiable handshake.
	ErrHandshake = errors.New("app: handshake did not verify")
	// ErrEngine is a transport failure.
	ErrEngine = errors.New("app: transport engine failed")
	// ErrAuthorizeTimeout means both ends did not activate in time.
	ErrAuthorizeTimeout = errors.New("app: authorization did not arrive in time")
)

// input is one decoded parent message or a terminal read error.
type input struct {
	msg *protocol.Msg
	err error
}

// Runner drives exactly one sidecar process from `start` to teardown.
//
// The order is fixed by the contract and by the deadlock it prevents:
//
//	start -> preflight -> `prepared`
//	      -> verified handshake (bounded, NO group listen)
//	      -> `channel` (exporter)
//	      -> `authorize` (only now: needs both activations on one exporter)
//	      -> group listen -> `ready` -> relay (renew / expiry) -> teardown
//
// `authorize` cannot come earlier: the parent computes the deadline from the
// activation result, and activation needs the exporter. Waiting for
// authorization before the handshake therefore deadlocks, and honouring an early
// authorization would bypass activation. The handshake is bounded independently
// by HandshakeBudget, which carries no lease and opens no mapping.
type Runner struct {
	ctl         *Controller
	clock       session.Clock
	engine      session.Engine
	exit        ParentExitSignal
	link        io.Reader
	receive     func() ([]byte, error)
	emit        func([]byte) error
	pumpDone    chan struct{}
	closeEngine sync.Once

	incoming <-chan input
	quit     chan struct{}
	quitOnce sync.Once
	state    *session.State
	gate     *session.Gate
}

// NewRunner wires a runner. engine may be nil: Run then exits with ExitEngine,
// which is how a build without a reviewed transport refuses to run.
func NewRunner(ctl *Controller, clock session.Clock, engine session.Engine, exit ParentExitSignal, link io.Reader) *Runner {
	return &Runner{ctl: ctl, clock: clock, engine: engine, exit: exit, link: link}
}

// NewEmbeddedRunner uses raw payloads rather than an IPC byte stream. Receive
// must unblock on exit or when stopInput is closed; emit must not block.
func NewEmbeddedRunner(clock session.Clock, engine session.Engine, exit ParentExitSignal, receive func(<-chan struct{}) ([]byte, error), emit func([]byte) error) *Runner {
	r := &Runner{clock: clock, engine: engine, exit: exit, emit: emit}
	r.receive = func() ([]byte, error) { return receive(r.quit) }
	return r
}

// State returns the session state, or nil before `start` was accepted.
func (r *Runner) State() *session.State { return r.state }

// Gate returns the local window, or nil before `start` was accepted.
func (r *Runner) Gate() *session.Gate { return r.gate }

// Run executes the protocol and returns the exit classification. It never panics
// on wire input and never writes payload text anywhere.
func (r *Runner) Run() ExitCode {
	if r.engine == nil {
		return ExitEngine
	}
	r.startPump()

	// 1. `start` -----------------------------------------------------------
	//
	// The first `start` *establishes* the generation. It cannot be known in
	// advance (session id, run id and keys are never on the command line), so the
	// rule is: whatever this message binds is immutable, and every later message
	// must match it.
	in, ok := r.next()
	if !ok {
		return r.exitFromErr(in.err)
	}
	if in.err != nil {
		return r.exitFromErr(in.err)
	}
	if in.msg == nil || in.msg.Type != protocol.TypeStart {
		return r.fail(ErrProtocol, ExitProtocol)
	}
	cfg := session.Config{
		SessionID: in.msg.SessionID,
		RunID:     in.msg.RunID,
		Role:      session.Role(in.msg.Role),
		LocalAddr: in.msg.LocalAddr,
		PeerAddr:  in.msg.PeerAddr,
		LocalSeed: in.msg.LocalSeed,
		PeerKey:   in.msg.PeerKey,
	}
	state, err := session.NewState(cfg)
	if err != nil {
		return r.fail(ErrProtocol, ExitProtocol)
	}
	r.state = state
	r.gate = session.NewGate(r.clock)

	// 2. Bound (the pipe client was already verified), preflight, `prepared`
	if err := state.MarkBound(); err != nil {
		return r.exitFromState()
	}
	if err := r.engine.Preflight(session.Policy{Config: cfg, Gate: r.gate}); err != nil {
		return r.fail(ErrEngine, ExitEngine)
	}
	if err := state.MarkPrepared(); err != nil {
		return r.exitFromState()
	}
	if !r.send(protocol.NewPrepared(cfg.SessionID, cfg.RunID)) {
		return r.exitFromErr(ErrLinkClosed)
	}

	// 3. Verified handshake — bounded independently, no group listen ---------
	if err := r.await(func() error { return r.engine.Start() }, HandshakeBudget, false, ErrHandshake); err != nil {
		if errors.Is(err, ErrHandshake) {
			return r.fail(ErrHandshake, ExitHandshake)
		}
		if isEngineContractErr(err) {
			return r.exitFromErr(err)
		}
		// Any library failure is a handshake failure: no exporter, no channel,
		// no group listen.
		return r.fail(ErrHandshake, ExitHandshake)
	}
	exporter, err := r.engine.Exporter()
	if err != nil {
		return r.fail(ErrHandshake, ExitHandshake)
	}

	// 4. `channel` ---------------------------------------------------------
	if err := state.MarkChannelled(); err != nil {
		return r.exitFromState()
	}
	if !r.send(protocol.NewChannel(cfg.SessionID, cfg.RunID, exporter)) {
		return r.exitFromErr(ErrLinkClosed)
	}

	// 5. `authorize` — only now, because it requires both activations -------
	in, ok = r.nextWithin(AuthorizeBudget)
	if !ok {
		return r.exitFromErr(in.err)
	}
	if in.msg == nil {
		return r.exitFromErr(in.err)
	}
	if !r.generationOK(in.msg) {
		return r.fail(ErrGeneration, ExitProtocol)
	}
	switch in.msg.Type {
	case protocol.TypeStop:
		state.Stop()
		return r.finish(ExitStop)
	case protocol.TypeAuthorize:
	default:
		// `renew` before `authorize` is refused: it would extend a window that
		// was never opened.
		return r.fail(ErrProtocol, ExitProtocol)
	}
	if err := state.Authorize(in.msg.DeadlineMillis, r.gate); err != nil {
		return r.exitFromState()
	}

	// 6. Group listen, then `ready` ---------------------------------------
	// The engine may only listen inside this call, after authorization.
	if err := r.await(func() error { return r.engine.Ready() }, 0, true, ErrExpired); err != nil {
		if isEngineContractErr(err) {
			return r.exitFromErr(err)
		}
		return r.fail(ErrEngine, ExitEngine)
	}
	if !r.gate.Active() {
		return r.exitFromErr(ErrExpired)
	}
	if err := state.MarkReady(r.gate); err != nil {
		return r.exitFromState()
	}
	if !r.send(protocol.NewReady(cfg.SessionID, cfg.RunID)) {
		return r.exitFromErr(ErrLinkClosed)
	}

	// 7. Relay -------------------------------------------------------------
	return r.relay()
}

// relay serves until the run ends, answering renew/stop and watching expiry.
func (r *Runner) relay() ExitCode {
	serveResult := make(chan error, 1)
	go func() { serveResult <- r.engine.Serve() }()
	if r.receive != nil {
		defer func() {
			r.stopEngine()
			<-serveResult
		}()
	}

	ticker := time.NewTicker(WatchdogInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.exit:
			return r.exitFromErr(ErrParentGone)

		case err := <-serveResult:
			close(serveResult) // worker has returned; the embedded join must not wait again
			if err != nil {
				return r.fail(ErrEngine, ExitEngine)
			}
			// Serve returning cleanly still ends the run: nothing is left to
			// relay, so the mapping must not appear active. It is reported as a
			// stopped run, not as a successful one.
			r.state.Stop()
			return r.finish(ExitStop)

		case <-ticker.C:
			if !r.state.Alive(r.gate) {
				return r.exitFromErr(ErrExpired)
			}

		case in, ok := <-r.incoming:
			if !ok {
				return r.exitFromErr(ErrLinkClosed)
			}
			if in.err != nil {
				return r.exitFromErr(in.err)
			}
			if in.msg == nil {
				return r.fail(ErrProtocol, ExitProtocol)
			}
			if !r.generationOK(in.msg) {
				return r.fail(ErrGeneration, ExitProtocol)
			}
			switch in.msg.Type {
			case protocol.TypeRenew:
				if err := r.gate.Renew(in.msg.DeadlineMillis); err != nil {
					if errors.Is(err, session.ErrLeaseExpired) {
						return r.exitFromErr(ErrExpired)
					}
					return r.fail(ErrProtocol, ExitProtocol)
				}
			case protocol.TypeStop:
				r.state.Stop()
				return r.finish(ExitStop)
			default:
				// A second authorize, a second start, or any process-side type
				// arriving from the parent is a replay or a confused peer.
				return r.fail(ErrProtocol, ExitProtocol)
			}
		}
	}
}

// await runs one blocking engine operation while still honouring parent exit,
// stop and expiry. budget 0 means "no independent deadline" (used once the gate
// is armed, because the gate itself is then the deadline).
//
// onBudget is returned when the independent budget expires. It is a parameter
// rather than a fixed error so a hung handshake maps to the handshake
// classification and a hung wait maps to the authorization one.
//
// authorized selects whether `renew` is acceptable while the operation runs. It
// must be false before the first `authorize`: renewing an unopened window is
// exactly the bypass this ordering exists to prevent.
func (r *Runner) await(op func() error, budget time.Duration, authorized bool, onBudget error) error {
	done := make(chan error, 1)
	go func() { done <- op() }()

	var deadline <-chan time.Time
	if budget > 0 {
		timer := time.NewTimer(budget)
		defer timer.Stop()
		deadline = timer.C
	}

	ticker := time.NewTicker(WatchdogInterval)
	defer ticker.Stop()

	for {
		select {
		case err := <-done:
			return err

		case <-r.exit:
			r.teardown(done)
			return ErrParentGone

		case <-deadline:
			r.teardown(done)
			return onBudget

		case <-ticker.C:
			if authorized && r.gate.Expired() {
				r.teardown(done)
				return ErrExpired
			}

		case in, ok := <-r.incoming:
			if !ok {
				r.teardown(done)
				return ErrLinkClosed
			}
			if in.err != nil {
				r.teardown(done)
				return in.err
			}
			if in.msg == nil {
				r.teardown(done)
				return ErrProtocol
			}
			if !r.generationOK(in.msg) {
				r.teardown(done)
				return ErrGeneration
			}
			switch in.msg.Type {
			case protocol.TypeStop:
				r.teardown(done)
				return ErrStopped
			case protocol.TypeRenew:
				if !authorized {
					// Not an extension of anything: refuse rather than ignore.
					r.teardown(done)
					return ErrProtocol
				}
				if err := r.gate.Renew(in.msg.DeadlineMillis); err != nil {
					r.teardown(done)
					return ErrExpired
				}
			default:
				r.teardown(done)
				return ErrProtocol
			}
		}
	}
}

// teardown closes the engine and waits briefly for the in-flight operation to
// return. The process exits right after, so a slow library cannot leak a live
// socket past it.
func (r *Runner) teardown(done <-chan error) {
	r.stopEngine()
	if r.receive != nil {
		<-done
		return
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

// startPump begins the single reader goroutine. It is the only reader of the
// pipe: two readers would split frames.
//
// The pump blocks on delivery for a terminal error, so a genuine protocol
// violation is reported as `protocol` rather than being downgraded to `pipe`
// because the buffer happened to be full. `quit` is closed by Run on the way out
// so a pump waiting to deliver after an early exit cannot linger.
func (r *Runner) startPump() {
	ch := make(chan input, 1)
	quit := make(chan struct{})
	r.incoming = ch
	r.quit = quit
	r.pumpDone = make(chan struct{})

	go func() {
		defer close(r.pumpDone)
		defer close(ch)
		for {
			var payload []byte
			var err error
			if r.receive != nil {
				payload, err = r.receive()
			} else {
				payload, err = readFrame(r.link)
			}
			if err != nil {
				deliver(quit, ch, input{err: err})
				return
			}
			msg, err := protocol.Parse(payload)
			if r.receive != nil {
				clear(payload)
			}
			if err != nil {
				// A schema violation is terminal; never resynchronise.
				deliver(quit, ch, input{err: ErrProtocol})
				return
			}
			if !deliver(quit, ch, input{msg: msg}) {
				return
			}
		}
	}()
}

// deliver sends one input, giving up if the runner has already finished.
func deliver(quit <-chan struct{}, ch chan<- input, in input) bool {
	select {
	case ch <- in:
		return true
	case <-quit:
		return false
	}
}

// next blocks for one message, also honouring parent exit.
func (r *Runner) next() (input, bool) {
	select {
	case <-r.exit:
		return input{err: ErrParentGone}, false
	case in, ok := <-r.incoming:
		if !ok {
			return input{err: ErrLinkClosed}, false
		}
		return in, true
	}
}

// nextWithin bounds the wait for one message. It is used only for the
// post-`channel` authorization wait, so a timeout is classified as an
// authorization timeout rather than an expiry: no window was ever armed.
func (r *Runner) nextWithin(budget time.Duration) (input, bool) {
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-r.exit:
		return input{err: ErrParentGone}, false
	case <-timer.C:
		return input{err: ErrAuthorizeTimeout}, false
	case in, ok := <-r.incoming:
		if !ok {
			return input{err: ErrLinkClosed}, false
		}
		return in, true
	}
}

func (r *Runner) send(msg *protocol.Msg) bool {
	payload, err := protocol.Encode(msg)
	if err != nil {
		return false
	}
	if r.emit != nil {
		return r.emit(payload) == nil
	}
	return r.ctl.Send(payload) == nil
}

func (r *Runner) generationOK(msg *protocol.Msg) bool {
	return msg.SessionID == r.state.Config().SessionID && msg.RunID == r.state.Config().RunID
}

// exitFromErr maps a termination cause to a code, recording the classification
// once so the parent sees the underlying cause rather than the cascade.
func (r *Runner) exitFromErr(err error) ExitCode {
	switch {
	case errors.Is(err, ErrParentGone):
		r.markFailure(session.FailParentExit)
		return r.finish(ExitParentExit)
	case errors.Is(err, ErrAuthorizeTimeout):
		r.markFailure(session.FailStopRequested)
		return r.finish(ExitAuthorize)
	case errors.Is(err, ErrExpired), errors.Is(err, session.ErrLeaseExpired):
		r.markFailure(session.FailStopRequested)
		return r.finish(ExitExpired)
	case errors.Is(err, ErrStopped):
		if r.state != nil {
			r.state.Stop()
		}
		return r.finish(ExitStop)
	case errors.Is(err, ErrGeneration):
		r.markFailure(session.FailGeneration)
		return r.finish(ExitProtocol)
	case errors.Is(err, ErrProtocol):
		r.markFailure(session.FailProtocol)
		return r.finish(ExitProtocol)
	case errors.Is(err, ErrHandshake):
		r.markFailure(session.FailHandshake)
		return r.finish(ExitHandshake)
	case errors.Is(err, ErrEngine):
		r.markFailure(session.FailEngine)
		return r.finish(ExitEngine)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, ErrLinkClosed),
		errors.Is(err, ipc.ErrFrameEmpty), errors.Is(err, ipc.ErrFrameTooLarge),
		errors.Is(err, ipc.ErrFrameNotUTF8):
		r.markFailure(session.FailPipe)
		return r.finish(ExitPipe)
	}
	// Anything else from the pipe is a broken link, never a retry.
	r.markFailure(session.FailPipe)
	return r.finish(ExitPipe)
}

// exitFromState maps the state machine's terminal classification to a code.
func (r *Runner) exitFromState() ExitCode {
	failure := session.FailProtocol
	if r.state != nil {
		failure = r.state.Failure()
	}
	switch failure {
	case session.FailGeneration:
		return r.finish(ExitProtocol)
	case session.FailHandshake:
		return r.finish(ExitHandshake)
	case session.FailStopRequested:
		return r.finish(ExitStop)
	case session.FailEngine:
		return r.finish(ExitEngine)
	}
	return r.finish(ExitProtocol)
}

func (r *Runner) fail(err error, code ExitCode) ExitCode {
	switch {
	case errors.Is(err, ErrEngine):
		r.markFailure(session.FailEngine)
	case errors.Is(err, ErrHandshake):
		r.markFailure(session.FailHandshake)
	case errors.Is(err, ErrGeneration):
		r.markFailure(session.FailGeneration)
	default:
		r.markFailure(session.FailProtocol)
	}
	return r.finish(code)
}

func (r *Runner) markFailure(f session.Failure) {
	if r.state != nil {
		r.state.Fail(f)
	}
}

// isEngineContractErr reports whether err is one of this package's own control
// causes (as opposed to a library error, which must be classified by the call
// site).
func isEngineContractErr(err error) bool {
	switch {
	case errors.Is(err, ErrParentGone),
		errors.Is(err, ErrLinkClosed),
		errors.Is(err, ErrStopped),
		errors.Is(err, ErrExpired),
		errors.Is(err, ErrProtocol),
		errors.Is(err, ErrGeneration),
		errors.Is(err, ErrAuthorizeTimeout):
		return true
	}
	return false
}

// finish closes the engine and the link exactly once and returns the code. It
// also stops the pump so no goroutine is left waiting to deliver a frame.
func (r *Runner) finish(code ExitCode) ExitCode {
	r.quitOnce.Do(func() {
		if r.quit != nil {
			close(r.quit)
		}
	})
	r.stopEngine()
	if r.ctl != nil {
		_ = r.ctl.Close()
	}
	if r.receive != nil && r.pumpDone != nil {
		<-r.pumpDone
	}
	return code
}

func (r *Runner) stopEngine() {
	r.closeEngine.Do(func() {
		if r.engine != nil {
			_ = r.engine.Close()
		}
	})
}
