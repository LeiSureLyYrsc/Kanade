package session

import (
	"errors"
	"net/netip"
	"testing"
)

func testConfig(t *testing.T) Config {
	t.Helper()
	var seed, key [32]byte
	seed[0] = 1
	key[0] = 2
	return Config{
		SessionID: "3f1a0f5e-0c1b-4f2e-9a77-0d1e2c3b4a59",
		RunID:     "8c9d0b1a-2e3f-4a5b-8c9d-0e1f2a3b4c5d",
		Role:      RoleHost,
		LocalAddr: netip.MustParseAddrPort("127.0.0.1:47989"),
		PeerAddr:  netip.MustParseAddrPort("10.1.2.3:47989"),
		LocalSeed: seed,
		PeerKey:   key,
	}
}

func TestConfigValidate(t *testing.T) {
	if err := testConfig(t).Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := []func(*Config){
		func(c *Config) { c.SessionID = "not-a-uuid" },
		func(c *Config) { c.RunID = "" },
		func(c *Config) { c.Role = "peer" },
		func(c *Config) { c.LocalAddr = netip.MustParseAddrPort("0.0.0.0:47989") },
		func(c *Config) { c.PeerAddr = netip.MustParseAddrPort("[::1]:47989") },
		func(c *Config) { c.LocalSeed = [32]byte{} },
		func(c *Config) { c.PeerKey = [32]byte{} },
	}
	for i, mutate := range bad {
		cfg := testConfig(t)
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("case %d: invalid config accepted", i)
		}
	}
}

func TestGateArmWindow(t *testing.T) {
	clock := &ManualClock{}
	clock.Set(1000)
	g := NewGate(clock)

	if err := g.Arm(1000); !errors.Is(err, ErrGateWindow) {
		t.Fatalf("deadline == now must be refused, got %v", err)
	}
	if err := g.Arm(1000 + MaxWindowMillis + 1); !errors.Is(err, ErrGateWindow) {
		t.Fatalf("deadline beyond 90 s must be refused, got %v", err)
	}
	if err := g.Arm(1000 + MaxWindowMillis); err != nil {
		t.Fatalf("deadline at 90 s must be accepted: %v", err)
	}
	if err := g.Arm(2000); !errors.Is(err, ErrGateOrder) {
		t.Fatalf("second arm must be refused, got %v", err)
	}
}

func TestGateRenewStrictlyLater(t *testing.T) {
	clock := &ManualClock{}
	clock.Set(5000)
	g := NewGate(clock)
	if err := g.Arm(5000 + 30000); err != nil {
		t.Fatal(err)
	}
	if err := g.Renew(5000 + 30000); !errors.Is(err, ErrGateOrder) {
		t.Fatalf("same deadline must be refused, got %v", err)
	}
	if err := g.Renew(5000 + 20000); !errors.Is(err, ErrGateOrder) {
		t.Fatalf("earlier deadline must be refused, got %v", err)
	}
	if err := g.Renew(5000 + MaxWindowMillis + 1); !errors.Is(err, ErrGateOrder) {
		t.Fatalf("renew beyond 90 s must be refused, got %v", err)
	}
	if err := g.Renew(5000 + 45000); err != nil {
		t.Fatalf("valid renewal refused: %v", err)
	}
	if got := g.Remaining(); got != 45000 {
		t.Fatalf("remaining: %d", got)
	}
}

func TestGateRenewBeforeArmIsRefused(t *testing.T) {
	g := NewGate(&ManualClock{})
	if err := g.Renew(1000); !errors.Is(err, ErrGateUnarmed) {
		t.Fatalf("renew before arm must be ErrGateUnarmed, got %v", err)
	}
	if g.Active() {
		t.Fatal("an unarmed gate must never be active")
	}
}

func TestGateDeadlineComesFromOurClock(t *testing.T) {
	// A parent whose clock is ahead asks for a deadline far beyond our span.
	// Arm refuses on our own measurement, not on the parent's claim.
	clock := &ManualClock{}
	clock.Set(0)
	g := NewGate(clock)
	if err := g.Arm(10_000_000); !errors.Is(err, ErrGateWindow) {
		t.Fatalf("a deadline 10000 s out must be refused, got %v", err)
	}
}

func TestGateExpiryIsTerminal(t *testing.T) {
	clock := &ManualClock{}
	clock.Set(0)
	g := NewGate(clock)
	if err := g.Arm(1000); err != nil {
		t.Fatal(err)
	}
	clock.Set(1000)
	if !g.Expired() {
		t.Fatal("gate must be expired at the deadline")
	}
	if err := g.Renew(5000); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("renewal after expiry must fail with ErrLeaseExpired, got %v", err)
	}
	if g.Active() {
		t.Fatal("expired gate must never be active again")
	}
}

func TestGateSuspendBehaviour(t *testing.T) {
	// GetTickCount64 keeps counting through suspend, so a jump is exactly what a
	// sleep looks like. The window must close, not extend.
	clock := &ManualClock{}
	g := NewGate(clock)
	if err := g.Arm(60000); err != nil {
		t.Fatal(err)
	}
	clock.Advance(3600_000) // one hour suspended
	if g.Active() {
		t.Fatal("a suspended window must be closed")
	}
	if err := g.Renew(clock.Ticks() + 60000); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("no renewal may revive a suspended-expired gate, got %v", err)
	}
}

func advanceToPrepared(t *testing.T, state *State) {
	t.Helper()
	if err := state.MarkBound(); err != nil {
		t.Fatalf("bound: %v", err)
	}
	if err := state.MarkPrepared(); err != nil {
		t.Fatalf("prepared: %v", err)
	}
}

func TestStateRequiredOrder(t *testing.T) {
	state, err := NewState(testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	gate := NewGate(&ManualClock{})

	if state.Phase() != PhaseBoot {
		t.Fatalf("phase: %v", state.Phase())
	}
	// Cannot prepare before binding.
	if err := state.MarkPrepared(); err == nil {
		t.Fatal("prepared before bound must fail")
	}

	state, _ = NewState(testConfig(t))
	if err := state.MarkBound(); err != nil {
		t.Fatal(err)
	}
	if err := state.MarkPrepared(); err != nil {
		t.Fatal(err)
	}
	if err := state.MarkPrepared(); err == nil {
		t.Fatal("a second prepared must fail closed")
	}

	// `channel` requires `prepared`.
	state, _ = NewState(testConfig(t))
	if err := state.MarkChannelled(); err == nil {
		t.Fatal("channel before prepared must fail")
	}

	// `authorize` requires `channel`. This is the ordering the deadlock fix
	// depends on.
	state, _ = NewState(testConfig(t))
	advanceToPrepared(t, state)
	if err := state.Authorize(60_000, gate); err == nil {
		t.Fatal("authorize before channel must be refused")
	}

	// `ready` requires authorize.
	state, _ = NewState(testConfig(t))
	advanceToPrepared(t, state)
	if err := state.MarkChannelled(); err != nil {
		t.Fatal(err)
	}
	if err := state.MarkReady(gate); err == nil {
		t.Fatal("ready before authorize must be refused")
	}
}

func TestStateFullOrder(t *testing.T) {
	clock := &ManualClock{}
	clock.Set(1000)
	state, _ := NewState(testConfig(t))
	gate := NewGate(clock)
	advanceToPrepared(t, state)
	if err := state.MarkChannelled(); err != nil {
		t.Fatal(err)
	}
	if err := state.Authorize(1000+30_000, gate); err != nil {
		t.Fatal(err)
	}
	if err := state.MarkReady(gate); err != nil {
		t.Fatal(err)
	}
	if state.Phase() != PhaseReady {
		t.Fatalf("phase: %v", state.Phase())
	}
	if !state.Alive(gate) {
		t.Fatal("ready state inside its window must be alive")
	}
}

func TestStateNoForwardingBeforeAuthorize(t *testing.T) {
	// After `channel` (handshake done, exporter sent) but before `authorize`,
	// the process must still be unable to relay.
	clock := &ManualClock{}
	clock.Set(1000)
	state, _ := NewState(testConfig(t))
	gate := NewGate(clock)
	advanceToPrepared(t, state)
	if err := state.MarkChannelled(); err != nil {
		t.Fatal(err)
	}
	if state.Alive(gate) {
		t.Fatal("must not be alive before authorize")
	}
	if state.Phase() != PhaseChannelled {
		t.Fatalf("phase: %v", state.Phase())
	}
	if err := state.MarkReady(gate); err == nil {
		t.Fatal("ready without authorize must be refused")
	}
}

func TestStateAuthorizeOnlyOnce(t *testing.T) {
	clock := &ManualClock{}
	clock.Set(1000)
	state, _ := NewState(testConfig(t))
	gate := NewGate(clock)
	advanceToPrepared(t, state)
	_ = state.MarkChannelled()
	if err := state.Authorize(1000+30_000, gate); err != nil {
		t.Fatal(err)
	}
	if err := state.Authorize(1000+60_000, gate); err == nil {
		t.Fatal("a second authorize must fail closed, not extend the window")
	}
}

func TestStateGenerationBinding(t *testing.T) {
	state, err := NewState(testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := state.CheckGeneration("11111111-1111-4111-8111-111111111111", testConfig(t).RunID); err == nil {
		t.Fatal("a different session id must be refused")
	}
	if state.Failure() != FailGeneration {
		t.Fatalf("failure: %v", state.Failure())
	}
}

func TestStateStopIsTerminal(t *testing.T) {
	state, _ := NewState(testConfig(t))
	state.Stop()
	if state.Phase() != PhaseStopped {
		t.Fatalf("phase: %v", state.Phase())
	}
	state.Fail(FailEngine)
	if state.Phase() != PhaseStopped {
		t.Fatal("a late failure must not overwrite the stop classification")
	}
}
