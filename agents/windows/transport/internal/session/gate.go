package session

import (
	"sync"
)

// Clock is the suspend-aware millisecond clock. On Windows this must be
// GetTickCount64: it keeps counting through sleep/hibernate, so a suspended
// machine cannot make a lease outlive its real window. Wall-clock time is never
// used for a deadline.
type Clock interface {
	// Ticks returns non-decreasing milliseconds since boot.
	Ticks() uint64
}

// Gate is the independent local authorization window.
//
// The parent sends an absolute GetTickCount64 deadline. This process re-checks it
// against its own clock and its own hard cap, so a slow, replayed or lying parent
// cannot stretch the window, and a renewal can never move the deadline backwards
// or revive an expired one.
//
// The gate is **not** a bootstrap/connection timeout and it grants nothing before
// `authorize`: an unarmed gate is inactive. It exists only to limit how long an
// already-authorized run may keep relaying.
type Gate struct {
	mu       sync.Mutex
	clock    Clock
	armed    bool
	deadline uint64
	expired  bool
}

// NewGate builds an unarmed gate.
func NewGate(clock Clock) *Gate { return &Gate{clock: clock} }

// Arm accepts the first authorization. The deadline must be strictly in the
// future and at most MaxWindowMillis ahead of this process's own clock.
func (g *Gate) Arm(deadline uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.armed || g.expired {
		return ErrGateOrder
	}
	now := g.clock.Ticks()
	if deadline <= now || deadline-now > MaxWindowMillis {
		return ErrGateWindow
	}
	g.armed = true
	g.deadline = deadline
	return nil
}

// Renew moves the deadline strictly forward, only while the old deadline is still
// live, and only within the bounded window measured from now.
func (g *Gate) Renew(deadline uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.armed {
		return ErrGateUnarmed
	}
	if g.expired {
		// Expiry is terminal: a renewal of a latched-expired gate must report
		// the lease state, never an ordering problem, so callers cannot
		// mistake it for a pre-authorization renew.
		return ErrLeaseExpired
	}
	now := g.clock.Ticks()
	if now >= g.deadline {
		g.expired = true
		return ErrLeaseExpired
	}
	if deadline <= g.deadline || deadline-now > MaxWindowMillis {
		return ErrGateOrder
	}
	g.deadline = deadline
	return nil
}

// Active reports whether relaying is currently permitted. The engine consults it
// on every write, so expiry closes the path immediately instead of waiting for a
// timer.
func (g *Gate) Active() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.armed || g.expired {
		return false
	}
	if g.clock.Ticks() >= g.deadline {
		g.expired = true
		return false
	}
	return true
}

// Expired reports the terminal state, latching it on the way out so a later
// renewal cannot revive the gate.
func (g *Gate) Expired() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.expired {
		return true
	}
	if g.armed && g.clock.Ticks() >= g.deadline {
		g.expired = true
	}
	return g.expired
}

// Remaining is milliseconds left, or 0 once terminal.
func (g *Gate) Remaining() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.armed || g.expired {
		return 0
	}
	now := g.clock.Ticks()
	if now >= g.deadline {
		g.expired = true
		return 0
	}
	return g.deadline - now
}

// ManualClock is the deterministic test clock.
type ManualClock struct {
	mu sync.Mutex
	ms uint64
}

// Ticks returns the manual time.
func (c *ManualClock) Ticks() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ms
}

// Advance moves the clock forward.
func (c *ManualClock) Advance(ms uint64) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ms += ms
	return c.ms
}

// Set moves the clock to an absolute value, never backwards.
func (c *ManualClock) Set(ms uint64) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ms > c.ms {
		c.ms = ms
	}
	return c.ms
}
