//go:build !windows

package session

import (
	"sync/atomic"
	"time"
)

// SystemClock is the non-Windows test fallback. The product sidecar is Windows
// x64 only; CI elsewhere exercises only framing and state-machine logic.
type SystemClock struct {
	base    time.Time
	elapsed atomic.Uint64
}

// NewSystemClock starts at zero.
func NewSystemClock() *SystemClock { return &SystemClock{base: time.Now()} }

// Ticks returns non-decreasing milliseconds since construction.
func (c *SystemClock) Ticks() uint64 {
	ms := uint64(time.Since(c.base) / time.Millisecond)
	for {
		current := c.elapsed.Load()
		if ms <= current {
			return current
		}
		if c.elapsed.CompareAndSwap(current, ms) {
			return ms
		}
	}
}
