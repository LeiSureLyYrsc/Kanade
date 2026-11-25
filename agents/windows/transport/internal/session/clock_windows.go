//go:build windows

package session

import (
	"syscall"
)

// SystemClock reads GetTickCount64: milliseconds since boot, and it keeps
// counting while the machine is suspended. Both ends use the same scale, so a
// parent-supplied absolute deadline is directly comparable here.
type SystemClock struct {
	proc *syscall.LazyProc
}

// NewSystemClock binds GetTickCount64.
func NewSystemClock() *SystemClock {
	return &SystemClock{proc: syscall.NewLazyDLL("kernel32.dll").NewProc("GetTickCount64")}
}

// Ticks returns milliseconds since boot.
func (c *SystemClock) Ticks() uint64 {
	r1, _, _ := c.proc.Call()
	return uint64(r1)
}
