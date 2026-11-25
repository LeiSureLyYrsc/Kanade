package session

import (
	"errors"
)

var (
	// ErrLeaseExpired is the terminal "the confirmed deadline has passed" state.
	ErrLeaseExpired = errors.New("session: lease expired")
	// ErrGateUnarmed means a renewal arrived before any authorization.
	ErrGateUnarmed = errors.New("session: gate is not authorized")
	// ErrGateWindow means the requested deadline is not strictly in the future
	// or exceeds MaxWindowMillis.
	ErrGateWindow = errors.New("session: deadline outside the permitted window")
	// ErrGateOrder means a renewal did not move strictly forward, or arrived
	// after the old deadline had already passed.
	ErrGateOrder = errors.New("session: renewal is not a strictly later bounded deadline")
)

// MaxWindowMillis is the hard upper bound on any authorization window. A parent
// that asks for longer is refused; there is no flag, environment variable or
// peer message that can raise it.
const MaxWindowMillis uint64 = 90000
