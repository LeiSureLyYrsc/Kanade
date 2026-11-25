package session

import (
	"errors"
)

// ErrNoEngine is returned by a build without a reviewed transport library.
var ErrNoEngine = errors.New("session: no reviewed transport engine is linked into this build")

// Policy is what the transport engine is allowed to do. It is built once and is
// never mutable afterwards.
type Policy struct {
	Config Config
	// Gate is the independent local authorization window. The engine must consult
	// Gate.Active() before every write and stop relaying the moment it returns
	// false. A refusal must never be "logged and retried later".
	Gate *Gate
}

// Engine is the reviewed transport-library seam.
//
// Exactly one implementation may be active in a build. A build with no engine
// must refuse to run: there is no fallback transport, no ad-hoc encryption and no
// plaintext mode.
//
// The concrete library is chosen and reviewed in the transport-library lane. This
// interface fixes only the ordering and the safety properties the IPC contract
// depends on:
//
//	Preflight -> no accept, no dial, no application byte; prepares key material
//	             and may reserve sockets.
//	Start     -> performs the encrypted handshake and returns only after peer
//	             identity and the full TLS/QUIC handshake verified. A host
//	             supervisor may accept here because `prepared` has already been
//	             reported; a client may dial. No group listen, no forwarding.
//	Exporter  -> valid only after Start returned nil.
//	Ready     -> binds and listens the fixed six-port group. Called only after
//	             `authorize`, i.e. after both ends activated. No other port, no
//	             retry on another port, whole-group rollback on conflict.
//	Serve     -> relays until the gate closes or Close is called; preserves TCP
//	             half-close and UDP message boundaries.
//
// Implementations must never widen the target address/port set, never dial
// anything the policy did not name and never persist seed or key material.
type Engine interface {
	// Preflight prepares key material and reserved sockets.
	Preflight(policy Policy) error
	// Start performs the verified handshake and returns nil only when the peer is
	// authenticated and the handshake completed.
	Start() error
	// Exporter returns the exporter of the one connection.
	Exporter() ([32]byte, error)
	// Ready binds and listens the fixed six-port group for this session.
	Ready() error
	// Serve relays until the run ends.
	Serve() error
	// Close tears down sockets and streams; idempotent.
	Close() error
}

// EngineFactory builds the engine for one process. A nil factory means this build
// has no reviewed transport and must exit with FailEngine.
type EngineFactory func() (Engine, error)
