// Package engine is the reviewed transport-library implementation of
// session.Engine.
//
// The only transport is QUIC (github.com/quic-go/quic-go, pinned in go.mod) over
// an explicitly bound numeric IPv4 UDP tuple. TLS 1.3 with mutual, pre-shared
// Ed25519 identity keys is the only authentication; the channel binding handed
// to the control plane is the TLS exporter of that one connection. There is no
// fallback transport, no plaintext mode, no ad-hoc encryption and no proxy
// discovery.
//
// The implementation is compiled only when the `kanade_transport` build tag is
// set, so a default `go build` still produces the refusing binary the IPC
// contract expects. Enabling the tag is a release decision, not a code change.
package engine

import "errors"

var (
	// ErrNotBuilt means this binary was compiled without a transport library.
	ErrNotBuilt = errors.New("engine: built without a reviewed transport library")
	// ErrClosed means the engine has already been shut down.
	ErrClosed = errors.New("engine: closed")
	// ErrOrder means a lifecycle call arrived out of order or twice.
	ErrOrder = errors.New("engine: lifecycle call out of order")
	// ErrConfig means the immutable policy is unusable; nothing was opened.
	ErrConfig = errors.New("engine: policy refused")
	// ErrNotAuthorized means the independent local gate is not live. No socket
	// is bound, nothing is dialled and nothing is sent in this state.
	ErrNotAuthorized = errors.New("engine: not authorized by the local gate")
	// ErrSocket means a fixed local endpoint could not be bound or a target
	// could not be reached; the whole port group has been rolled back.
	ErrSocket = errors.New("engine: socket failure")
	// ErrHandshake means the verified handshake did not complete or produced an
	// identity, version, ALPN, 0-RTT or endpoint result we refuse.
	ErrHandshake = errors.New("engine: handshake did not verify")
	// ErrDatagrams means the peer did not enable RFC 9221 datagrams, without
	// which the UDP mapping cannot be carried at all.
	ErrDatagrams = errors.New("engine: peer does not support QUIC datagrams")
	// ErrEndpoint means the connection did not land on the exact agreed tuple.
	ErrEndpoint = errors.New("engine: connection is not on the agreed endpoint")
	// ErrPeerReady means the peer's data-plane half did not become ready inside
	// the bounded window, so this end must not advertise readiness.
	ErrPeerReady = errors.New("engine: peer data-plane did not become ready")
	// ErrSelector means a port/stream selector outside the enumerated set.
	ErrSelector = errors.New("engine: selector is not an allowed GameStream port")
	// ErrOversize means a datagram is larger than the one native GameStream
	// envelope this transport is allowed to carry.
	ErrOversize = errors.New("engine: datagram exceeds the native envelope")
	// ErrEnvelope means an encapsulated frame was malformed; it is dropped.
	ErrEnvelope = errors.New("engine: malformed encapsulation frame")
	// ErrIDExhausted means the per-connection message id space ran out. The
	// association must end; ids are never reused, because a reused id could join
	// a fragment of one native datagram to another.
	ErrIDExhausted = errors.New("engine: message id space exhausted")
)
