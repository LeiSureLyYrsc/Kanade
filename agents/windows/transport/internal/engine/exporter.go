package engine

import (
	"crypto/sha256"
)

// Channel-binding contract shared with the control plane
// (`contracts/session-activation-v1.md`).
//
// Both sidecars derive the same 32-byte digest from the TLS exporter of the one
// QUIC connection they share, and the supervisors sign that digest in the
// canonical activation message. Kanade only attests that the two participants
// agreed on one binding; it never attests which transport produced it, so the
// sidecar must still verify the binding it reports.
const (
	// ExporterLabel is the only exporter label this transport uses.
	ExporterLabel = "EXPORTER-Kanade-REM2-v1"

	// ALPN is the only application protocol either end offers. A peer that
	// negotiates anything else (including none) is refused.
	ALPN = "kanade-rem2-1"

	// ExporterLen is the fixed digest length: SHA-256 sized, 32 bytes.
	ExporterLen = 32
)

// ExporterContext is the exporter context for a session: the SHA-256 of the
// canonical lowercase session UUID text, exactly 32 bytes.
//
// It is derived, not chosen: the session id is already a fixed 36-character
// canonical UUID validated by the IPC layer, so hashing it gives both ends the
// same 32-byte context without transmitting anything extra and without letting a
// caller pick a context. Using the UUID text (not its 16 raw bytes) keeps the
// two ends unambiguous about what they bound themselves to, and a different
// session id can never collide with a truncated form.
func ExporterContext(sessionID string) [32]byte {
	return sha256.Sum256([]byte(sessionID))
}
