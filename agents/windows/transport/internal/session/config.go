package session

import (
	"errors"
	"net/netip"
)

// Role is the fixed role of this end. It never changes for the lifetime of a
// process, and the two ends must disagree about it.
type Role string

const (
	RoleClient Role = "client"
	RoleHost   Role = "host"
)

// Config is the immutable bootstrap of one sidecar process. It is built once
// from the `start` message plus the process's own arguments; nothing may mutate
// it afterwards.
type Config struct {
	SessionID string
	RunID     string
	Role      Role
	LocalAddr netip.AddrPort
	PeerAddr  netip.AddrPort
	LocalSeed [32]byte
	PeerKey   [32]byte
}

// Validate re-checks the bootstrap before the engine touches anything.
func (c Config) Validate() error {
	if !IsUUID(c.SessionID) || !IsUUID(c.RunID) {
		return errors.New("session: session/run id is not a canonical UUID")
	}
	if c.Role != RoleClient && c.Role != RoleHost {
		return errors.New("session: role must be client or host")
	}
	if !ValidManagedAddr(c.LocalAddr) || !ValidManagedAddr(c.PeerAddr) {
		return errors.New("session: addresses must be numeric IPv4:port")
	}
	if c.LocalSeed == ([32]byte{}) || c.PeerKey == ([32]byte{}) {
		return errors.New("session: keys must be 32 non-zero raw bytes")
	}
	return nil
}

// IsUUID reports the one accepted UUID spelling: canonical lowercase with
// hyphens. No braces, no uppercase, no version-specific relaxation.
func IsUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			c := s[i]
			if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// ValidManagedAddr refuses unspecified, multicast and non-IPv4 addresses. A
// managed session never uses a wildcard, a name or port 0.
func ValidManagedAddr(ap netip.AddrPort) bool {
	addr := ap.Addr()
	if !addr.IsValid() || !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	return ap.Port() != 0
}
