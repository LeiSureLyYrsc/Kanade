// Package protocol defines the strict, versioned JSON messages exchanged over the
// Kanade sidecar named pipe (`windows-sidecar-ipc-v1`).
//
// Rules enforced here, before any state machine sees a message:
//   - the payload is one JSON **object** (arrays and scalars are refused);
//   - no duplicate keys (a second spelling of a key is never silently merged);
//   - no unknown keys and no missing keys: the key set is exact per type;
//   - `version` is the JSON integer 1, never "1", 1.0 or true;
//   - `session_id`/`run_id` are canonical lowercase UUIDs;
//   - `local`/`peer` are numeric IPv4:port;
//   - seeds, public keys and exporters are standard base64, padded, exactly 32
//     raw bytes, in the one canonical spelling;
//   - `deadline_ms` is a decimal JSON integer with no sign, never a float or a
//     string.
//
// Every violation is a content-free classification; payload text (which can carry
// a seed or an exporter) is never echoed into an error.
package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strconv"
)

// Version is the only protocol version. Anything else fails closed.
const Version = 1

// Role is the fixed per-end role of one sidecar process.
type Role string

const (
	RoleClient Role = "client"
	RoleHost   Role = "host"
)

// Message types. Parent -> sidecar: start, authorize, renew, stop.
// Sidecar -> parent: prepared, ready, channel.
const (
	TypeStart     = "start"
	TypePrepared  = "prepared"
	TypeReady     = "ready"
	TypeChannel   = "channel"
	TypeAuthorize = "authorize"
	TypeRenew     = "renew"
	TypeStop      = "stop"
)

// Code is a fixed failure classification. It never contains payload text.
type Code string

const (
	CodeSyntax    Code = "syntax"
	CodeType      Code = "type"
	CodeMissing   Code = "missing_field"
	CodeUnknown   Code = "unknown_field"
	CodeDuplicate Code = "duplicate_field"
	CodeVersion   Code = "version"
	CodeValue     Code = "value"
)

// Violation is the single error type returned for a rejected message.
type Violation struct {
	Code Code
}

func (v *Violation) Error() string { return "protocol: " + string(v.Code) }

func fail(code Code) error { return &Violation{Code: code} }

// Msg is one decoded message. Only the fields that belong to the message type are
// populated; Parse refuses anything else on the wire.
type Msg struct {
	Type           string
	Version        int
	SessionID      string
	RunID          string
	Role           Role
	LocalAddr      netip.AddrPort
	PeerAddr       netip.AddrPort
	LocalSeed      [32]byte
	PeerKey        [32]byte
	Exporter       [32]byte
	DeadlineMillis uint64
}

// IsParentType reports whether the parent may send this type.
func IsParentType(t string) bool {
	switch t {
	case TypeStart, TypeAuthorize, TypeRenew, TypeStop:
		return true
	}
	return false
}

// IsProcessType reports whether the sidecar process may send this type.
func IsProcessType(t string) bool {
	switch t {
	case TypePrepared, TypeReady, TypeChannel:
		return true
	}
	return false
}

// keysFor is the exact key set of each message type.
func keysFor(t string) (map[string]struct{}, bool) {
	common := []string{"type", "version", "session_id", "run_id"}
	var extra []string
	switch t {
	case TypeStart:
		// `local` and `peer` are the agreed wire names: numeric IPv4:port
		// strings, never a name, never a wildcard.
		extra = []string{"role", "local", "peer", "local_seed", "peer_key"}
	case TypePrepared, TypeReady, TypeStop:
		// no extra fields
	case TypeChannel:
		extra = []string{"exporter"}
	case TypeAuthorize, TypeRenew:
		extra = []string{"deadline_ms"}
	default:
		return nil, false
	}
	out := make(map[string]struct{}, len(common)+len(extra))
	for _, k := range common {
		out[k] = struct{}{}
	}
	for _, k := range extra {
		out[k] = struct{}{}
	}
	return out, true
}

// Parse decodes and strictly validates one message.
func Parse(payload []byte) (*Msg, error) {
	fields, err := decodeObject(payload)
	if err != nil {
		return nil, err
	}
	typ, err := asString(fields, "type")
	if err != nil {
		return nil, err
	}
	want, ok := keysFor(typ)
	if !ok {
		return nil, fail(CodeType)
	}
	for key := range fields {
		if _, allowed := want[key]; !allowed {
			return nil, fail(CodeUnknown)
		}
	}
	if len(fields) != len(want) {
		return nil, fail(CodeMissing)
	}

	version, err := asUint(fields, "version")
	if err != nil {
		return nil, err
	}
	if version != Version {
		return nil, fail(CodeVersion)
	}
	sessionID, err := asString(fields, "session_id")
	if err != nil {
		return nil, err
	}
	if !IsUUID(sessionID) {
		return nil, fail(CodeValue)
	}
	runID, err := asString(fields, "run_id")
	if err != nil {
		return nil, err
	}
	if !IsUUID(runID) {
		return nil, fail(CodeValue)
	}

	msg := &Msg{Type: typ, Version: Version, SessionID: sessionID, RunID: runID}

	switch typ {
	case TypeStart:
		role, err := asString(fields, "role")
		if err != nil {
			return nil, err
		}
		if Role(role) != RoleClient && Role(role) != RoleHost {
			return nil, fail(CodeValue)
		}
		msg.Role = Role(role)
		localRaw, err := asString(fields, "local")
		if err != nil {
			return nil, err
		}
		local, ok := parseAddr(localRaw)
		if !ok {
			return nil, fail(CodeValue)
		}
		msg.LocalAddr = local
		peerRaw, err := asString(fields, "peer")
		if err != nil {
			return nil, err
		}
		peer, ok := parseAddr(peerRaw)
		if !ok {
			return nil, fail(CodeValue)
		}
		msg.PeerAddr = peer
		seedRaw, err := asString(fields, "local_seed")
		if err != nil {
			return nil, err
		}
		seed, ok := canonical32(seedRaw)
		if !ok {
			return nil, fail(CodeValue)
		}
		msg.LocalSeed = seed
		keyRaw, err := asString(fields, "peer_key")
		if err != nil {
			return nil, err
		}
		key, ok := canonical32(keyRaw)
		if !ok {
			return nil, fail(CodeValue)
		}
		msg.PeerKey = key
	case TypeChannel:
		raw, err := asString(fields, "exporter")
		if err != nil {
			return nil, err
		}
		exporter, ok := canonical32(raw)
		if !ok {
			return nil, fail(CodeValue)
		}
		msg.Exporter = exporter
	case TypeAuthorize, TypeRenew:
		deadline, err := asUint(fields, "deadline_ms")
		if err != nil {
			return nil, err
		}
		if deadline == 0 {
			return nil, fail(CodeValue)
		}
		msg.DeadlineMillis = deadline
	}

	return msg, nil
}

// Encode serialises one message and re-parses it with Parse, so a local bug can
// never put a frame on the wire that this process would itself reject.
func Encode(msg *Msg) ([]byte, error) {
	if msg == nil {
		return nil, fail(CodeType)
	}
	wire := map[string]any{
		"type":       msg.Type,
		"version":    Version,
		"session_id": msg.SessionID,
		"run_id":     msg.RunID,
	}
	switch msg.Type {
	case TypeStart:
		wire["role"] = string(msg.Role)
		wire["local"] = msg.LocalAddr.String()
		wire["peer"] = msg.PeerAddr.String()
		wire["local_seed"] = base64.StdEncoding.EncodeToString(msg.LocalSeed[:])
		wire["peer_key"] = base64.StdEncoding.EncodeToString(msg.PeerKey[:])
	case TypePrepared, TypeReady, TypeStop:
	case TypeChannel:
		wire["exporter"] = base64.StdEncoding.EncodeToString(msg.Exporter[:])
	case TypeAuthorize, TypeRenew:
		wire["deadline_ms"] = msg.DeadlineMillis
	default:
		return nil, fail(CodeType)
	}
	out, err := json.Marshal(wire)
	if err != nil {
		return nil, fail(CodeValue)
	}
	if _, err := Parse(out); err != nil {
		return nil, err
	}
	return out, nil
}

// NewPrepared / NewReady / NewChannel build the three sidecar-to-parent frames.
func NewPrepared(sessionID, runID string) *Msg {
	return &Msg{Type: TypePrepared, Version: Version, SessionID: sessionID, RunID: runID}
}

func NewReady(sessionID, runID string) *Msg {
	return &Msg{Type: TypeReady, Version: Version, SessionID: sessionID, RunID: runID}
}

func NewChannel(sessionID, runID string, exporter [32]byte) *Msg {
	return &Msg{
		Type:      TypeChannel,
		Version:   Version,
		SessionID: sessionID,
		RunID:     runID,
		Exporter:  exporter,
	}
}

// NewAuthorize / NewRenew are convenience builders for the parent side.
func NewAuthorize(sessionID, runID string, deadline uint64) *Msg {
	return &Msg{Type: TypeAuthorize, Version: Version, SessionID: sessionID, RunID: runID, DeadlineMillis: deadline}
}

func NewRenew(sessionID, runID string, deadline uint64) *Msg {
	return &Msg{Type: TypeRenew, Version: Version, SessionID: sessionID, RunID: runID, DeadlineMillis: deadline}
}

// decodeObject reads exactly one JSON object with no duplicate keys and no
// trailing data.
func decodeObject(payload []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, fail(CodeSyntax)
	}
	open, ok := tok.(json.Delim)
	if !ok || open != '{' {
		return nil, fail(CodeSyntax)
	}
	fields := make(map[string]json.RawMessage, 8)
	for {
		tok, err = dec.Token()
		if err != nil {
			return nil, fail(CodeSyntax)
		}
		if delim, ok := tok.(json.Delim); ok {
			if delim == '}' {
				break
			}
			// A nested delimiter where a key belongs is never valid here.
			return nil, fail(CodeSyntax)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fail(CodeSyntax)
		}
		if _, exists := fields[key]; exists {
			return nil, fail(CodeDuplicate)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fail(CodeSyntax)
		}
		fields[key] = raw
	}
	// Anything but EOF here is trailing data: `{...}{...}`, `{...} x`, etc.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fail(CodeSyntax)
	}
	return fields, nil
}

func asString(fields map[string]json.RawMessage, key string) (string, error) {
	raw, ok := fields[key]
	if !ok {
		return "", fail(CodeMissing)
	}
	if len(raw) == 0 || raw[0] != '"' {
		return "", fail(CodeType)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fail(CodeType)
	}
	return s, nil
}

// asUint accepts only an unquoted run of decimal digits with no sign and no
// leading zero, so `1`, `01`, `+1`, `1.0` and `"1"` are all distinguishable.
func asUint(fields map[string]json.RawMessage, key string) (uint64, error) {
	raw, ok := fields[key]
	if !ok {
		return 0, fail(CodeMissing)
	}
	if len(raw) == 0 {
		return 0, fail(CodeType)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fail(CodeType)
		}
	}
	if len(raw) > 1 && raw[0] == '0' {
		return 0, fail(CodeValue)
	}
	value, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil {
		return 0, fail(CodeValue)
	}
	return value, nil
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

func canonical32(s string) ([32]byte, bool) {
	var out [32]byte
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return out, false
	}
	// The only accepted spelling: re-encoding must reproduce the input. This
	// refuses padding variants, embedded whitespace and non-zero trailing bits.
	if base64.StdEncoding.EncodeToString(raw) != s {
		return out, false
	}
	copy(out[:], raw)
	return out, true
}

func parseAddr(s string) (netip.AddrPort, bool) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, false
	}
	addr := ap.Addr()
	if !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.AddrPort{}, false
	}
	if ap.Port() == 0 {
		return netip.AddrPort{}, false
	}
	return ap, true
}
