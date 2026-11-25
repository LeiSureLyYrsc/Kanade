package protocol

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
)

const (
	sid = "3f1a0f5e-0c1b-4f2e-9a77-0d1e2c3b4a59"
	rid = "8c9d0b1a-2e3f-4a5b-8c9d-0e1f2a3b4c5d"
)

// b64 spells 32 identical bytes in the canonical padded standard base64 form.
func b64(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func startJSON() string {
	return `{"type":"start","version":1,"session_id":"` + sid + `","run_id":"` + rid + `",` +
		`"role":"client","local":"127.0.0.1:47984","peer":"10.0.0.7:47984",` +
		`"local_seed":"` + b64(1) + `","peer_key":"` + b64(2) + `"}`
}

func TestParseStart(t *testing.T) {
	msg, err := Parse([]byte(startJSON()))
	if err != nil {
		t.Fatalf("valid start rejected: %v", err)
	}
	if msg.Type != TypeStart || msg.Role != RoleClient {
		t.Fatalf("unexpected message: %+v", msg)
	}
	if msg.LocalAddr.String() != "127.0.0.1:47984" {
		t.Fatalf("local addr: %s", msg.LocalAddr)
	}
	if msg.LocalSeed[0] != 1 || msg.PeerKey[0] != 2 {
		t.Fatal("keys decoded incorrectly")
	}
}

func TestRejectNonObjectAndTrailingData(t *testing.T) {
	for _, in := range []string{
		`[]`,
		`"start"`,
		`1`,
		`null`,
		`{}`,
		`{"type":"stop","version":1,"session_id":"` + sid + `","run_id":"` + rid + `"]}}`,
		`{"type":"stop","version":1,"session_id":"` + sid + `","run_id":"` + rid + `"} {}`,
		``,
		`   `,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Fatalf("must reject %q", in)
		}
	}
}

func TestRejectDuplicateKeys(t *testing.T) {
	body := `{"type":"stop","version":1,"session_id":"` + sid + `","run_id":"` + rid + `"}`
	dup := strings.Replace(body, `"type":"stop"`, `"type":"stop","type":"stop"`, 1)
	_, err := Parse([]byte(dup))
	v, ok := err.(*Violation)
	if !ok || v.Code != CodeDuplicate {
		t.Fatalf("want duplicate_field, got %v", err)
	}
}

func TestRejectUnknownAndMissingFields(t *testing.T) {
	cases := map[string]Code{
		`{"type":"stop","version":1,"session_id":"` + sid + `","run_id":"` + rid + `","extra":1}`:     CodeUnknown,
		`{"type":"stop","version":1,"session_id":"` + sid + `"}`:                                       CodeMissing,
		`{"type":"prepared","version":1,"session_id":"` + sid + `","run_id":"` + rid + `","x":1}`:      CodeUnknown,
		`{"type":"ready","version":1,"session_id":"` + sid + `","run_id":"` + rid + `","deadline_ms":5}`: CodeUnknown,
	}
	for in, want := range cases {
		_, err := Parse([]byte(in))
		v, ok := err.(*Violation)
		if !ok || v.Code != want {
			t.Fatalf("input %s: want %s, got %v", in, want, err)
		}
	}
}

func TestRejectLegacyAddressFieldNames(t *testing.T) {
	// `local_addr`/`peer_addr` are not the agreed names and must not be accepted
	// silently: that would be two spellings of the same field.
	legacy := strings.Replace(startJSON(), `"local":`, `"local_addr":`, 1)
	if _, err := Parse([]byte(legacy)); err == nil {
		t.Fatal("local_addr must be refused")
	}
	legacy = strings.Replace(startJSON(), `"peer":`, `"peer_addr":`, 1)
	if _, err := Parse([]byte(legacy)); err == nil {
		t.Fatal("peer_addr must be refused")
	}
}

func TestRejectVersionSpellings(t *testing.T) {
	for _, v := range []string{`"1"`, `1.0`, `true`, `2`, `0`, `-1`, `01`, `null`} {
		in := `{"type":"stop","version":` + v + `,"session_id":"` + sid + `","run_id":"` + rid + `"}`
		if _, err := Parse([]byte(in)); err == nil {
			t.Fatalf("version %s must be refused", v)
		}
	}
}

func TestRejectBadUUIDs(t *testing.T) {
	for _, bad := range []string{
		"3F1A0F5E-0C1B-4F2E-9A77-0D1E2C3B4A59",
		"{3f1a0f5e-0c1b-4f2e-9a77-0d1e2c3b4a59}",
		"3f1a0f5e0c1b4f2e9a770d1e2c3b4a59",
		"3f1a0f5e-0c1b-4f2e-9a77-0d1e2c3b4a5",
		"",
	} {
		in := `{"type":"stop","version":1,"session_id":"` + bad + `","run_id":"` + rid + `"}`
		if _, err := Parse([]byte(in)); err == nil {
			t.Fatalf("uuid %q must be refused", bad)
		}
	}
}

func TestRejectBadAddresses(t *testing.T) {
	for _, addr := range []string{
		"0.0.0.0:47984",
		"127.0.0.1:0",
		"localhost:47984",
		"[::1]:47984",
		"224.0.0.1:47984",
		"127.0.0.1",
		"127.0.0.1:99999",
		"",
	} {
		in := strings.Replace(startJSON(), "127.0.0.1:47984", addr, 1)
		if _, err := Parse([]byte(in)); err == nil {
			t.Fatalf("address %q must be refused", addr)
		}
	}
}

func TestRejectBadKeyEncodings(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = 9
	}
	padded := base64.StdEncoding.EncodeToString(raw)
	cases := map[string]string{
		"unpadded":   strings.TrimRight(padded, "="),
		"31 bytes":   base64.StdEncoding.EncodeToString(raw[:31]),
		"33 bytes":   base64.StdEncoding.EncodeToString(append(raw, 0)),
		"empty":      "",
		"whitespace": padded[:10] + "\n" + padded[10:],
	}
	for name, enc := range cases {
		in := strings.Replace(startJSON(), b64(1), enc, 1)
		if _, err := Parse([]byte(in)); err == nil {
			t.Fatalf("%s encoding must be refused", name)
		}
	}
}

func TestDeadlineStrictType(t *testing.T) {
	for _, v := range []string{`"90000"`, `1.5`, `true`, `null`, `-5`, `0`, `01`, `+1`, `9e4`} {
		in := `{"type":"authorize","version":1,"session_id":"` + sid + `","run_id":"` + rid + `","deadline_ms":` + v + `}`
		if _, err := Parse([]byte(in)); err == nil {
			t.Fatalf("deadline %s must be refused", v)
		}
	}
	ok := `{"type":"authorize","version":1,"session_id":"` + sid + `","run_id":"` + rid + `","deadline_ms":90000}`
	msg, err := Parse([]byte(ok))
	if err != nil {
		t.Fatalf("valid authorize rejected: %v", err)
	}
	if msg.DeadlineMillis != 90000 {
		t.Fatalf("deadline: %d", msg.DeadlineMillis)
	}
}

func TestEncodeRoundTripsThroughParse(t *testing.T) {
	var exporter [32]byte
	exporter[31] = 0xAB
	msg := NewChannel(sid, rid, exporter)
	payload, err := Encode(msg)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	back, err := Parse(payload)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if back.Exporter != exporter {
		t.Fatal("exporter did not round trip")
	}
	if strings.Contains(string(payload), `"version":1.`) {
		t.Fatal("version must be an integer")
	}
}

func TestEncodeStartUsesAgreedNames(t *testing.T) {
	var seed, key [32]byte
	seed[0], key[0] = 1, 2
	msg := &Msg{
		Type:      TypeStart,
		SessionID: sid,
		RunID:     rid,
		Role:      RoleHost,
		LocalAddr: mustAP("127.0.0.1:47989"),
		PeerAddr:  mustAP("10.1.2.3:47989"),
		LocalSeed: seed,
		PeerKey:   key,
	}
	payload, err := Encode(msg)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	text := string(payload)
	for _, want := range []string{`"local":"127.0.0.1:47989"`, `"peer":"10.1.2.3:47989"`, `"role":"host"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("encoded start missing %s: %s", want, text)
		}
	}
	if strings.Contains(text, "local_addr") || strings.Contains(text, "peer_addr") {
		t.Fatalf("encoded start used legacy names: %s", text)
	}
}

func TestEncodeRefusesUnknownType(t *testing.T) {
	if _, err := Encode(&Msg{Type: "ready2", SessionID: sid, RunID: rid}); err == nil {
		t.Fatal("unknown type must not encode")
	}
	if _, err := Encode(nil); err == nil {
		t.Fatal("nil message must not encode")
	}
}

func TestViolationTextHasNoPayload(t *testing.T) {
	secret := b64(7)
	in := strings.Replace(startJSON(), b64(1), strings.TrimRight(secret, "="), 1)
	_, err := Parse([]byte(in))
	if err == nil {
		t.Fatal("expected failure")
	}
	if strings.Contains(err.Error(), secret[:8]) {
		t.Fatal("error text must not contain payload material")
	}
}

func TestParentAndProcessTypeSets(t *testing.T) {
	for _, typ := range []string{TypeStart, TypeAuthorize, TypeRenew, TypeStop} {
		if !IsParentType(typ) {
			t.Fatalf("%s must be a parent type", typ)
		}
		if IsProcessType(typ) {
			t.Fatalf("%s must not be a process type", typ)
		}
	}
	for _, typ := range []string{TypePrepared, TypeReady, TypeChannel} {
		if !IsProcessType(typ) {
			t.Fatalf("%s must be a process type", typ)
		}
		if IsParentType(typ) {
			t.Fatalf("%s must not be a parent type", typ)
		}
	}
}

func mustAP(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
