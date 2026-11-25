package engine

import (
	"errors"
	"math/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// These tests exercise the parts of the engine that must be provable with no
// socket and no build tag: the encapsulation, the selector/port rules and the
// exporter context. They run on any platform, so a plain `go test ./...` in CI
// verifies them even in a build that links no transport.

func TestFragmentCountBounds(t *testing.T) {
	cases := []struct {
		n     int
		count int
		ok    bool
	}{
		{0, 0, false},
		{-1, 0, false},
		{1, 1, true},
		{720, 1, true},
		{721, 2, true},
		{1440, 2, true},
		{1441, 0, false},
	}
	for _, c := range cases {
		got, err := FragmentCount(c.n)
		if c.ok && (err != nil || got != c.count) {
			t.Fatalf("FragmentCount(%d) = %d, %v", c.n, got, err)
		}
		if !c.ok && !errors.Is(err, ErrOversize) {
			t.Fatalf("FragmentCount(%d) accepted oversize/zero input", c.n)
		}
	}
}

func TestChunkLenIsCanonicalOnly(t *testing.T) {
	if _, ok := ChunkLen(MaxEnvelopePayload, 1, 0); ok {
		t.Fatal("a single fragment claimed the whole 1440-byte envelope")
	}
	if _, ok := ChunkLen(300, 2, 0); ok {
		t.Fatal("two fragments claimed a 300-byte payload")
	}
	if _, ok := ChunkLen(721, 1, 0); ok {
		t.Fatal("one fragment claimed a 721-byte payload")
	}
	if n, ok := ChunkLen(721, 2, 0); !ok || n != 361 {
		t.Fatalf("odd split: %d %v", n, ok)
	}
	if n, ok := ChunkLen(721, 2, 1); !ok || n != 360 {
		t.Fatalf("odd split: %d %v", n, ok)
	}
	if _, ok := ChunkLen(MaxEnvelopePayload, 2, 2); ok {
		t.Fatal("accepted an out-of-range index")
	}
	if _, ok := ChunkLen(0, 1, 0); ok {
		t.Fatal("accepted a zero-length payload")
	}
}

// TestEnvelopeRoundTripAllSizes proves exact byte preservation for every frame
// count and a sample of sizes, including both sides of the split boundary.
func TestEnvelopeRoundTripAllSizes(t *testing.T) {
	sizes := []int{1, 2, 359, 360, 361, 719, 720, 721, 722, 1079, 1080, 1439, 1440}
	rng := rand.New(rand.NewSource(1))
	for _, size := range sizes {
		payload := make([]byte, size)
		rng.Read(payload)
		count, err := FragmentCount(size)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		chunks, err := SplitPayload(payload)
		if err != nil || len(chunks) != count {
			t.Fatalf("size %d split: %d chunks, %v", size, len(chunks), err)
		}
		r := newReassembler(nil)
		var out []byte
		for i, chunk := range chunks {
			frame := make([]byte, EnvelopeHeaderLen+len(chunk))
			if _, err := EncodeFragment(frame, 2, 42, uint8(i), uint8(count), uint16(size), chunk); err != nil {
				t.Fatalf("size %d encode %d: %v", size, i, err)
			}
			frag, err := ParseFragment(frame)
			if err != nil {
				t.Fatalf("size %d parse %d: %v", size, i, err)
			}
			got, done, err := r.Push(frag)
			if err != nil {
				t.Fatalf("size %d push %d: %v", size, i, err)
			}
			if done {
				out = got
			}
		}
		if len(out) != size || !equalBytes(out, payload) {
			t.Fatalf("size %d: reassembled %d bytes, mismatch=%v", size, len(out), !equalBytes(out, payload))
		}
	}
}

func TestEncodeRefusesBadGeometry(t *testing.T) {
	frame := make([]byte, EnvelopeHeaderLen+10)
	if _, err := EncodeFragment(frame, 0, 1, 0, 1, 200, make([]byte, 10)); err == nil {
		t.Fatal("encoded a frame whose length contradicts its total")
	}
	if _, err := EncodeFragment(frame, 3, 1, 0, 1, 10, make([]byte, 10)); !errors.Is(err, ErrSelector) {
		t.Fatal("encoded an out-of-range selector")
	}
	if _, err := EncodeFragment(frame, 0, 1, 1, 1, 10, make([]byte, 10)); err == nil {
		t.Fatal("encoded an index at the count boundary")
	}
}

func TestParseRefusesMalformed(t *testing.T) {
	good := make([]byte, EnvelopeHeaderLen+10)
	if _, err := EncodeFragment(good, 0, 1, 0, 1, 10, make([]byte, 10)); err != nil {
		t.Fatalf("encode: %v", err)
	}
	// Header-only frame.
	if _, err := ParseFragment(good[:EnvelopeHeaderLen]); err == nil {
		t.Fatal("accepted a header-only frame")
	}
	// Unknown version.
	bad := append([]byte(nil), good...)
	bad[0] = 2
	if _, err := ParseFragment(bad); err == nil {
		t.Fatal("accepted an unknown version")
	}
	// Selector out of range.
	bad = append([]byte(nil), good...)
	bad[1] = 3
	if _, err := ParseFragment(bad); !errors.Is(err, ErrSelector) {
		t.Fatal("accepted an out-of-range selector")
	}
	// Truncated chunk.
	if _, err := ParseFragment(good[:len(good)-1]); err == nil {
		t.Fatal("accepted a truncated chunk")
	}
	// One extra byte.
	if _, err := ParseFragment(append(append([]byte(nil), good...), 0)); err == nil {
		t.Fatal("accepted an over-long chunk")
	}
}

// TestReassemblerNeverReusesIDAcrossMessages is the wrapping regression: two
// distinct native payloads must never share an id, and an exhausted id space is
// reported instead of wrapping to zero.
func TestReassemblerNeverReusesIDAcrossMessages(t *testing.T) {
	seq := &messageIDSeq{}
	seen := make(map[MessageID]struct{})
	for i := 0; i < 10_000; i++ {
		id, ok := seq.Take()
		if !ok {
			t.Fatalf("id space exhausted after %d ids", i)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("id %d reused", id)
		}
		seen[id] = struct{}{}
	}

	// Exhaustion is explicit, never a wrap.
	exhausted := &messageIDSeq{next: maxMessageID + 1}
	if _, ok := exhausted.Take(); ok {
		t.Fatal("wrapped the id space instead of reporting exhaustion")
	}
	last := &messageIDSeq{next: maxMessageID}
	if id, ok := last.Take(); !ok || id != maxMessageID {
		t.Fatalf("last id refused: %v %v", id, ok)
	}
}

// TestReassemblerTombstonesStaleIDs: after a message completes, a late fragment
// with the same id must not start a new partial, so two native payloads can never
// be joined.
func TestReassemblerTombstonesStaleIDs(t *testing.T) {
	now := time.Unix(0, 0)
	r := newReassembler(func() time.Time { return now })

	first := make([]byte, 800)
	second := make([]byte, 800)
	for i := range first {
		first[i] = 0xAA
		second[i] = 0xBB
	}
	chunks, err := SplitPayload(first)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	f0 := Fragment{Selector: 0, ID: 9, Index: 0, Count: 2, Total: 800, Chunk: chunks[0]}
	f1 := Fragment{Selector: 0, ID: 9, Index: 1, Count: 2, Total: 800, Chunk: chunks[1]}
	if _, done, _ := r.Push(f0); done {
		t.Fatal("completed early")
	}
	if _, done, _ := r.Push(f1); !done {
		t.Fatal("did not complete")
	}
	// A stale fragment for the delivered id is dropped, not accepted as new.
	if _, done, _ := r.Push(f0); done {
		t.Fatal("a stale fragment started a new message")
	}
	other, err := SplitPayload(second)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	mixed := Fragment{Selector: 0, ID: 9, Index: 1, Count: 2, Total: 800, Chunk: other[1]}
	if _, done, _ := r.Push(mixed); done {
		t.Fatal("a second payload completed under a tombstoned id")
	}
}

func TestReassemblerDuplicateDoesNotRefreshTTL(t *testing.T) {
	now := time.Unix(0, 0)
	r := newReassembler(func() time.Time { return now })
	chunks, err := SplitPayload(make([]byte, 1000))
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	f0 := Fragment{Selector: 1, ID: 3, Index: 0, Count: 2, Total: 1000, Chunk: chunks[0]}
	f1 := Fragment{Selector: 1, ID: 3, Index: 1, Count: 2, Total: 1000, Chunk: chunks[1]}

	if _, done, _ := r.Push(f0); done {
		t.Fatal("completed early")
	}
	// Hammer duplicates right up to the original deadline: ten steps of one
	// tenth of the TTL each land exactly on it, and a duplicate at the deadline
	// is still inside the window (expiry is strictly past the TTL).
	for i := 0; i < 10; i++ {
		now = now.Add(ReassemblyTTL / 10)
		if _, done, _ := r.Push(f0); done {
			t.Fatal("duplicate completed the message")
		}
	}
	// Just past the original TTL the partial must be gone.
	now = now.Add(2 * time.Millisecond)
	if _, done, _ := r.Push(f1); done {
		t.Fatal("duplicates extended the reassembly window")
	}
}

func TestReassemblerBoundsPartialCount(t *testing.T) {
	r := newReassembler(nil)
	chunk := make([]byte, 4)
	for i := 0; i < MaxPartialMessages; i++ {
		f := Fragment{Selector: 0, ID: MessageID(i + 1), Index: 0, Count: 1, Total: 4, Chunk: chunk}
		if _, done, err := r.Push(f); err != nil || !done {
			t.Fatalf("single-fragment message %d: %v %v", i, done, err)
		}
	}
	// Fill the partial table with two-fragment messages that never complete.
	chunks, err := SplitPayload(make([]byte, 1000))
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	for i := 0; i < MaxPartialMessages; i++ {
		f := Fragment{Selector: 1, ID: MessageID(1000 + i), Index: 0, Count: 2, Total: 1000, Chunk: chunks[0]}
		if _, done, err := r.Push(f); err != nil || done {
			t.Fatalf("partial %d: %v %v", i, done, err)
		}
	}
	// One more must be refused rather than evicting a live partial.
	extra := Fragment{Selector: 1, ID: 5000, Index: 0, Count: 2, Total: 1000, Chunk: chunks[0]}
	if _, done, err := r.Push(extra); err != nil || done {
		t.Fatalf("over-cap partial: %v %v", done, err)
	}
	if len(r.parts) > MaxPartialMessages {
		t.Fatalf("partial table grew to %d", len(r.parts))
	}
	if len(r.dead) > MaxCompletedRecords {
		t.Fatalf("tombstone table grew to %d", len(r.dead))
	}
}

func TestSelectorPortMapping(t *testing.T) {
	g := group{base: PortHTTP}
	for sel := uint8(0); sel < 3; sel++ {
		if p, ok := g.tcpPort(sel); !ok || p != TCPPorts[sel] {
			t.Fatalf("tcp selector %d -> %d", sel, p)
		}
		if p, ok := g.udpPort(sel); !ok || p != UDPPorts[sel] {
			t.Fatalf("udp selector %d -> %d", sel, p)
		}
	}
	if _, ok := g.tcpPort(3); ok {
		t.Fatal("selector 3 mapped to a port")
	}
	if _, ok := g.udpPort(3); ok {
		t.Fatal("selector 3 mapped to a UDP port")
	}
	if TCPPorts != [3]uint16{47989, 47984, 48010} {
		t.Fatalf("TCP group changed: %v", TCPPorts)
	}
	if UDPPorts != [3]uint16{47998, 47999, 48000} {
		t.Fatalf("UDP group changed: %v", UDPPorts)
	}
}

func TestGroupValidation(t *testing.T) {
	if err := (group{base: PortHTTP}).validate(); err != nil {
		t.Fatalf("canonical group refused: %v", err)
	}
	for _, bad := range []uint16{0, 1, 80, 1000, 47990, 48001, 65520} {
		if err := (group{base: bad}).validate(); err == nil {
			t.Fatalf("accepted base %d", bad)
		}
	}
	// A management port must never be aliased by a shifted group.
	for base := uint16(minEphemeralBase); base < 65500; base += 1 {
		g := group{base: base}
		if err := g.validate(); err != nil {
			continue
		}
		for _, p := range g.tcpPorts() {
			if isManagementPort(p) {
				t.Fatalf("base %d aliased management port %d", base, p)
			}
		}
	}
}

func TestValidateTransportTuple(t *testing.T) {
	base := session.Config{
		SessionID: "11111111-1111-4111-8111-111111111111",
		RunID:     "33333333-3333-4333-8333-333333333333",
		Role:      session.RoleClient,
		LocalAddr: netip.AddrPortFrom(netip.MustParseAddr(Loopback), 47000),
		PeerAddr:  netip.AddrPortFrom(netip.MustParseAddr(Loopback), 47001),
	}
	if err := validateTransportTuple(base); err != nil {
		t.Fatalf("refused a legal tuple: %v", err)
	}
	for _, p := range []uint16{PortHTTP, PortHTTPS, PortRTSP, PortVideo, PortControl, PortAudio, PortHTTPManagement, PortManagement} {
		cfg := base
		cfg.LocalAddr = netip.AddrPortFrom(netip.MustParseAddr(Loopback), p)
		if err := validateTransportTuple(cfg); err == nil {
			t.Fatalf("accepted local port %d", p)
		}
		cfg = base
		cfg.PeerAddr = netip.AddrPortFrom(netip.MustParseAddr(Loopback), p)
		if err := validateTransportTuple(cfg); err == nil {
			t.Fatalf("accepted peer port %d", p)
		}
	}
	same := base
	same.PeerAddr = same.LocalAddr
	if err := validateTransportTuple(same); err == nil {
		t.Fatal("accepted identical local and peer tuples")
	}
}

func TestExporterContext(t *testing.T) {
	const a = "11111111-1111-4111-8111-111111111111"
	const b = "22222222-2222-4222-8222-222222222222"
	if ExporterContext(a) != ExporterContext(a) {
		t.Fatal("not deterministic")
	}
	if ExporterContext(a) == ExporterContext(b) {
		t.Fatal("two sessions share a context")
	}
	if ExporterLabel != "EXPORTER-Kanade-REM2-v1" {
		t.Fatalf("exporter label changed: %q", ExporterLabel)
	}
	if ALPN != "kanade-rem2-1" {
		t.Fatalf("ALPN changed: %q", ALPN)
	}
	if ExporterLen != 32 {
		t.Fatalf("exporter length %d", ExporterLen)
	}
	// The context is derived from the canonical UUID text, so its length is a
	// property of the session id, not of a caller-chosen value.
	if len(ExporterContext(a)) != 32 {
		t.Fatal("context is not 32 bytes")
	}
}

func TestRefuseBuildIsHonest(t *testing.T) {
	// In a build without the transport tag, New/Factory must refuse. With the
	// tag, they must not. This asserts the behaviour that matches the build.
	eng, err := New()
	if err != nil {
		if eng != nil {
			t.Fatal("returned an engine alongside an error")
		}
		if !errors.Is(err, ErrNotBuilt) {
			t.Fatalf("unexpected refusal: %v", err)
		}
		return
	}
	if eng == nil {
		t.Fatal("returned a nil engine and a nil error")
	}
}
