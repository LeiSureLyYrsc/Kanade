//go:build windows && kanade_transport

package engine

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// ---- fixtures ---------------------------------------------------------------

const (
	clientSession = "11111111-1111-4111-8111-111111111111"
	runID         = "33333333-3333-4333-8333-333333333333"
)

type keyPair struct {
	seed [32]byte
	pub  [32]byte
}

func testKeyPair(t *testing.T, label string) keyPair {
	t.Helper()
	var kp keyPair
	copy(kp.seed[:], label)
	priv := ed25519.NewKeyFromSeed(kp.seed[:])
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("bad key")
	}
	copy(kp.pub[:], pub)
	return kp
}

func itoaTest(v uint16) string {
	if v == 0 {
		return "0"
	}
	var b [5]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func ephemeralUDP(t *testing.T) netip.AddrPort {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ephemeral udp: %v", err)
	}
	ap := c.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = c.Close()
	return ap
}

// freeGroupBase finds a dynamic-range base whose six members are all free.
func freeGroupBase(t *testing.T) uint16 {
	t.Helper()
	for base := uint16(minEphemeralBase); base < 64500; base += 1 {
		g := group{base: base}
		if err := g.validate(); err != nil {
			continue
		}
		if portsFree(g) {
			return base
		}
	}
	t.Fatal("no free dynamic group")
	return 0
}

func portsFree(g group) bool {
	for _, p := range g.tcpPorts() {
		ln, err := net.Listen("tcp4", net.JoinHostPort(Loopback, itoaTest(p)))
		if err != nil {
			return false
		}
		_ = ln.Close()
	}
	for _, p := range g.udpPorts() {
		pc, err := net.ListenPacket("udp4", net.JoinHostPort(Loopback, itoaTest(p)))
		if err != nil {
			return false
		}
		_ = pc.Close()
	}
	return true
}

// twoFreeGroups finds two disjoint free groups: the two ends live on one loopback
// in CI but must not share a group, because in production they are on different
// machines and each side owns its own copy of the group.
func twoFreeGroups(t *testing.T) (uint16, uint16) {
	t.Helper()
	first := freeGroupBase(t)
	for base := uint16(minEphemeralBase); base < 64500; base += 1 {
		if base == first {
			continue
		}
		g := group{base: base}
		if err := g.validate(); err != nil {
			continue
		}
		if portsFree(g) && !overlaps(group{base: first}, g) {
			return first, base
		}
	}
	t.Fatal("no second free dynamic group")
	return 0, 0
}

func overlaps(a, b group) bool {
	used := make(map[uint16]struct{}, 6)
	for _, p := range a.tcpPorts() {
		used[p] = struct{}{}
	}
	for _, p := range a.udpPorts() {
		used[p] = struct{}{}
	}
	for _, p := range b.tcpPorts() {
		if _, ok := used[p]; ok {
			return true
		}
	}
	for _, p := range b.udpPorts() {
		if _, ok := used[p]; ok {
			return true
		}
	}
	return false
}

// peer is one side of a real loopback pair.
type peer struct {
	eng   *engine
	cfg   session.Config
	gate  *session.Gate
	clock *session.ManualClock
}

// startPair establishes the verified handshake between two engines on 127.0.0.1.
// It does not authorize and does not bind the group.
func startPair(t *testing.T, clientAddr, hostAddr netip.AddrPort) (*peer, *peer) {
	t.Helper()
	clientKeys := testKeyPair(t, "client-identity")
	hostKeys := testKeyPair(t, "host-identity")

	newPeer := func(role session.Role, sid string, local, peerAddr netip.AddrPort, mine, theirs keyPair) *peer {
		clock := &session.ManualClock{}
		gate := session.NewGate(clock)
		e := &engine{}
		cfg := session.Config{
			SessionID: sid,
			RunID:     runID,
			Role:      role,
			LocalAddr: local,
			PeerAddr:  peerAddr,
			LocalSeed: mine.seed,
			PeerKey:   theirs.pub,
		}
		if err := e.Preflight(session.Policy{Config: cfg, Gate: gate}); err != nil {
			t.Fatalf("%s preflight: %v", role, err)
		}
		return &peer{eng: e, cfg: cfg, gate: gate, clock: clock}
	}
	client := newPeer(session.RoleClient, clientSession, clientAddr, hostAddr, clientKeys, hostKeys)
	host := newPeer(session.RoleHost, clientSession, hostAddr, clientAddr, hostKeys, clientKeys)

	hostErr := make(chan error, 1)
	go func() { hostErr <- host.eng.Start() }()
	// Give the listener time to bind; the client Dial retries inside quic-go
	// anyway, so this is only a latency optimisation.
	time.Sleep(50 * time.Millisecond)
	if err := client.eng.Start(); err != nil {
		t.Fatalf("client start: %v", err)
	}
	select {
	case err := <-hostErr:
		if err != nil {
			t.Fatalf("host start: %v", err)
		}
	case <-time.After(handshakeBudget):
		t.Fatal("host handshake timed out")
	}
	t.Cleanup(func() {
		_ = client.eng.Close()
		_ = host.eng.Close()
	})
	return client, host
}

// authorize arms the gate with a bounded, still-live deadline.
func authorize(t *testing.T, p *peer, window uint64) {
	t.Helper()
	if err := p.gate.Arm(p.clock.Ticks() + window); err != nil {
		t.Fatalf("arm: %v", err)
	}
}

// readyBoth runs Ready on both ends concurrently: the readiness exchange is a
// two-party handshake and must not be serialised by the test harness.
func readyBoth(t *testing.T, client, host *peer) {
	t.Helper()
	errCh := make(chan error, 2)
	go func() { errCh <- client.eng.Ready() }()
	go func() { errCh <- host.eng.Ready() }()
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("ready: %v", err)
		}
	}
}

// serveBoth starts both Serve loops.
func serveBoth(t *testing.T, client, host *peer) {
	t.Helper()
	go func() { _ = client.eng.Serve() }()
	go func() { _ = host.eng.Serve() }()
}

// ---- tests -----------------------------------------------------------------

// Nothing may be bound or dialled before the local gate is armed.
func TestGateRefusesBeforeAuthorization(t *testing.T) {
	clientAddr, hostAddr := ephemeralUDP(t), ephemeralUDP(t)
	baseA, _ := twoFreeGroups(t)
	client, host := startPair(t, clientAddr, hostAddr)
	client.eng.groupBase = baseA

	if err := client.eng.Ready(); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("client ready without authorization: %v", err)
	}
	if err := host.eng.Ready(); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("host ready without authorization: %v", err)
	}

	g := group{base: baseA}
	for _, p := range g.tcpPorts() {
		ln, err := net.Listen("tcp4", net.JoinHostPort(Loopback, itoaTest(p)))
		if err != nil {
			t.Fatalf("tcp %d was bound before authorization", p)
		}
		_ = ln.Close()
	}
	for _, p := range g.udpPorts() {
		pc, err := net.ListenPacket("udp4", net.JoinHostPort(Loopback, itoaTest(p)))
		if err != nil {
			t.Fatalf("udp %d was bound before authorization", p)
		}
		_ = pc.Close()
	}
	// No exporter means Ready is not even reachable out of order.
	if _, err := host.eng.Exporter(); err != nil {
		t.Fatalf("exporter after handshake: %v", err)
	}
}

// A local TCP half-close must reach Foundation as a FIN and the reply must still
// flow back.
func TestTCPHalfCloseRoundTrip(t *testing.T) {
	baseA, baseB := twoFreeGroups(t)
	clientAddr, hostAddr := ephemeralUDP(t), ephemeralUDP(t)
	client, host := startPair(t, clientAddr, hostAddr)
	client.eng.groupBase, host.eng.groupBase = baseA, baseB
	authorize(t, client, 30_000)
	authorize(t, host, 30_000)

	hostGroup := group{base: baseB}
	rtsp := hostGroup.tcpPorts()[2]
	foundation, err := net.Listen("tcp4", net.JoinHostPort(Loopback, itoaTest(rtsp)))
	if err != nil {
		t.Fatalf("fake foundation: %v", err)
	}
	defer func() { _ = foundation.Close() }()

	got := make(chan string, 1)
	go func() {
		c, err := foundation.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		buf := make([]byte, 128)
		n, _ := c.Read(buf)
		// Drain to EOF: this only returns once the peer's FIN was propagated,
		// which is what proves half-close rather than reset.
		scratch := make([]byte, 1)
		for {
			if _, err := c.Read(scratch); err != nil {
				break
			}
		}
		got <- string(buf[:n])
		_, _ = c.Write([]byte("RTSP/1.0 200 OK\r\n"))
	}()

	readyBoth(t, client, host)
	serveBoth(t, client, host)

	clientGroup := group{base: baseA}
	conn, err := net.Dial("tcp4", net.JoinHostPort(Loopback, itoaTest(clientGroup.tcpPorts()[2])))
	if err != nil {
		t.Fatalf("local dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("OPTIONS * RTSP/1.0\r\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read after half close: %v", err)
	}
	if string(buf[:n]) != "RTSP/1.0 200 OK\r\n" {
		t.Fatalf("unexpected reply %q", buf[:n])
	}
	select {
	case text := <-got:
		if text != "OPTIONS * RTSP/1.0\r\n" {
			t.Fatalf("foundation saw %q", text)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("foundation never saw the request")
	}
}

// The largest native envelope must arrive byte for byte across the real QUIC
// pair, and the encapsulated split must be exactly two frames.
func TestUDPExactEnvelopeThroughQUIC(t *testing.T) {
	baseA, baseB := twoFreeGroups(t)
	clientAddr, hostAddr := ephemeralUDP(t), ephemeralUDP(t)
	client, host := startPair(t, clientAddr, hostAddr)
	client.eng.groupBase, host.eng.groupBase = baseA, baseB
	authorize(t, client, 30_000)
	authorize(t, host, 30_000)

	hostGroup := group{base: baseB}
	video := hostGroup.udpPorts()[0]
	foundation, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(video)})
	if err != nil {
		t.Fatalf("foundation udp: %v", err)
	}
	defer func() { _ = foundation.Close() }()

	readyBoth(t, client, host)
	serveBoth(t, client, host)

	clientGroup := group{base: baseA}
	sender, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(clientGroup.udpPorts()[0])})
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	defer func() { _ = sender.Close() }()

	payload := make([]byte, MaxEnvelopePayload)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	if _, err := sender.Write(payload); err != nil {
		t.Fatalf("send: %v", err)
	}
	_ = foundation.SetReadDeadline(time.Now().Add(15 * time.Second))
	got := make([]byte, 4096)
	n, from, err := foundation.ReadFromUDP(got)
	if err != nil {
		t.Fatalf("foundation read: %v", err)
	}
	if n != len(payload) || !equalBytes(got[:n], payload) {
		t.Fatalf("payload mismatch: %d bytes", n)
	}

	// Reverse direction: the peer's reply returns to the pinned local source.
	if _, err := foundation.WriteToUDP(make([]byte, 1440), from); err != nil {
		t.Fatalf("foundation reply: %v", err)
	}
	_ = sender.SetReadDeadline(time.Now().Add(15 * time.Second))
	back := make([]byte, 4096)
	m, err := sender.Read(back)
	if err != nil {
		t.Fatalf("sender read: %v", err)
	}
	if m != 1440 {
		t.Fatalf("reply was %d bytes", m)
	}
}

// A replayed frame and a malformed frame are dropped without breaking the
// association and without unbounded memory.
func TestUDPDuplicateAndMalformed(t *testing.T) {
	now := time.Unix(0, 0)
	r := newReassembler(func() time.Time { return now })
	payload := make([]byte, 1000)
	for i := range payload {
		payload[i] = byte(i)
	}
	chunks, err := SplitPayload(payload)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	f0 := Fragment{Selector: 1, ID: 7, Index: 0, Count: 2, Total: 1000, Chunk: chunks[0]}
	f1 := Fragment{Selector: 1, ID: 7, Index: 1, Count: 2, Total: 1000, Chunk: chunks[1]}

	if _, done, _ := r.Push(f0); done {
		t.Fatal("completed early")
	}
	if _, done, _ := r.Push(f0); done {
		t.Fatal("a duplicate completed the message")
	}
	if _, done, err := r.Push(f1); err != nil || !done {
		t.Fatalf("completion: %v %v", err, done)
	}
	if _, done, _ := r.Push(f1); done {
		t.Fatal("a replayed fragment completed the message twice")
	}

	if _, err := ParseFragment([]byte{EnvelopeVersion, 0}); err == nil {
		t.Fatal("accepted a truncated frame")
	}
	bad := append([]byte{9, 0, 0, 0, 0, 1, 0, 1, 0, 1}, make([]byte, 4)...)
	if _, err := ParseFragment(bad); err == nil {
		t.Fatal("accepted an unknown version")
	}
}

// Serve must stop the moment the local gate expires, independently of the peer.
func TestLeaseExpiryStopsRelay(t *testing.T) {
	baseA, baseB := twoFreeGroups(t)
	clientAddr, hostAddr := ephemeralUDP(t), ephemeralUDP(t)
	client, host := startPair(t, clientAddr, hostAddr)
	client.eng.groupBase, host.eng.groupBase = baseA, baseB
	authorize(t, client, 400)
	authorize(t, host, 30_000)

	readyBoth(t, client, host)
	done := make(chan error, 1)
	go func() { done <- client.eng.Serve() }()
	go func() { _ = host.eng.Serve() }()

	client.clock.Advance(500)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Serve returned nil after expiry")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop after expiry")
	}
}

// A taken member must roll the whole group back.
func TestGroupCollisionRollsBack(t *testing.T) {
	base := freeGroupBase(t)
	g := group{base: base}
	blocker, err := net.ListenPacket("udp4", net.JoinHostPort(Loopback, itoaTest(g.udpPorts()[2])))
	if err != nil {
		t.Fatalf("blocker: %v", err)
	}
	defer func() { _ = blocker.Close() }()

	if _, err := bindGroup(context.Background(), g, session.RoleClient); err == nil {
		t.Fatal("bound a group with a taken member")
	}
	for _, p := range g.tcpPorts() {
		ln, err := net.Listen("tcp4", net.JoinHostPort(Loopback, itoaTest(p)))
		if err != nil {
			t.Fatalf("tcp %d leaked: %v", p, err)
		}
		_ = ln.Close()
	}
	udpPorts := g.udpPorts()
	for _, p := range udpPorts[:2] {
		pc, err := net.ListenPacket("udp4", net.JoinHostPort(Loopback, itoaTest(p)))
		if err != nil {
			t.Fatalf("udp %d leaked: %v", p, err)
		}
		_ = pc.Close()
	}
}

// The client never widens the local UDP source of one selector.
func TestUDPPinNeverWidens(t *testing.T) {
	var pin udpPin
	// ReadFromUDP on a udp4 socket reports 4-byte IPs; the pin must see the
	// same canonical form the kernel delivers.
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 5000}
	b := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 5001}
	c := &net.UDPAddr{IP: net.ParseIP("::1"), Port: 5000}
	if !pin.allow(a) {
		t.Fatal("first source refused")
	}
	if pin.allow(b) {
		t.Fatal("a second source was accepted")
	}
	if pin.allow(c) {
		t.Fatal("an IPv6 source was accepted")
	}
	got, ok := pin.get()
	if !ok || !sameUDPAddr(got, netip.AddrPortFrom(netip.MustParseAddr(Loopback), 5000)) {
		t.Fatalf("pinned address changed: %v", got)
	}
}

// Management and group ports can never be a transport tuple.
func TestForbiddenPortsAndTuples(t *testing.T) {
	cfg := session.Config{
		SessionID: clientSession,
		RunID:     runID,
		Role:      session.RoleClient,
		LocalAddr: netip.AddrPortFrom(netip.MustParseAddr(Loopback), 47000),
		PeerAddr:  netip.AddrPortFrom(netip.MustParseAddr(Loopback), 47001),
	}
	for _, port := range []uint16{PortHTTPManagement, PortManagement, PortHTTP, PortHTTPS, PortRTSP, PortVideo, PortControl, PortAudio} {
		bad := cfg
		bad.PeerAddr = netip.AddrPortFrom(netip.MustParseAddr(Loopback), port)
		if err := validateTransportTuple(bad); err == nil {
			t.Fatalf("accepted port %d", port)
		}
	}
	if err := validateTransportTuple(cfg); err != nil {
		t.Fatalf("refused a legal tuple: %v", err)
	}
}

// The MTU arithmetic is recorded as a test so it cannot silently drift into a
// claim that the native 1440-byte envelope fits one QUIC datagram.
func TestMTUCeilingIsDocumented(t *testing.T) {
	const maxQUICPacket = 1452
	const worstHeader = 1 + 20 + 16
	if maxQUICPacket-worstHeader >= MaxEnvelopePayload {
		t.Fatal("a single QUIC DATAGRAM would fit the whole envelope")
	}
	count, err := FragmentCount(MaxEnvelopePayload)
	if err != nil || count != 2 {
		t.Fatalf("fragments: %d %v", count, err)
	}
	if frameLen := EnvelopeHeaderLen + FragmentChunkLimit; frameLen > maxQUICPacket-worstHeader {
		t.Fatalf("a frame of %d exceeds the QUIC payload ceiling", frameLen)
	}
	if FragmentChunkLimit*2 < MaxEnvelopePayload {
		t.Fatal("the split cannot carry the largest envelope")
	}
}

// Two frames claiming different geometry for one id are refused.
func TestConflictingGeometryRefused(t *testing.T) {
	r := newReassembler(nil)
	one := Fragment{Selector: 0, ID: 5, Index: 0, Count: 1, Total: 100, Chunk: make([]byte, 100)}
	two := Fragment{Selector: 0, ID: 5, Index: 0, Count: 2, Total: 100, Chunk: make([]byte, 50)}
	if _, done, err := r.Push(one); err != nil || !done {
		t.Fatalf("single fragment: %v %v", done, err)
	}
	r2 := newReassembler(nil)
	if _, _, err := r2.Push(two); err != nil {
		t.Fatalf("two-fragment first half: %v", err)
	}
	if _, _, err := r2.Push(one); err == nil {
		t.Fatal("accepted conflicting geometry for one id")
	}
}

// The readiness frame binds role and exporter.
func TestReadyFrameRoundTrip(t *testing.T) {
	var exporter [ExporterLen]byte
	for i := range exporter {
		exporter[i] = byte(i)
	}
	clientFrame := readyFrame(session.RoleClient, exporter)
	hostFrame := readyFrame(session.RoleHost, exporter)
	if err := verifyReadyFrame(hostFrame, session.RoleClient, exporter); err != nil {
		t.Fatalf("client could not verify host: %v", err)
	}
	if err := verifyReadyFrame(clientFrame, session.RoleHost, exporter); err != nil {
		t.Fatalf("host could not verify client: %v", err)
	}
	if err := verifyReadyFrame(clientFrame, session.RoleClient, exporter); err == nil {
		t.Fatal("accepted a same-role report")
	}
	other := exporter
	other[0] ^= 0xff
	if err := verifyReadyFrame(hostFrame, session.RoleClient, other); err == nil {
		t.Fatal("accepted a report from another connection")
	}
	if len(clientFrame) != readyFrameLen {
		t.Fatalf("frame length %d", len(clientFrame))
	}
}

// A connection is refused if the peer key equals this end's own key.
func TestIdentityRejectsSelfPinnedKey(t *testing.T) {
	keys := testKeyPair(t, "same-key")
	cfg := session.Config{
		SessionID: clientSession,
		RunID:     runID,
		Role:      session.RoleClient,
		LocalAddr: netip.AddrPortFrom(netip.MustParseAddr(Loopback), 47000),
		PeerAddr:  netip.AddrPortFrom(netip.MustParseAddr(Loopback), 47001),
		LocalSeed: keys.seed,
		PeerKey:   keys.pub,
	}
	e := &engine{}
	if err := e.Preflight(session.Policy{Config: cfg, Gate: session.NewGate(&session.ManualClock{})}); err == nil {
		t.Fatal("accepted one key on both ends")
	}
}

// Preflight and Ready are order-checked, so an IPC wiring mistake fails closed
// instead of silently relaying.
func TestLifecycleOrderEnforced(t *testing.T) {
	e := &engine{}
	if err := e.Start(); !errors.Is(err, ErrOrder) {
		t.Fatalf("Start before Preflight: %v", err)
	}
	if err := e.Ready(); !errors.Is(err, ErrOrder) {
		t.Fatalf("Ready before Preflight: %v", err)
	}
	if err := e.Serve(); !errors.Is(err, ErrOrder) {
		t.Fatalf("Serve before Ready: %v", err)
	}
	if _, err := e.Exporter(); !errors.Is(err, ErrOrder) {
		t.Fatalf("Exporter before Start: %v", err)
	}
	if err := e.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Nothing may be re-attached after Close.
	if err := e.Preflight(session.Policy{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("Preflight after Close: %v", err)
	}
	if err := e.Start(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Start after Close: %v", err)
	}
}

// Close during an in-flight handshake must release the transport socket.
func TestCloseDuringHandshakeReleasesSocket(t *testing.T) {
	local := ephemeralUDP(t)
	peerAddr := ephemeralUDP(t)
	keys := testKeyPair(t, "client-identity")
	other := testKeyPair(t, "host-identity")
	e := &engine{}
	cfg := session.Config{
		SessionID: clientSession,
		RunID:     runID,
		Role:      session.RoleClient,
		LocalAddr: local,
		PeerAddr:  peerAddr,
		LocalSeed: keys.seed,
		PeerKey:   other.pub,
	}
	if err := e.Preflight(session.Policy{Config: cfg, Gate: session.NewGate(&session.ManualClock{})}); err != nil {
		t.Fatalf("preflight: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- e.Start() }()
	// Let the socket bind, then close mid-handshake.
	time.Sleep(100 * time.Millisecond)
	if err := e.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Start succeeded after Close")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Start did not return after Close")
	}
	// The UDP socket must be free again.
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(local))
	if err != nil {
		t.Fatalf("transport socket leaked: %v", err)
	}
	_ = c.Close()
}
