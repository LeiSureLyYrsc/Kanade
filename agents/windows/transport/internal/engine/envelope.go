package engine

import (
	"encoding/binary"
	"errors"
	"time"
)

// The encapsulation carried inside QUIC DATAGRAM frames.
//
// quic-go caps a single QUIC packet at 1452 bytes and subtracts a 37-byte
// worst-case header (type byte, 20-byte connection ID, 16-byte AEAD tag), so a
// QUIC DATAGRAM can never carry a full native GameStream envelope of 1440 bytes
// (1392 video payload + 16 + 32, see MOONLIGHT-ONLINE-PLAN.md §3.1.5). Nothing
// here changes the native payload, the native MTU negotiation or the 1392
// figure: it is an overlay that fragments one native datagram into at most two
// QUIC DATAGRAM frames and reassembles it byte for byte on the peer.
//
// This is *not* evidence that a 1392-byte native payload survives any real
// path. It only proves that the encapsulation carries exactly the largest
// datagram the native stack is allowed to produce without truncation, and that
// anything larger is refused instead of silently resized.
const (
	// EnvelopeVersion is the only accepted frame version.
	EnvelopeVersion byte = 1
	// EnvelopeHeaderLen is version+selector+id(4)+index+count+total(2).
	EnvelopeHeaderLen = 10
	// MaxEnvelopePayload is the largest native GameStream datagram this overlay
	// accepts: 1392 video + 16 + 32 = 1440. A larger datagram is refused, never
	// truncated or re-fragmented.
	MaxEnvelopePayload = 1440
	// MaxFragments is the fixed fragment count ceiling of this overlay.
	MaxFragments = 2
	// FragmentChunkLimit is the largest chunk any single frame may carry. It is
	// the two-fragment split of the largest native envelope (720 bytes); the
	// worst-case QUIC DATAGRAM payload is larger (1415), so this bound wins.
	FragmentChunkLimit = MaxEnvelopePayload / MaxFragments // 720
	// MaxPartialMessages caps concurrently reassembled messages per selector.
	MaxPartialMessages = 64
	// ReassemblyTTL bounds how long a partial message may occupy memory.
	ReassemblyTTL = 1500 * time.Millisecond
	// MaxCompletedRecords bounds the duplicate-suppression/tombstone window.
	MaxCompletedRecords = 128
)

// MessageID is a per-connection, per-selector message identifier.
//
// It is 32 bits wide so that no realistic packet rate can wrap it while any
// partial, duplicate record or tombstone for the same selector still exists:
// at 200k datagrams/s a wrap takes about six hours, and the window that would
// have to outlive it is 1.5 s. It is never reused: a sender that would have to
// wrap must close the association instead (see nextMessageID).
type MessageID uint32

// Fragment is one decoded encapsulation frame. Chunk aliases the input buffer.
type Fragment struct {
	Selector uint8
	ID       MessageID
	Index    uint8
	Count    uint8
	Total    uint16
	Chunk    []byte
}

// FragmentCount returns how many frames a payload of this length needs. It is
// deterministic: 1 for 1..720 bytes, 2 for 721..1440 bytes.
func FragmentCount(payloadLen int) (int, error) {
	if payloadLen <= 0 || payloadLen > MaxEnvelopePayload {
		return 0, ErrOversize
	}
	if payloadLen <= FragmentChunkLimit {
		return 1, nil
	}
	return 2, nil
}

// ChunkLen is the exact byte length fragment `index` of a `count`-fragment
// message of `total` bytes must carry, for the one canonical geometry of that
// total. Sender and receiver agree without transmitting per-fragment lengths.
//
// The geometry is not a free parameter: `count` must equal
// FragmentCount(total), so a single fragment claiming 1440 bytes and two
// fragments claiming a 300-byte message are both refused. Accepting such
// spellings would let one native message be assembled from fragments of
// different messages.
func ChunkLen(total uint16, count, index uint8) (int, bool) {
	want, err := FragmentCount(int(total))
	if err != nil {
		return 0, false
	}
	if int(count) != want || index >= count {
		return 0, false
	}
	if count == 1 {
		return int(total), true
	}
	first := (int(total) + 1) / 2 // 361..720 for total 721..1440
	if index == 0 {
		return first, true
	}
	return int(total) - first, true // 360..720, never zero
}

// EncodeFragment writes one frame into dst, which must have room for
// EnvelopeHeaderLen+len(chunk). It re-validates the geometry so a local bug
// cannot emit a frame the peer would reject with a different split.
func EncodeFragment(dst []byte, selector uint8, id MessageID, index, count uint8, total uint16, chunk []byte) ([]byte, error) {
	if !validSelector(selector) {
		return nil, ErrSelector
	}
	want, ok := ChunkLen(total, count, index)
	if !ok || want != len(chunk) {
		return nil, ErrEnvelope
	}
	if len(dst) != EnvelopeHeaderLen+len(chunk) {
		return nil, ErrEnvelope
	}
	dst[0] = EnvelopeVersion
	dst[1] = selector
	binary.BigEndian.PutUint32(dst[2:6], uint32(id))
	dst[6] = index
	dst[7] = count
	binary.BigEndian.PutUint16(dst[8:10], total)
	copy(dst[EnvelopeHeaderLen:], chunk)
	return dst, nil
}

// ParseFragment strictly validates one received frame. Every rejection is a
// fixed error; no payload byte and no address ever appears in it.
func ParseFragment(frame []byte) (Fragment, error) {
	var f Fragment
	if len(frame) <= EnvelopeHeaderLen {
		return f, ErrEnvelope
	}
	if frame[0] != EnvelopeVersion {
		return f, ErrEnvelope
	}
	f.Selector = frame[1]
	if !validSelector(f.Selector) {
		return f, ErrSelector
	}
	f.ID = MessageID(binary.BigEndian.Uint32(frame[2:6]))
	f.Index = frame[6]
	f.Count = frame[7]
	f.Total = binary.BigEndian.Uint16(frame[8:10])
	want, ok := ChunkLen(f.Total, f.Count, f.Index)
	if !ok || len(frame)-EnvelopeHeaderLen != want {
		return f, ErrEnvelope
	}
	f.Chunk = frame[EnvelopeHeaderLen:]
	return f, nil
}

// maxMessageID is the last usable id. It is one below the uint32 maximum so a
// sender can report exhaustion instead of wrapping to zero.
const maxMessageID MessageID = 1<<32 - 2

// messageIDSeq hands out monotonic ids for one (connection, selector) scope.
type messageIDSeq struct {
	next MessageID
}

// Take returns the next id, or false when the space is exhausted. It never
// reuses an id, because a reused id could join a fragment of an older native
// message to a newer one.
func (s *messageIDSeq) Take() (MessageID, bool) {
	if s.next > maxMessageID {
		return 0, false
	}
	id := s.next
	s.next++
	return id, true
}

// key identifies one message inside one selector.
type key struct {
	selector uint8
	id       MessageID
}

type partial struct {
	count  uint8
	total  uint16
	chunks [MaxFragments][]byte
	seen   [MaxFragments]bool
	at     time.Time
}

// reassembler bounds memory per association: a fixed number of partial
// messages, a fixed TTL, and a fixed tombstone window. It never grows with
// input, and it never lets a fragment of a dead message join a live one.
type reassembler struct {
	parts map[key]*partial
	// dead holds completed, expired, conflicting and rejected message ids for
	// ReassemblyTTL. A fragment for a dead id is dropped, never used to start a
	// fresh partial: that is what stops a late fragment of message N from
	// completing message N+1 if ids were ever reused.
	dead    map[key]time.Time
	now     func() time.Time
	dropped uint64
	invalid uint64
}

func newReassembler(now func() time.Time) *reassembler {
	if now == nil {
		now = time.Now
	}
	return &reassembler{
		parts: make(map[key]*partial),
		dead:  make(map[key]time.Time),
		now:   now,
	}
}

// Push feeds one validated fragment. It returns the completed payload (a fresh
// slice the caller owns) exactly once per message id, or ok=false while the
// message is still incomplete, was dropped, or was already delivered.
//
// A duplicate never refreshes a deadline: neither the partial TTL nor the
// tombstone window is extended by a retransmitted or replayed fragment, so a
// peer cannot keep a half-message alive indefinitely.
func (r *reassembler) Push(f Fragment) (payload []byte, ok bool, err error) {
	now := r.now()
	r.sweep(now)
	k := key{selector: f.Selector, id: f.ID}
	if _, dead := r.dead[k]; dead {
		r.dropped++
		return nil, false, nil
	}

	p := r.parts[k]
	if p == nil {
		if len(r.parts) >= MaxPartialMessages {
			// The association already holds the maximum number of partials.
			// Dropping the new one keeps memory bounded without evicting a
			// message that may still complete. The id is tombstoned so its
			// later fragments cannot arrive as a "new" partial much later.
			r.bury(k, now)
			r.dropped++
			return nil, false, nil
		}
		p = &partial{count: f.Count, total: f.Total, at: now}
		r.parts[k] = p
	}
	if p.count != f.Count || p.total != f.Total {
		// Two frames claim the same id with different geometry: the id is
		// unusable, not "whichever arrives last wins".
		delete(r.parts, k)
		r.bury(k, now)
		r.invalid++
		return nil, false, ErrEnvelope
	}
	if p.seen[f.Index] {
		if equalBytes(p.chunks[f.Index], f.Chunk) {
			r.dropped++ // duplicate; TTL deliberately not refreshed
			return nil, false, nil
		}
		// Same index, different bytes: never replace, never merge.
		delete(r.parts, k)
		r.bury(k, now)
		r.invalid++
		return nil, false, ErrEnvelope
	}
	buf := make([]byte, len(f.Chunk))
	copy(buf, f.Chunk)
	p.chunks[f.Index] = buf
	p.seen[f.Index] = true

	for i := uint8(0); i < p.count; i++ {
		if !p.seen[i] {
			return nil, false, nil
		}
	}
	out := make([]byte, 0, p.total)
	for i := uint8(0); i < p.count; i++ {
		out = append(out, p.chunks[i]...)
	}
	delete(r.parts, k)
	r.bury(k, now)
	if len(out) != int(p.total) {
		r.invalid++
		return nil, false, ErrEnvelope
	}
	return out, true, nil
}

// sweep expires partials and tombstones. It runs on every Push, so no timer is
// needed and expiry cannot be delayed by a quiet period.
func (r *reassembler) sweep(now time.Time) {
	for k, p := range r.parts {
		if now.Sub(p.at) > ReassemblyTTL {
			delete(r.parts, k)
			r.bury(k, now)
			r.dropped++
		}
	}
	for k, at := range r.dead {
		if now.Sub(at) > ReassemblyTTL {
			delete(r.dead, k)
		}
	}
}

// bury records an id as unusable for the tombstone window.
func (r *reassembler) bury(k key, now time.Time) {
	if len(r.dead) >= MaxCompletedRecords {
		r.evictOldest()
	}
	if _, exists := r.dead[k]; !exists {
		r.dead[k] = now
	}
}

func (r *reassembler) evictOldest() {
	var oldestKey key
	var oldest time.Time
	first := true
	for k, at := range r.dead {
		if first || at.Before(oldest) {
			oldestKey, oldest, first = k, at, false
		}
	}
	if !first {
		delete(r.dead, oldestKey)
	}
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// SplitPayload returns the deterministic chunks of one payload, aliasing the
// input. The caller must not mutate the payload until both frames are sent.
func SplitPayload(payload []byte) ([][]byte, error) {
	count, err := FragmentCount(len(payload))
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, count)
	if count == 1 {
		out = append(out, payload)
		return out, nil
	}
	first := (len(payload) + 1) / 2
	out = append(out, payload[:first], payload[first:])
	return out, nil
}

// ErrNoSelector is returned when a port does not name one of the three managed
// ports of its family.
var ErrNoSelector = errors.New("engine: port is not a managed GameStream port")

func validSelector(s uint8) bool { return int(s) < 3 }
