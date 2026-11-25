package ipc

import (
	"encoding/binary"
	"errors"
	"io"
	"unicode/utf8"
)

const (
	// A zero-length frame is always a violation: the protocol has no empty
	// message.
	MinFrameBytes = 1
	MaxFrameBytes = 8192

	frameHeaderBytes = 4
)

var (
	// ErrFrameEmpty means the length prefix was zero.
	ErrFrameEmpty = errors.New("ipc: empty frame")
	// ErrFrameTooLarge means the length prefix exceeded MaxFrameBytes.
	ErrFrameTooLarge = errors.New("ipc: frame exceeds the 8192 byte limit")
	// ErrFrameNotUTF8 means the payload was not valid UTF-8.
	ErrFrameNotUTF8 = errors.New("ipc: frame is not valid UTF-8")
)

// EncodeFrame prepends the 4-byte little-endian length. It refuses anything the
// peer would have to reject, so a local bug cannot put an unparseable frame on
// the wire.
func EncodeFrame(payload []byte) ([]byte, error) {
	if len(payload) < MinFrameBytes {
		return nil, ErrFrameEmpty
	}
	if len(payload) > MaxFrameBytes {
		return nil, ErrFrameTooLarge
	}
	if !utf8.Valid(payload) {
		return nil, ErrFrameNotUTF8
	}
	out := make([]byte, frameHeaderBytes+len(payload))
	binary.LittleEndian.PutUint32(out[:frameHeaderBytes], uint32(len(payload)))
	copy(out[frameHeaderBytes:], payload)
	return out, nil
}

// ReadFrame reads exactly one framed message. Every error is terminal for the
// connection: a bad length, a short read or invalid UTF-8 means the pipe must be
// closed, never resynchronised.
func ReadFrame(r io.Reader) ([]byte, error) {
	var header [frameHeaderBytes]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(header[:])
	if n < MinFrameBytes {
		return nil, ErrFrameEmpty
	}
	if n > MaxFrameBytes {
		return nil, ErrFrameTooLarge
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	if !utf8.Valid(payload) {
		return nil, ErrFrameNotUTF8
	}
	return payload, nil
}
