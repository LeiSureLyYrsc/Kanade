package ipc

import (
	"bytes"
	"errors"
	"testing"
)

func TestEncodeFrameBounds(t *testing.T) {
	if _, err := EncodeFrame(nil); !errors.Is(err, ErrFrameEmpty) {
		t.Fatalf("nil payload must be ErrFrameEmpty, got %v", err)
	}
	if _, err := EncodeFrame([]byte{}); !errors.Is(err, ErrFrameEmpty) {
		t.Fatalf("empty payload must be ErrFrameEmpty, got %v", err)
	}
	if _, err := EncodeFrame(make([]byte, MaxFrameBytes+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("8193 bytes must be ErrFrameTooLarge, got %v", err)
	}
	out, err := EncodeFrame(bytes.Repeat([]byte("a"), MaxFrameBytes))
	if err != nil {
		t.Fatalf("exactly MaxFrameBytes must be accepted: %v", err)
	}
	if len(out) != MaxFrameBytes+4 {
		t.Fatalf("header must be 4 bytes, got total %d", len(out))
	}
	// 8192 little-endian is 00 20 00 00.
	if out[0] != 0x00 || out[1] != 0x20 || out[2] != 0x00 || out[3] != 0x00 {
		t.Fatalf("length must be little-endian 8192, got % x", out[:4])
	}
	if _, err := EncodeFrame([]byte{0xc3, 0x28}); !errors.Is(err, ErrFrameNotUTF8) {
		t.Fatal("non-UTF-8 payload must be refused before framing")
	}
}

func TestReadFrameRoundTrip(t *testing.T) {
	payload := []byte(`{"type":"stop"}`)
	frame, err := EncodeFrame(payload)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(bytes.NewReader(frame))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("round trip failed: %q %v", got, err)
	}
}

func TestReadFrameRefusesBadLength(t *testing.T) {
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 0})); !errors.Is(err, ErrFrameEmpty) {
		t.Fatalf("zero-length frame must be ErrFrameEmpty, got %v", err)
	}
	// 8193 = 0x2001.
	if _, err := ReadFrame(bytes.NewReader([]byte{0x01, 0x20, 0x00, 0x00})); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("8193 must be ErrFrameTooLarge, got %v", err)
	}
	// 0xFFFFFFFF must be refused from the header alone, without an allocation.
	if _, err := ReadFrame(bytes.NewReader([]byte{0xFF, 0xFF, 0xFF, 0xFF})); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("0xFFFFFFFF must be ErrFrameTooLarge, got %v", err)
	}
	// Truncated body.
	if _, err := ReadFrame(bytes.NewReader([]byte{0x10, 0x00, 0x00, 0x00, 'a'})); err == nil {
		t.Fatal("truncated body must fail")
	}
	// Truncated header.
	if _, err := ReadFrame(bytes.NewReader([]byte{0x01})); err == nil {
		t.Fatal("truncated header must fail")
	}
}

func TestReadFrameRefusesInvalidUTF8(t *testing.T) {
	bad := []byte{0x02, 0x00, 0x00, 0x00, 0xff, 0xfe}
	if _, err := ReadFrame(bytes.NewReader(bad)); !errors.Is(err, ErrFrameNotUTF8) {
		t.Fatalf("invalid UTF-8 must be ErrFrameNotUTF8, got %v", err)
	}
}

func TestFramesAreIndependent(t *testing.T) {
	// Two frames back to back must be read one at a time; a reader must never
	// consume into the next frame.
	first, err := EncodeFrame([]byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := EncodeFrame([]byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(append(first, second...))
	for _, want := range []string{"one", "two"} {
		got, err := ReadFrame(r)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("want %q, got %q", want, got)
		}
	}
	if _, err := ReadFrame(r); err == nil {
		t.Fatal("a third frame must not exist")
	}
}
