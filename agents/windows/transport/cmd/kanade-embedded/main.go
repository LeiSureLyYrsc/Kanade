//go:build windows && kanade_transport && cgo

package main

// #include <stdint.h>
import "C"

import (
	"unsafe"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/embed"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/engine"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

var sessions = embed.New(engine.New, session.NewSystemClock())

//export kanade_transport_abi
func kanade_transport_abi() C.uint32_t { return 1 }

//export kanade_transport_open
func kanade_transport_open() C.uint64_t { return C.uint64_t(sessions.Open()) }

//export kanade_transport_send
func kanade_transport_send(h C.uint64_t, payload *C.uint8_t, length C.uint32_t) C.int32_t {
	// Preserve terminal-handle precedence even for an invalid input buffer.
	if payload == nil || length == 0 || length > embed.MaxFrame {
		return C.int32_t(sessions.Send(uint64(h), nil))
	}
	return C.int32_t(sessions.Send(uint64(h), unsafe.Slice((*byte)(unsafe.Pointer(payload)), int(length))))
}

//export kanade_transport_poll
func kanade_transport_poll(h C.uint64_t, out *C.uint8_t, capacity C.uint32_t) C.int32_t {
	if out == nil {
		capacity = 0
	}
	return C.int32_t(sessions.Poll(uint64(h), unsafe.Slice((*byte)(unsafe.Pointer(out)), int(min(capacity, embed.MaxFrame)))))
}

//export kanade_transport_close
func kanade_transport_close(h C.uint64_t) { sessions.Close(uint64(h)) }

func main() {}
