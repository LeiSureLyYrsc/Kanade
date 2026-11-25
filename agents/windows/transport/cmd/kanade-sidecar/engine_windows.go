//go:build windows && kanade_transport

package main

import "github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/engine"

func init() {
	engineFactory = engine.New
}
