//go:build !(windows && kanade_transport)

// Package engine holds the reviewed transport-library implementation.
//
// This build has no linked transport, so it refuses to run. That is deliberate
// and is the product default: the alternative would be an ad-hoc encryption path
// or a plaintext mode, both of which the plan forbids.
//
// The real implementation lives in the files tagged
// `windows && kanade_transport`; enabling that tag is a release decision.
package engine

import (
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// New always refuses in this build.
func New() (session.Engine, error) { return nil, ErrNotBuilt }

// Factory always refuses, so the process exits with the `engine` classification
// before it creates a pipe or accepts a client.
func Factory() (session.Engine, error) { return nil, ErrNotBuilt }
