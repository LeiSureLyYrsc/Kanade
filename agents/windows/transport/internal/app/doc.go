// Package app wires the foreground sidecar process: argument validation, the
// single named pipe, client verification and the strict protocol runner.
//
// It is deliberately thin. Everything that could leak a secret, open a socket or
// widen the target set lives behind the `session.Engine` seam, and the process
// refuses to run at all when no reviewed engine is linked in.
package app
