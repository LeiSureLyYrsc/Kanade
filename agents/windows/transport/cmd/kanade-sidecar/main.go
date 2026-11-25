// Command kanade-sidecar is the Windows foreground half of one Kanade managed
// session.
//
// It is started explicitly by the parent (Moonlight V+ / Kanade companion) with
// exactly two arguments:
//
//	kanade-sidecar --pipe <32 lowercase hex> --parent-pid <decimal>
//
// The parent generates the pipe name, passes it in, and then connects as the only
// permitted client; its process id must match --parent-pid. The child creates that
// one instance itself, so a squatted path fails instead of attaching.
//
// Boundaries this command enforces and nothing can widen:
//   - foreground only: no service, no autostart, no scheduled task, no daemon;
//   - one session, one run, one pipe instance, one client;
//   - no secret in arguments, environment variables, stdout or stderr;
//   - every failure is a fixed exit classification and one fixed stderr line.
//
// A build without the Windows transport tag exits with the `engine`
// classification before creating a pipe; the validation build links QUIC.
package main

import (
	"os"

	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/app"
	"github.com/LeiSureLyYrsc/Kanade/agents/windows/transport/internal/session"
)

// engineFactory is the single wiring point between this command and the reviewed
// transport library.
//
// It is nil here on purpose. The transport-library lane owns
// internal/engine and can supply a factory; until it does, every invocation fails
// closed with the `engine` classification instead of relaying bytes through an
// unreviewed path. There is deliberately no fallback: no plaintext mode, no ad-hoc
// encryption, no "try anyway".
var engineFactory session.EngineFactory

func main() {
	args, err := app.ParseArgs(os.Args)
	if err != nil {
		// Print the usage shape, never the offending argument text.
		_, _ = os.Stderr.WriteString("kanade-sidecar: usage\n")
		os.Exit(app.ExitUsage.Int())
	}

	service := &app.Service{
		Args:          args,
		EngineFactory: engineFactory,
	}
	os.Exit(service.Run().Int())
}
