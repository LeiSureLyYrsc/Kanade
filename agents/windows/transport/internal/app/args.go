package app

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Args is the sealed, minimal command line: `--pipe <32 lowercase hex>` and
// `--parent-pid <decimal>`. Nothing else is accepted.
//
// There is no flag for a port, an address, a session id, a key, a seed or a log
// path. A mistyped or unknown flag is a hard usage failure, never ignored, and
// key material can never appear on a command line (MOONLIGHT-ONLINE-PLAN.md
// §3.1.4).
type Args struct {
	PipeName  string
	ParentPID uint32
}

// ErrUsage is the only argument failure. It carries no argument text, so a bad
// command line is never echoed into a log.
var ErrUsage = errors.New("usage: kanade-sidecar --pipe <32 lowercase hex> --parent-pid <decimal>")

// ParseArgs parses the exact two-flag form. The order is fixed: --pipe first,
// then --parent-pid. Repeats, `=` forms, aliases and extra arguments are refused.
func ParseArgs(argv []string) (Args, error) {
	var out Args
	if len(argv) != 5 {
		return out, ErrUsage
	}
	if argv[1] != "--pipe" || argv[3] != "--parent-pid" {
		return out, ErrUsage
	}
	name := argv[2]
	if len(name) != 32 {
		return out, ErrUsage
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return out, ErrUsage
		}
	}
	pidText := argv[4]
	if pidText == "" || len(pidText) > 10 || pidText[0] == '0' {
		return out, ErrUsage
	}
	for i := 0; i < len(pidText); i++ {
		if pidText[i] < '0' || pidText[i] > '9' {
			return out, ErrUsage
		}
	}
	pid, err := strconv.ParseUint(pidText, 10, 32)
	if err != nil || pid == 0 || pid == uint64(^uint32(0)) {
		return out, ErrUsage
	}
	out.PipeName = name
	out.ParentPID = uint32(pid)
	return out, nil
}

// UsageText is the fixed, secret-free text a usage error may print.
func UsageText() string { return strings.TrimPrefix(ErrUsage.Error(), "usage: ") }

// ExitCode is the fixed process exit classification. The parent can tell a bad
// command line from a security refusal without parsing text.
type ExitCode int

const (
	ExitOK         ExitCode = 0
	ExitUsage      ExitCode = 2
	ExitPipe       ExitCode = 3
	ExitPeerPID    ExitCode = 4
	ExitProtocol   ExitCode = 5
	ExitHandshake  ExitCode = 6
	ExitEngine     ExitCode = 7
	ExitParentExit ExitCode = 8
	ExitExpired    ExitCode = 9
	ExitStop       ExitCode = 10
	ExitAuthorize  ExitCode = 11
)

// Int returns the process exit code.
func (c ExitCode) Int() int { return int(c) }

func (c ExitCode) String() string {
	switch c {
	case ExitOK:
		return "ok"
	case ExitUsage:
		return "usage"
	case ExitPipe:
		return "pipe"
	case ExitPeerPID:
		return "peer_pid"
	case ExitProtocol:
		return "protocol"
	case ExitHandshake:
		return "handshake"
	case ExitEngine:
		return "engine"
	case ExitParentExit:
		return "parent_exit"
	case ExitExpired:
		return "lease_expired"
	case ExitStop:
		return "stopped"
	case ExitAuthorize:
		return "authorize_timeout"
	}
	return "exit_" + strconv.Itoa(int(c))
}

// SummariseForStderr is the only stderr text this process emits: one fixed
// classification token and a newline. No payload, path, SID, key or exporter.
func SummariseForStderr(code ExitCode) string {
	return fmt.Sprintf("kanade-sidecar: %s\n", code.String())
}
