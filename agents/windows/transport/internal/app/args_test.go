package app

import (
	"strings"
	"testing"
)

func TestParseArgsAcceptsExactForm(t *testing.T) {
	name := "0123456789abcdef0123456789abcdef"
	args, err := ParseArgs([]string{"kanade-sidecar.exe", "--pipe", name, "--parent-pid", "4242"})
	if err != nil {
		t.Fatalf("valid args rejected: %v", err)
	}
	if args.PipeName != name || args.ParentPID != 4242 {
		t.Fatalf("unexpected args: %+v", args)
	}
}

func TestParseArgsRejectsEverythingElse(t *testing.T) {
	name := "0123456789abcdef0123456789abcdef"
	cases := [][]string{
		{},
		{"x"},
		{"x", "--pipe", name},
		{"x", "--pipe", name, "--parent-pid"},
		{"x", "--pipe", name, "--parent-pid", "4242", "--extra"},
		{"x", "--pipe=" + name, "--parent-pid", "4242"},
		{"x", "--parent-pid", "4242", "--pipe", name},
		{"x", "--pipe", strings.ToUpper(name), "--parent-pid", "4242"},
		{"x", "--pipe", name[:31], "--parent-pid", "4242"},
		{"x", "--pipe", name+"a", "--parent-pid", "4242"},
		{"x", "--pipe", strings.Replace(name, "0", "g", 1), "--parent-pid", "4242"},
		{"x", "--pipe", name, "--parent-pid", "0"},
		{"x", "--pipe", name, "--parent-pid", "-1"},
		{"x", "--pipe", name, "--parent-pid", "1.5"},
		{"x", "--pipe", name, "--parent-pid", "0x10"},
		{"x", "--pipe", name, "--parent-pid", " 42"},
		{"x", "--pipe", name, "--parent-pid", "4294967295"},
		{"x", "--pipe", name, "--parent-pid", "99999999999"},
	}
	for i, argv := range cases {
		if _, err := ParseArgs(argv); err == nil {
			t.Fatalf("case %d must be refused: %v", i, argv)
		}
	}
}

func TestUsageTextHasNoArguments(t *testing.T) {
	if strings.Contains(UsageText(), "--pipe ") {
		// The shape is intentionally documented; make sure it never grew a
		// value placeholder for a key or a path.
		text := UsageText()
		for _, banned := range []string{"seed", "key", "secret", "token", "log"} {
			if strings.Contains(strings.ToLower(text), banned) {
				t.Fatalf("usage text mentions %q", banned)
			}
		}
	}
}

func TestExitCodesAreDistinct(t *testing.T) {
	seen := map[int]string{}
	for _, code := range []ExitCode{
		ExitOK, ExitUsage, ExitPipe, ExitPeerPID, ExitProtocol,
		ExitHandshake, ExitEngine, ExitParentExit, ExitExpired, ExitStop,
	} {
		if prev, dup := seen[code.Int()]; dup {
			t.Fatalf("exit code %d duplicated by %s and %s", code.Int(), prev, code)
		}
		seen[code.Int()] = code.String()
	}
}

func TestSummaryIsOneFixedLine(t *testing.T) {
	for _, code := range []ExitCode{ExitPipe, ExitPeerPID, ExitProtocol} {
		text := SummariseForStderr(code)
		if strings.Count(text, "\n") != 1 || !strings.HasSuffix(text, "\n") {
			t.Fatalf("summary must be exactly one line: %q", text)
		}
		if strings.Contains(text, "\\") {
			t.Fatalf("summary must not contain a path: %q", text)
		}
	}
}
