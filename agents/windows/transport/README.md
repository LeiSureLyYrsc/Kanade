# REM-2 Windows sidecar IPC lane — implementation notes

Scope of this lane: `Kanade/agents/windows/transport/` (the Go sidecar process and
its IPC/protocol/state packages) and `Kanade/contracts/windows-sidecar-ipc-v1.md`.
The parent-side Python module, the transport library in `internal/engine` and the
control plane are other lanes and were not edited here.

## What was built

| Path | Responsibility |
|---|---|
| `cmd/kanade-sidecar/main.go` | Foreground entry point. Parses exactly `--pipe <32 hex> --parent-pid <pid>`, wires the engine seam (nil in this build) and exits with a fixed classification. |
| `internal/app/args.go` | Sealed argument parser and the fixed exit-code table. No flag exists for a port, address, session id, key or log path. |
| `internal/app/service.go` | Pipe creation → client PID verification → parent-exit watcher → runner. Foreground only. |
| `internal/app/runner.go` | The protocol order and its bounds. The single writer to the pipe. |
| `internal/app/loop.go` | `Controller`: one frame in flight, no retry on a partial write. |
| `internal/ipc/wire.go` | 4-byte little-endian length (1..8192) + UTF-8 JSON framing. |
| `internal/ipc/pipe_windows.go` | Named pipe: `\\.\pipe\Kanade-REM2-<32 hex>`, one instance, `FILE_FLAG_FIRST_PIPE_INSTANCE`, protected current-user-only DACL via SDDL, `PIPE_REJECT_REMOTE_CLIENTS`, client/server PID checks, parent process watch. |
| `internal/ipc/pipe_other.go` | Non-Windows stub that refuses; product code is Windows x64 only. |
| `internal/protocol/messages.go` | Strict schema: exact key set per type, duplicate-key rejection, integer-only `version`/`deadline_ms`, canonical UUIDs, numeric IPv4:port, canonical padded base64 32-byte keys/exporter. |
| `internal/session/gate.go` | Independent monotonic window. `authorize` arms it, `renew` moves it strictly forward, expiry is terminal, hard cap 90 000 ms. |
| `internal/session/state.go` | Phase machine: `boot → bound → prepared → channelled → ready`, terminal `stopped`/`failed`. |
| `internal/session/clock_windows.go` | `GetTickCount64`, which counts through suspend. |
| `internal/session/engine.go` | The reviewed-transport seam and `Policy`. |
| `scripts/static_check.py` | Local static checks (see "Verification" below). |

## The order, and why

```
start → preflight → prepared
      → verified handshake (bounded, NO group listen)
      → channel { exporter }
      → authorize { deadline_ms }
      → six-port group listen → ready
      → relay (renew / expiry) → teardown
```

`authorize` comes **after** `channel`. The parent computes the deadline from the
activation result, and activation needs the exporter, so waiting for `authorize`
before the handshake deadlocks. Honouring an early `authorize` would be worse: it
would open a forwarding window before both ends activated on the same channel
binding. Both are protocol violations, and both are tested
(`TestAuthorizeBeforeChannelIsRefused`, `TestRenewBeforeAuthorizeIsRefused`).

The handshake is bounded by `HandshakeBudget` (20 s). That budget is a connection
bound only: it carries no lease, opens no port group, and a `renew` arriving
during it is refused because no window exists yet.

`renew` is accepted only after the first `authorize`, must be strictly later than
the current deadline, must arrive before that deadline, and must be at most
90 000 ms ahead of the receiver's own clock.

## Trust boundaries inside the process

- **The client is the parent.** `GetNamedPipeClientProcessId` must equal
  `--parent-pid` before any byte is read. The client side mirrors this with
  `GetNamedPipeServerProcessId`.
- **The parent can disappear at any time.** `WatchProcess` waits on the parent's
  process handle; a missing or already-exited pid is reported immediately. The
  same signal aborts a blocked accept, so a parent that dies before connecting
  does not leave the child waiting out the timeout.
- **The DACL is explicit and protected.** It is built as SDDL
  `D:P(A;;FA;;;<current user SID>)`: protected against inherited ACEs, exactly one
  allowing ACE, current user only. The live descriptor is re-read with
  `GetSecurityInfo` + `GetAce` in tests, so the assertion is about the object, not
  about the constant we passed in.
- **Remote clients are refused** with `PIPE_REJECT_REMOTE_CLIENTS`.
- **No secret leaves memory.** Seeds, peer keys and exporters never reach a
  command line, an environment variable, a log line, an error string or a file.
  The only stderr output is `<token>\n`.

## Verification performed here

Local C++/Go/wheel builds are prohibited for this project, so **nothing was
compiled or executed on this machine for the Go lane**. What was done:

| Check | Command | Result |
|---|---|---|
| Static checks (brace/paren balance, unused imports, duplicate declarations per package and build variant, NUL/U+FFFD/BOM, secret-in-log heuristic) | `D:\Dev\Python312\python.exe -B agents\windows\transport\scripts\static_check.py` | `checked 29 Go files in 6 packages` — no failures |
| Existing Windows lifecycle lane (unchanged, regression only) | `python -B -m unittest discover -s tests -t .` in `agents/windows` | 44 passed |
| Control-plane preflight + HTTP boundary (unchanged, regression only) | `pytest -q tests/test_windows_host_session.py tests/test_moonlight_online_http_boundary.py` | 69 passed |

`scripts/static_check.py` is a lint, not a compiler. It cannot prove the Go code
builds, that the `unsafe`/`syscall` calls are correctly typed, or that the DACL
assertions hold on a real runner. Those require `go build` / `go test` on the
Windows CI job that already exists in
`.github/workflows/moonlight-validation.yml` (`windows-sidecar`).

## Test coverage written but not executed

`internal/app/runner_test.go` — order, bypass refusal, generation mismatch,
malformed frame, EOF, stop during handshake, preflight failure, handshake failure,
window overflow, renew strictness. Runs anywhere, no OS objects.

`internal/ipc/wire_test.go` — bounds (0, 8192, 8193, 0xFFFFFFFF), UTF-8 rejection,
frame independence. Runs anywhere.

`internal/ipc/pipe_windows_test.go` — real pipes: name randomness and shape, live
DACL is protected and grants exactly the current user SID, remote-client flag and
single instance, second instance refused, client PID accepted and refused, accept
timeout, abort-when-parent-gone, parent-exit detection, dead-pid detection.

`internal/app/service_windows_test.go` — end-to-end over a real pipe: prepared →
channel → authorize → ready with a real `GetTickCount64` deadline, stop, log
redaction; wrong-parent refusal before any engine work; missing parent; pipe-loss
teardown with the engine closed.

`internal/session/state_test.go` — gate window/renew/expiry/suspend-clamp and the
phase machine, including "no forwarding before authorize".

## Known gaps (reported, not papered over)

1. **No transport engine in this build.** `cmd/kanade-sidecar` leaves
   `engineFactory` nil, so the binary exits with `engine` before creating a pipe.
   `internal/engine` is the transport-library lane's package; this lane must not
   invent an implementation.
2. **`go test` has not run.** The tests above are unverified against a compiler.
3. **`ConnectNamedPipe` cancellation.** The accept is synchronous (no overlapped
   I/O), so Windows does not guarantee that closing the handle releases a blocked
   call, and closing a handle another thread is blocked on can release a recycled
   handle value. On abort or timeout the server marks itself unusable *without*
   closing the handle, and the process exits, which is what reclaims the call.
   `Service.Run` returns immediately in that state. Reusable accepts would need
   overlapped `ConnectNamedPipe` + `CancelIoEx`; that is deliberately not done
   here instead of being hand-waved.
4. **`x/sys/windows` was not adopted.** The lane is standard-library only. The
   security descriptor is now built from SDDL rather than by hand-assembling
   `SECURITY_DESCRIPTOR`/`ACL`/`ACE`, which removes most of the manual
   `unsafe` structure work; the remaining `unsafe` use is reading a live
   descriptor, a SID and an ACL header. If the dependency owner prefers
   `x/sys/windows`, the swap is local to `pipe_windows.go`.
5. **`go.mod` module path is provisional** (`github.com/LeiSureLyYrsc/Kanade/agents/windows/transport`).
   If the transport-library lane picks another path, only the import lines in
   `cmd/kanade-sidecar` change.
6. **`tests/test_windows_sidecar_process.py` currently fails to import**
   (`IndentationError`), in the parent-side lane. Not touched here.
