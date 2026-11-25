# Windows sidecar IPC contract `windows-sidecar-ipc-v1`

Status: **implemented in `Kanade/agents/windows/transport/`; the transport library
behind the engine seam is not yet linked.** No data path is claimed by this
document. The parent (Moonlight V+ / Kanade companion) is the owner of the outer
session workflow; this file fixes only the local IPC half.

## Process model

The parent starts one **foreground** process per connection attempt:

```
kanade-sidecar --pipe <32 lowercase hex> --parent-pid <decimal>
```

- These are the **only** two arguments. The parent generates the 32-hex name,
  passes it in, and then dials `\\.\pipe\Kanade-REM2-<name>`. The child creates
  that pipe instance itself (so a squatter cannot own it) and never treats any
  other path as valid.
- The full path is `\\.\pipe\Kanade-REM2-<name>` — two backslashes, a dot, a
  backslash, the literal `pipe`, a backslash, and exactly 32 lowercase hex
  characters. No NUL, no suffix, no subdirectory, no uppercase.
- `--parent-pid` is the only identity assertion on the command line. It is a
  decimal positive `uint32`, never zero, never `0x`, never padded.
- **No other arguments exist.** A port, address, session id, key, seed, token,
  log path or timeout passed as a flag is a usage failure (`exit 2`), never
  ignored. Key material cannot legally appear on a command line at all.
- There is no service, no autostart, no scheduled task, no daemonisation and no
  persistence. The process exits when the run ends.

## Pipe

| Property | Value | Why |
|---|---|---|
| Namespace | `\\.\pipe\Kanade-REM2-<32 hex>` | Unique per process; not guessable from a fixed product name |
| Instances | exactly 1 (`FILE_FLAG_FIRST_PIPE_INSTANCE`) | A squatted or duplicated name fails instead of silently attaching |
| Clients | exactly 1 | One session, one run, one peer |
| DACL | explicit, **protected**, one `ACCESS_ALLOWED` ACE for the current user SID, `FILE_ALL_ACCESS` | No inherited ACEs can widen it; no other principal gets the pipe |
| Owner | current user SID (query token) | The SID is read from the process token, not assumed |
| Remote | `PIPE_REJECT_REMOTE_CLIENTS` | A remote SMB client is refused by the OS |
| Mode | byte, blocking | The 4-byte length prefix is ours, not the pipe's message mode |
| Buffers | 64 KiB in / out | Far above the 8 KiB frame cap |

**Client verification.** After `ConnectNamedPipe`, the server calls
`GetNamedPipeClientProcessId` and requires an exact match with `--parent-pid`.
A mismatch, an unreadable pid or a failure closes the pipe; there is no
"unverifiable but allowed" branch. The client side mirrors this with
`GetNamedPipeServerProcessId` before it trusts the connection.

**Accept cancellation.** `ConnectNamedPipe` is issued in *synchronous* mode
(there is no `FILE_FLAG_OVERLAPPED` and no overlapped I/O in this lane). Windows
does not guarantee that `CloseHandle` from another thread releases a blocked
synchronous `ConnectNamedPipe`, and closing a handle another thread is blocked on
can release a handle value that has already been recycled. Therefore, on abort
(parent gone) or timeout, the server marks itself unusable **without** closing the
handle: the process exits, and process exit is what reclaims the blocked call and
the handle. `Service.Run` returns immediately in that state so the exit is
prompt. If a future revision wants reusable accepts, it must switch to overlapped
`ConnectNamedPipe` + `CancelIoEx` rather than loosen this rule.

**Parent loss.** The child opens the parent process and waits on its handle
(`WaitForSingleObject(INFINITE)` on a `SYNCHRONIZE` handle). This is a
synchronous wait, not a poll, so suspend/resume cannot delay detection. An
exited or never-existing pid fails closed immediately.

## Framing

Every message is:

```
uint32 little-endian length (1..8192) || UTF-8 JSON object (exactly that many bytes)
```

- Length `0` is a violation, not an empty message. Length above `8192` is
  refused from the header alone, before any allocation.
- The payload must be valid UTF-8 and must be one JSON **object**. Arrays,
  scalars, `null` and trailing data after the closing brace are violations.
- **Every framing, UTF-8 or schema violation closes the connection.** There is no
  resynchronisation, no "skip bad frame", no retry.

## Common fields

Every message carries exactly these four:

| Field | Type | Rule |
|---|---|---|
| `type` | string | one of the nine fixed names below |
| `version` | integer | the JSON integer `1`; `"1"`, `1.0`, `true`, `2` are refused |
| `session_id` | string | canonical lowercase UUID, hyphenated, 36 chars |
| `run_id` | string | canonical lowercase UUID, hyphenated, 36 chars |

`session_id` and `run_id` are the **generation**. They are immutable for the
process: a message carrying another value terminates the run (`protocol` exit),
because a generation change is a different session and this process cannot serve
it.

The key set is **exact per type**: unknown fields are refused, missing fields are
refused, and a duplicated key is refused (a second spelling never merges
silently).

## Messages

### Parent → sidecar

| Type | Extra fields | Meaning |
|---|---|---|
| `start` | `role`, `local`, `peer`, `local_seed`, `peer_key` | The one bootstrap. Exactly once, first message. |
| `authorize` | `deadline_ms` | The one authorization. Accepted **only after `channel`**. |
| `renew` | `deadline_ms` | Strictly later deadline, before the old one. Only after `authorize`. |
| `stop` | — | Tear down now. |

`role` is `"client"` or `"host"`, fixed for the process lifetime.

`local` and `peer` are numeric IPv4 `a.b.c.d:port` strings. Refused:
`0.0.0.0`, port `0`, DNS names, IPv6, multicast, port above 65535.

`local_seed` and `peer_key` are **standard base64, padded**, exactly 32 raw
bytes, in the one canonical spelling. Re-encoding must reproduce the input, so
padding variants, whitespace, URL-safe alphabets and non-zero trailing bits are
refused. Neither value is ever logged, echoed in an error, put in an environment
variable or written to disk.

`deadline_ms` is an **absolute** Windows `GetTickCount64` value: a non-negative
JSON integer, never a string or a float. It is bounded on arrival:

- `authorize`: `0 < deadline - now <= 90000`. A window at or below `now`, or more
  than 90 s ahead, is refused.
- `renew`: `deadline > old_deadline`, `now < old_deadline`, and
  `deadline - now <= 90000`. A same-or-earlier deadline, a renewal after the old
  deadline, and a renewal before `authorize` are all refused.

The receiver re-measures against **its own** `GetTickCount64`, so a parent with a
wrong or ahead clock cannot stretch the window. `GetTickCount64` counts through
suspend, so a laptop that sleeps cannot preserve a lease it should have lost.

### Sidecar → parent

| Type | Extra fields | Meaning |
|---|---|---|
| `prepared` | — | Preflight succeeded. Sent **once**, before any accept. |
| `channel` | `exporter` | Verified handshake complete; `exporter` is the raw value. |
| `ready` | — | The fixed six-port group is listening. Sent **once**, last. |

`exporter` uses the same canonical padded standard base64, 32 raw bytes, as the
seed fields. It is never logged and never persisted.

**No other status is ever claimed.** There is no "connecting", "retrying",
"degraded" or "almost ready" message. A failure is a process exit with a fixed
classification, not a status frame.

## Order

```
start
  -> preflight
  -> prepared                 (once; parent may now accept on the host side)
  -> verified handshake       (bounded independently, no group listen)
  -> channel { exporter }     (once)
  -> authorize { deadline }   (only now, after both ends activated on one exporter)
  -> six-port group listen
  -> ready                    (once, last)
  -> relay (renew / expiry)
  -> teardown
```

`authorize` deliberately comes **after** `channel`. The parent computes the
deadline from the activation result, and activation needs the exporter, so
waiting for `authorize` before the handshake would deadlock. Accepting an
`authorize` before `channel` would be worse: it would open a forwarding window
without both activations having happened. Both are therefore protocol
violations.

The handshake budget (20 s) is a connection bound that carries **no lease** and
opens **nothing**: it cannot enable forwarding, and a `renew` during it is
refused because no window exists yet.

Authorization does not by itself open the six-port group; `ready` requires a live
authorization and a completed group listen, in that order.

## Exit classification

The process exits with a fixed code and, at most, one fixed stderr line of the
form `kanade-sidecar: <token>`. No payload, path, SID, key or exporter text is
ever written to stdout or stderr.

| Code | Token | Meaning |
|---|---|---|
| 0 | `ok` | clean end (not expected in normal operation) |
| 2 | `usage` | argument shape invalid |
| 3 | `pipe` | pipe creation, connect, framing or EOF failure |
| 4 | `peer_pid` | client process id did not match `--parent-pid` |
| 5 | `protocol` | version, schema, unknown/duplicate field, generation or ordering violation |
| 6 | `handshake` | handshake failed or the exporter was unavailable |
| 7 | `engine` | no transport engine, preflight, group listen or relay failure |
| 8 | `parent_exit` | the parent process exited |
| 9 | `lease_expired` | the local authorization window closed |
| 10 | `stopped` | `stop` was received |
| 11 | `authorize_timeout` | both ends did not activate in time |

Pipe EOF, a parse rejection, a parent exit, an expiry and `stop` all fail closed
**immediately**: sockets, streams and the UDP association are closed by
`Engine.Close()` before the process returns.

## What this contract does not cover

- The reviewed transport library, its handshake, exporter derivation and
  certificate/identity policy. That is the transport-library lane's decision; this
  contract only fixes when `channel` may be sent (after a verified full handshake)
  and that `ready` requires a live authorization.
- The fixed six Moonlight ports, their reservation rules and half-close handling.
- The outer session, ticket activation and lease renewal workflow, which the
  parent owns.

A binary built without a transport engine exits with code `7` **before** creating
a pipe, so no IPC endpoint ever implies a working data path.
