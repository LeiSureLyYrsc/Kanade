# Kanade Windows online sidecar — P2 primitives (pre-integration)

**Status: independently testable primitives only; no online streaming, no
acceptance, no activation.** This lane deliberately stops before any operational
forwarding. It implements the safe pieces of `MOONLIGHT-ONLINE-PLAN.md` §3.1.4,
§3.2 and §7 that can be verified without a second machine, a reviewed transport,
or any change to running services.

Nothing here registers with the OS, autostarts, listens, dials, proxies,
persists a credential or talks to a network endpoint in tests. No package
entrypoint starts a sidecar.

## What is here

| Module | Responsibility |
|---|---|
| `kanade_win32/ports.py` | Fixed six-port group reservation: TCP `47989/47984/48010`, UDP `47998/47999/48000`, IPv4 `127.0.0.1` only, `SO_EXCLUSIVEADDRUSE` before bind, bound-but-**unlistened** TCP reservations, whole-group rollback on any conflict (including the last UDP port). TCP `47990`/UDP `48001` can never appear. |
| `kanade_win32/lease.py` | Independent monotonic per-end lease bound to one `session_id` + one `run_id`. Each accepted response contributes at most `request_start_mono + min(lease_until − server_time − 1, cap)`, including one second for clock quantization and never measured from receipt. Windows uptime includes suspend. No revival after expiry or revocation. |
| `kanade_win32/run.py` | `SessionRun` owns reservation and terminal release. Activation requires both a confirmed local lease and a verified transport peer; even then, it never starts a listener. The caller must drive the watchdog and IPC-loss hooks; no real IPC/process adapter is included. |

## REM-2 process + IPC lane (new)

The production child lives there as Go, not Python:

| Path | Responsibility |
|---|---|
| `transport/cmd/kanade-sidecar/` | **The** sidecar process. Creates the pipe with a protected current-user DACL, verifies the parent PID, drives the staged protocol, owns its own absolute deadline, prints at most one fixed token. |
| `src/kanade/_win32_rem2.py` | Audited `ctypes` bindings: pinned file handles (read-only, `FILE_SHARE_READ` only, reparse/alias refusal), ancestor pinning, suspended spawn with `NUL` std handles, overlapped named pipes, kernel pipe-owner PID, per-user pipe DACL. |
| `src/kanade/windows_sidecar_process.py` | Parent side: pinned spawn, fixed frame schema (`version: 1`, UUID4 ids, duplicate-key refusal, 1..8192 byte frames), staged calls (`prepare` -> `await_channel` -> `authorize` -> `renew`/`poll`/`stop`), `SidecarTransport` for the host-control seam, and `SidecarSession` (releases the prestarted child on every exit path). |
| `src/kanade/windows_host_lab.py` | Foundation provenance gate: requires an isolated instance configured `lan_encryption_mode = 2`; file-only inspection is always reported unverified. Also the foreground CLI `python -m kanade.windows_host_lab --config <manifest>`. |

There is **no Python child in product code**. `tests/rem2_child_double.py` is a
test-only double used because the Go binary cannot be built locally.

The staged order is `start -> prepared -> channel -> authorize -> ready`; see
[the IPC contract](../../docs/m2a-rem2-sidecar-ipc.md) for the full key set, exit
codes, provenance steps and the adapter boundary.

## Host control-plane adapter (read-only)

`src/kanade/windows_host_session.py` holds the *control-plane* half. In this
revision it is a **read-only offer preflight**:

- `HostOfferPreflight.inspect(session_id)` reads `GET /v1/sessions/{id}`,
  verifies the response describes the requested session, checks the fixed client
  installation/key version, the enrolled host, the offer window, the sidecar's
  `verified` provenance and runtime liveness — and returns a report.
- It **cannot mutate session state**: `KanadeSessionApi` exposes only the two
  GET routes, and there is no accept/ticket/activate/renew/close method at all.
  A declined offer is left to expire on the server; it is never force-closed.
- A successful preflight reports `accept_unimplemented`. It never claims the
  offer was taken up.
- The local Foundation target is **fixed in code** (`127.0.0.1` plus the locked
  six-port group), not a policy field, so a caller cannot widen it. The pinned
  Foundation SHA-256 and the client fingerprint must be canonical digests.
- `build_activation_proof` and `channel_binding_wire` fix the
  `session-activation-v1` wire format byte-for-byte against the server, but have
  no caller here while the transport decision is pending.

## Hard boundaries (unchanged from the plan)

- **No forwarding / no proxy.** This package never listens, accepts, relays or
  forwards a byte. There is no configurable product proxy and no ad-hoc
  encryption; the only encryption path allowed later is a reviewed transport
  library behind the `PeerVerifier` seam.
- **No activation without a reviewed transport.** Permanently modifying
  `moonlight-common-c`, rewriting TLS, disabling certificate checks or
  broadening ports are hard stops requiring separate approval.
- **No autostart, no services, no persistence.** The reservation dies with the
  process (best effort on `close()`).
- **No real local ports in verification.** Tests use in-memory socket doubles or
  OS-assigned ephemeral ports via the `SyntheticPortSource` seam, which rejects
  the locked group, the forbidden management ports and anything below the IANA
  dynamic/private range.
- **No secrets, no external writes.** Nothing here reads credentials, writes
  outside this tree, or talks to any network endpoint in tests.

The REM-2 lane added below does spawn a child process and open a named pipe, but
still no GameStream port, no network endpoint, and no credential. Its child gets
`\\.\NUL` for all three standard handles and cannot print.

## Foundation configuration requirement (REM-2)

The locked Foundation classifies a loopback peer as `PC`/`LAN`
(`src/network.cpp:269-275`) and applies `lan_encryption_mode`, which defaults to
`NEVER` (`src/config.cpp:554`). Only a non-`NEVER` value makes
`src/rtsp.cpp:1279-1298` offer and request native media encryption.

So the online host lane requires a **separately configured, isolated** Foundation
instance with `lan_encryption_mode = 2` in its own config. This repository never
edits a Foundation config.

Two constraints follow from Foundation's own argument handling: the config is a
**single positional argument** (`src/config.cpp:1837`; there is no `--config`
flag, and `--name` is a subcommand that stops parsing), and a positional config
does **not** isolate appdata (`src/config.cpp:1874` still creates `<exe>/config`),
so the caller must stage a portable tree.

`kanade/windows_host_lab.py` refuses anything else, never claims a verified
instance from a string, and cannot verify a file it did not hold across the
spawn; see [docs/m2a-rem2-sidecar-ipc.md](../../docs/m2a-rem2-sidecar-ipc.md).

## Run the tests

Requires Python 3.12+ on Windows x64 (stdlib only, no dependencies):

```powershell
cd D:\Github\RemoteAPP\Kanade\agents\windows
python -B -m unittest discover -s tests -t . -v
```

The control-plane preflight tests live in the main suite:

```powershell
cd D:\Github\RemoteAPP\Kanade
.\.venv\Scripts\python.exe -B -m pytest -q tests/test_windows_host_session.py
```

The REM-2 process/IPC and Foundation-gate tests also live in the main suite. They
spawn `tests/rem2_child_double.py` (never a real transport, never a Foundation
instance) and skip on non-Windows:

```powershell
.\.venv\Scripts\python.exe -B -m pytest -q tests/test_windows_sidecar_process.py tests/test_windows_host_lab.py tests/test_windows_host_lab_foreground.py
```

`tests/test_windows_host_lab_foreground.py` drives the **real**
`HostSessionOrchestrator` and the real child process against a synthetic control
plane, and covers the foreground loop's refusals and the CLI.

The foreground command itself (refuses on this machine, see the contract):

```powershell
.\.venv\Scripts\python.exe -B -m kanade.windows_host_lab --config <manifest.json>
```

These need the **base** interpreter image, not the venv launcher shim: the shim
re-execs, so the pipe server would be a grandchild and the PID gate would (quite
correctly) refuse the run. The tests resolve `sys._base_executable` themselves.

The real-socket smoke test self-skips if loopback binds are unavailable;
everything else runs against in-memory doubles with synthetic port numbers.

## Explicitly not done (parent/integration lane)

- Operational forwarding, TCP half-close handling, UDP association state.
- Reviewed transport-library selection and the real `PeerVerifier`.
- Host accept/activation wiring in the control plane; the REM-2 parent/child
  process pair exists and is tested, but nothing in the shipping product starts
  it, and `windows_host_session.py` still owns the accept/activation loop.
- Service/autostart packaging or dual-machine acceptance.

## Verification status

- **Implemented here:** port-group reservation, monotonic lease gate, read-only
  preflight, canonical activation encodings, contract documentation, the REM-2
  parent-side process/IPC lane and the Foundation config gate.
- **Verified here:** parent framing/staging/supervision against a test double on
  real loopback pipes; no DB, no network, no Foundation instance, no second host,
  and the Go child itself was not built.
- **Not verified:** any real Windows data path, dual-machine run, or streaming
  claim. Those require approved hardware, a reviewed transport and CI artifacts.
