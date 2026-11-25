# Host sidecar IPC + process contract (`Kanade-REM2`)

Status: **implemented as an offline-verified parent-side process interface.** No
transport, no TLS, no GameStream port, no Foundation instance and no network
endpoint is exercised by anything here.

Source of truth:

* `src/kanade/windows_sidecar_process.py` — protocol, parent, `TransportSession`
  binding;
* `src/kanade/_win32_rem2.py` — audited Win32 bindings;
* `src/kanade/windows_host_lab.py` — Foundation provenance gate;
* `agents/windows/transport/` — **the** child, a Go program
  (`cmd/kanade-sidecar`). This lane writes no Python child: the only Python child
  is `tests/rem2_child_double.py`, a test double never imported by product code.

## Corrected design points

Three earlier drafts were wrong in ways this revision fixes.

1. **Ordering.** `authorize` is not the first thing sent. The order is
   `start -> prepared -> channel -> authorize -> ready`. `prepared` must arrive
   before the parent accepts a session over HTTPS; `channel` carries the TLS
   exporter of a connection that carries **no port mappings yet**; `authorize`
   is sent only after the host-control lane has both API confirmations on that
   same exporter.
2. **Provenance.** Hashing one path and then executing another proves nothing.
   The parent opens the approved executable read-only with `FILE_SHARE_READ`
   only, refuses reparse points and path aliases, pins every ancestor directory
   without delete sharing, spawns **suspended** with a full image path, verifies
   the child's loaded image identity against the held handle, then resumes it. A
   PID check alone is not treated as sufficient.
3. **Lease authority.** The child owns its deadline. `deadline_ms` is an absolute
   `GetTickCount64` value; the child wakes at least every 500 ms and releases the
   group at or before that instant even if the parent is gone. The parent
   enforces the same absolute deadline on its own clock.

## Endpoints and pipe

```
\\.\pipe\Kanade-REM2-<32 lowercase hex>
```

* Child: `CreateNamedPipeW` with `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`
  and a protected DACL granting only the current user's SID.
* Parent: `CreateFileW` with **no sharing**, overlapped, byte mode.
* The parent asks the kernel (`GetNamedPipeServerProcessId`) which process owns
  the server end, requires exactly the PID it spawned, and checks again
  immediately before the frame that carries the seed. A mismatch closes the pipe
  before anything is sent.
* Sealed child command line: `--pipe <32 hex> --parent-pid <decimal>`, in that
  order, nothing else.
* Endpoints (`local`, `peer`) are canonical dotted-quad IPv4 literals with an
  explicit port. Hostnames, IPv6, leading zeros, implicit ports, unspecified and
  multicast addresses, and the two forbidden ports (`47990` management, `48001`
  microphone) are refused.

## Frames

4-byte little-endian length (1..8192) + UTF-8 JSON with **exactly** these keys.
A missing key, an extra key, a **duplicate** key, `version != 1`, a non-canonical
lowercase UUID or a non-canonical base64 digest is a protocol violation that ends
the run permanently. `deadline_ms` is an unquoted decimal integer: no sign, no
leading zero, never a float or a string.

| type | sender | extra keys |
|---|---|---|
| `start` | parent | `role` (`"host"`), `local`, `peer`, `local_seed`, `peer_key` |
| `prepared` | child | -- |
| `channel` | child | `exporter` (base64, 32 raw bytes) |
| `authorize` | parent | `deadline_ms` (absolute ticks) |
| `renew` | parent | `deadline_ms` |
| `ready` | child | -- |
| `stop` | parent | -- |

Common keys on every frame: `version`, `session_id`, `run_id`, `type`.

There is **no `error` frame**. The Go child reports a refusal by exit code and, at
most, one fixed stderr token:

| exit | meaning |
|---|---|
| 0 | ok |
| 2 | usage |
| 3 | pipe |
| 4 | peer pid mismatch |
| 5 | protocol |
| 6 | handshake |
| 7 | engine |
| 8 | parent exited |
| 9 | lease expired |
| 10 | stopped |
| 11 | authorize timeout |

The parent reports a dead child as `child_exited:<classification>` and never
invents an error payload. It also never reads the child's stderr.

## Secrets

`local_seed` is the host installation's Ed25519 seed and appears only in the
`start` frame, after the kernel PID check.

* `SpawnSpec.environment` accepts only `SYSTEMROOT`, `WINDIR`, `TEMP`, `TMP`,
  `PATH`, `PYTHONPATH`; anything else raises at construction.
* The child's three standard handles are `\\.\NUL`, so a chatty child cannot
  print to a console or a redirected log.
* Every refusal reason is a fixed token; no path, digest or secret is ever logged.

## Provenance

Executable gate, in order:

1. `open_pinned_file` — `GENERIC_READ` + `FILE_SHARE_READ`; refuses reparse
   points, directories and any kernel final path that differs from the request.
2. `hash_handle` — SHA-256 of the bytes read **through that handle**, against the
   operator pin.
3. `pin_ancestors` — every parent directory opened with
   `FILE_FLAG_OPEN_REPARSE_POINT`, `FILE_SHARE_READ|WRITE` and no
   `FILE_SHARE_DELETE`; any reparse point or alias refuses.
4. `create_process_suspended` — `lpApplicationName` is the pinned path, the
   working directory is approved, the child starts suspended.
5. `process_image_identity` — the child's loaded image must match the held
   handle's volume/file index/size and final path.
6. `ancestors_unchanged` — re-check the chain, then `ResumeThread`.

Auxiliary files the child loads (for example the Go binary's own helper) are
pinned the same way through `SpawnSpec.auxiliary`; they are proven *immutable*,
not proven *loaded*.

## Foundation configuration gate

The locked Foundation classifies loopback as `PC`/`LAN` (`src/network.cpp:269-275`)
and applies `lan_encryption_mode`, whose default is `NEVER`
(`src/config.cpp:554`). `src/rtsp.cpp:1279-1298` offers and requests native media
encryption only when that mode is not `NEVER`.

So the online host lane requires a **separately configured, isolated** Foundation
instance whose config explicitly sets `lan_encryption_mode = 2`. This repository
never writes that config.

Two facts the gate must not pretend to know:

* Foundation takes its config as a **single positional argument**
  (`src/config.cpp:1837`). There is no `--config` flag, and `--name` is a
  subcommand that stops option parsing (`:1826-1832`).
* A positional config does **not** isolate appdata: `src/config.cpp:1874` still
  creates `<exe>/config`. The caller must stage an isolated portable tree.

`windows_host_lab` enforces:

* absent key -> `lan_encryption_absent` (never assume a default);
* `0` -> `lan_encryption_disabled`, `1` -> `lan_encryption_optional`,
  3+ or non-integer -> `config_invalid`;
* duplicate `lan_encryption_mode` -> `config_ambiguous` (Foundation's
  `unordered_map` would keep an unspecified one);
* a `port` that would push `47990`/`48001` into the group -> `config_invalid`.

`inspect_foundation_files` is file-only and permanently reports
`attachment="unverified_no_process_access"` with an `instance_not_attested`
blocker.

`verify_spawned_foundation` returns `verified=True` only when:

* the process was spawned by the caller and its loaded image identity equals the
  pinned executable's;
* the caller supplies the **config handles it held across that spawn**, and every
  one hashes to the expected digest and names a single file.

Passing no handles refuses with `config_not_pinned`: a path re-opened after the
fact proves nothing about what the instance read.

Even then the report is bounded: it proves which config file was pinned for the
instance, not that Foundation accepted every value, and not that a session
negotiated encryption. Those remain dual-machine evidence. Nothing in this module
starts, stops or probes a Foundation process.

## Foreground lab CLI

```powershell
python -m kanade.windows_host_lab --config <manifest.json>
```

That is the whole interface: one named manifest path, no other flag, and no
argument can widen a gate. `--help` prints the usage line. Exit codes are fixed:

| code | meaning |
|---|---|
| 0 | run completed (unreachable until an approved isolated instance exists) |
| 2 | usage error, or the manifest itself was refused |
| 3 | preflight refused (one or more checks failed) |
| 4 | isolation gate refused: a canonical port is busy, or no verified isolated instance exists |

### Manifest schema (`version: 1`, exactly these keys)

| key | type | rule |
|---|---|---|
| `version` | int | exactly `1` |
| `api_url` | string | `https://` origin only; no credentials, path, query or fragment |
| `ca_bundle` | string \| null | private CA PEM path, or `null` |
| `state_dir` | string | DPAPI-sealed identity directory (must resolve on `D:`) |
| `client_installation_id` | string | the single accepted client installation |
| `client_key_fingerprint` | string | 64 lowercase hex |
| `client_key_version` | int | `>= 1` |
| `foundation_pin_sha256` | string | 64 lowercase hex |
| `foundation_executable` | string | approved path |
| `foundation_executable_sha256` | string | 64 lowercase hex |
| `foundation_config` | string | path |
| `foundation_config_sha256` | string | 64 lowercase hex |
| `transport_executable` | string | approved path |
| `transport_sha256` | string | 64 lowercase hex |
| `transport_args` | list of strings | frozen argv, `--pipe`/`--parent-pid` appended |
| `transport_workdir` | string | approved working directory |
| `transport_auxiliary` | list of paths | extra files pinned for the run |
| `local_endpoint` | string | canonical IPv4 `a.b.c.d:port`, not `0.0.0.0`/multicast |
| `peer_endpoint` | string | same rules |
| `peer_installation_id` | string | the one bound peer |
| `peer_key` | string | **public** Ed25519 key, canonical base64 of 32 bytes |

Unknown, missing or duplicated keys are refused. The manifest carries **no
secret**: the installation seed is unsealed from the DPAPI store at run time and
never appears in the file, in argv, in the environment or in a log. Error text is
a fixed token plus at most a key name; a rejected value is never echoed.

### What the CLI does, in order

1. Load and validate the manifest.
2. Preflight, read-only: sealed identity opens by DPAPI (no plaintext path),
   every pinned file hashes, the Foundation config bytes are parsed
   (`lan_encryption_mode = 2` mandatory), the canonical six ports are free.
3. `require_isolation_ready`: refuse unless an **isolated, verified** Foundation
   instance exists. On this machine the live instance holds `47984/47989/48010`,
   so the gate refuses with `foundation_port_group_busy`; the CLI never attaches
   to it and never launches one.
4. Below the gate, the real wiring exists and is exercised only by tests:
   `IdentityStore` → `HostSessionControlApi.device_login` → `heartbeat` →
   scoped `GET /v1/sessions/current` → pinned `prepare` →
   `HostSessionOrchestrator` → data-plane callback that compares the sidecar
   exporter with the verified channel and sends `authorize` at
   `floor(lease_deadline * 1000)` → `renew`/`poll` → Ctrl+C cleanup.

The transport engine is not linked from Python, so `run_host_session` refuses with
`transport_engine_unavailable` rather than fabricating a handshake.

`SidecarTransport` implements the host-control lane's `TransportSession`
structurally: `establish(session_id, run_id) -> ChannelView`, `verified()`,
`release()`. `ChannelView` has the same field names as `VerifiedChannel`
(`session_id`, `run_id`, `connection_id`, `exporter`, `peer_verified`,
`generation`, `peer_installation_id`, `peer_key_fingerprint`, `peer_role`) so it
satisfies that seam without importing or editing the other writer's module.

| sidecar event | host-control equivalent |
|---|---|
| `prepared` | the process is alive and the request is well-formed; now safe to `accept` |
| `channel(exporter)` | must equal `VerifiedChannel.exporter`; compare with `exporters_match` (`hmac.compare_digest`), refuse on mismatch |
| `ready` | the fixed port group is real; `start_data_plane(DataPlaneContext)` may run |
| child exit | `release()`; a terminal run never reopens |

Trust boundary, stated plainly: `peer_verified` is the *child's* assertion about a
handshake performed inside the process this parent spawned from a hash-pinned
image, so it is exactly as trustworthy as that reviewed Go transport and no more.

`SidecarSession` owns the prestarted child for one run and releases it on **every**
exit path — normal return, `OfferRefused` and `HostRunFailed` alike. It never
re-accepts an ambiguous session; that decision belongs to the lane.

## Verification status

* **Verified offline (Windows, this machine):** frame schema, duplicate-key
  refusal, endpoint and token refusals, executable/auxiliary pin mismatch,
  reparse and alias refusal, "pinned handle blocks replacement", the
  launcher-shim PID catch, the full staged flow against the test double,
  exporter mismatch, the child's own exit classifications, missing port group,
  deadline in the past, deadline beyond the cap, backwards renewal, expiry
  without any control call, guard during a blocking call, child-side lease
  release, independent teardown, `SidecarSession` release on both failure kinds,
  and the foreground loop against the **real** `HostSessionOrchestrator`
  (authorize-at-floor, channel/exporter refusals, offer-refused release).
* **Verified by running the CLI:** manifest refusal paths and exit codes 2/3,
  and the isolation gate refusing with `foundation_port_group_busy` because the
  live Foundation holds the canonical ports.
* **Not verified:** the Go child itself (no local Go build), any real
  transport/TLS, real GameStream port mapping, any Foundation instance, the
  host-control integration, dual-machine path, CI build, and the production
  client artifact.
