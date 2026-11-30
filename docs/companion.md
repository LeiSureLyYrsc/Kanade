# Kanade host companion (`kanade.companion`)

A runnable, minimal Windows console program that a person sitting at the streaming
host uses to answer **Kanade** pairing requests. It is the 主机伴随程序 of
`PLAN.md` §3 / §7 and implements decision **③A**:

- the Kanade companion handles **cloud** requests;
- the existing Foundation panel keeps handling the **native Sunshine PIN**;
- nothing is patched into `foundation-panel`, `.gitmodules` is untouched, and no
  C++ file changes.

This is an M1 control-plane component. There is no data plane in it.

## 应该去哪里？

- **管理员**去 Kanade 自己的 HTTPS 首页 `/` 配置 STUN/TURN。Foundation 的
  `stun_servers` 只用于它自己的 NAT 探测，不会配置 Kanade。
- **主机用户**去 Kanade 伴随程序登录并处理云端配对申请。伴随程序不管理 ICE。
- **首次原生配对**仍在 Foundation 面板输入 Moonlight 显示的 PIN。该面板没有
  “在线服务 / Kanade”是决定 ③A 的预期，不是安装失败。

## What it does

| | |
|---|---|
| Login / enroll | Account login, then this machine registers as a `host` installation by proving possession of a fresh Ed25519 key. |
| Restart | Re-authenticates through the device challenge, signing with the sealed installation key. No password is stored. |
| Device code | Shows the host device code after enrollment and can rotate it on request. |
| Add-device password | Prompts for the independent add-device password, twice, and sends it once. It is never echoed, logged or stored locally. |
| Pending requests | Lists requester account, client installation label, short installation fingerprint, method, truncated nonce and expiry. |
| Decision | `approve <n>` / `deny <n>` asks for a typed `yes`, then signs and submits. |
| Waiting | Polls for new requests and heartbeats while it waits. |
| Recovery | Retries transient failures with backoff, re-authenticates when the access token expires, and keeps working when a heartbeat fails. |
| Expiry | A request that has expired is reported and never signed. |

## What it deliberately does not do

- **No Sunshine PIN API.** It never calls `/api/pin`, `/api/pairing/pin`,
  `/api/pairing/pending`, or any Foundation port. Receiving a Kanade grant does
  **not** skip the native first-time PIN. A Kanade request id is not a Sunshine
  pending id, and this program never tries to correlate them.
- **No data plane.** No GameStream ports, no sockets, no ICE/STUN/TURN traffic,
  no media, no port mapping.
- **No token persistence.** Access and refresh tokens live in memory and die with
  the process.
- **No native PIN entry, no certificate import.** Sunshine certificates stay with
  Sunshine.

## Run it

```powershell
# In an approved Windows testing VM, with the project venv synced:
Set-Location D:\Github\RemoteAPP\Kanade
$env:PYTHONPATH = "$PWD\src"
.\.venv\Scripts\python.exe -m kanade.companion --api-url https://kanade.example
```

### Use the saved Foundation Core settings

The companion can optionally read only `kanade_enabled` and
`kanade_service_url` from the Core's saved `sunshine.conf`. Start Foundation
Core normally yourself; the companion does **not** start, restart or manage
Core or any other process. Then launch the companion in its own console,
pointing at the exact config file used by that Core instance:

```powershell
Set-Location D:\Github\RemoteAPP\Kanade
$env:PYTHONPATH = "$PWD\src"
\.venv\Scripts\python.exe -m kanade.companion `
  --foundation-config 'D:\Path\to\Foundation\config\sunshine.conf'
```

`--foundation-config` is explicit opt-in. The saved `kanade_enabled` must be
explicitly true, and `kanade_service_url` must be one HTTPS origin: a hostname,
IPv4 literal, or bracketed IPv6 literal, optionally followed by a numeric port
from 1 through 65535. Paths (including `/`), query strings, fragments,
credentials, whitespace and percent escapes are rejected. Missing settings,
disabled settings, duplicate target keys, unreadable files and ambiguous
syntax fail before the identity store is opened or any API request is made.
Sunshine `#` comments and bracket-list boundaries are parsed using its config
syntax; unrelated settings are ignored and are not shown or persisted by the
companion.

This mode cannot be combined with `--api-url`, `KANADE_API_URL` or
`--allow-api-change`; none can override the saved origin. A sealed identity
enrolled for another API origin is refused before network access. Use the
standalone `--api-url`/`KANADE_API_URL` interface when you intentionally want
the existing non-Foundation workflow. Do not bypass the origin guard to make an
old identity talk to a different service. If changing deployments, follow the
separate re-enrollment procedure and account for old grants on the old service.

The Foundation Core Web GUI's saved integration settings are **not** a Kanade
web login or companion identity. The companion still performs its own Kanade
account sign-in when enrolling; after enrollment it uses its own DPAPI-sealed
installation key. Being signed in to the Core Web GUI (or to a browser-based
Kanade User Center) does not sign the companion in, share browser cookies, or
grant it an identity. The companion is a separate process and console: it
handles cloud pairing requests only while it is running, and it does not show
the signed-in web account's session state. Foundation's native first-time PIN
is still handled separately in the Foundation panel.

Useful options:

| Option | Meaning |
|---|---|
| `--api-url` | Base URL. `https://` for any host; `http://` only for loopback. Also `KANADE_API_URL`. |
| `--foundation-config` | Explicitly load saved Core `kanade_enabled` + `kanade_service_url`; conflicts with `--api-url`, `KANADE_API_URL` and `--allow-api-change`. |
| `--ca-bundle` | PEM bundle with a private CA. Verification is **only** tightened, never disabled. Also `KANADE_API_CA_BUNDLE`. |
| `--state-dir` | Where the sealed identity lives. Also `KANADE_COMPANION_STATE_DIR`. Must resolve to local `D:`. |
| `--display-name` | Host name registered with the API. Defaults to `%COMPUTERNAME%`. |
| `--login` | Prefills the account login. |
| `--status` | Print pending requests once and exit. No waiting, no prompts. |
| `--force-enroll` | Replace the sealed identity with a new key. |
| `--allow-api-change` | Let an existing identity talk to a different API URL. |
| `--poll-interval`, `--heartbeat-interval` | Override the 5 s poll and 30 s heartbeat. |

There is deliberately **no** option to move the sealed identity onto `C:` — see
"Local state and the D: drive".

`python -m kanade.companion` is the supported invocation. On the current
Windows build host use the disk gate; do not bypass it with the VM command.

### First run

1. `Kanade login:` / `Kanade password:` — used once, then dropped.
2. The machine registers as a host; the device code is printed, grouped in fours.
3. The program offers to set the add-device password. Type `yes` to set one, or
   press Enter to skip and use `p` later.

### Commands while waiting

```text
approve <n>   approve request <n> (asks for 'yes')
deny <n>      deny request <n> (asks for 'yes')
i <n>         show full detail for request <n>
r             poll now
c             rotate the device code
p             set or replace the add-device password
s             show this host's identity summary
q             quit
```

Every action that changes state — approve, deny, rotate — asks for a typed `yes`
first. Only the whole word `yes` counts: `y`, `ok`, Enter or any other answer
cancels, and nothing is signed or changed. Setting the add-device password (`p`)
asks for it twice instead, and sends it once.

## Local state and the D: drive

The installation private key is the only secret at rest. By default it lives at
`D:\Github\RemoteAPP\build\kanade\companion\<user>\identity.dpapi` — a `build/`
path, because `scripts/sandbox` only grants write access to `Kanade/`, `.cache/`
and `build/` under the repository root. A bare `D:\Kanade` would be outside the
approved launcher's allowed roots and could not be written by a sandboxed run.

Override with `--state-dir` or `KANADE_COMPANION_STATE_DIR`; it must still
resolve to local `D:`.

- **DPAPI, user scope.** `CryptProtectData` is called without
  `CRYPTPROTECT_LOCAL_MACHINE`, with additional entropy
  `kanade.companion.identity.v1`. Only the same Windows user on the same machine
  can unseal it; another user gets a clear error rather than a silent failure.
- **Off the C: drive.** The path is resolved through junctions and symlinks
  first. A target on `C:`, a UNC path, or a device path is refused before
  anything is written. The payload is sealed before the file is opened. There is
  no override flag: the rule lives in `IdentityStore`, not in the CLI, so no
  caller can construct a store that bypasses it.
- **ACL hardening.** The companion may harden a private directory it creates;
  it never replaces the ACL of a pre-existing directory. It also restricts the
  newly written identity file to the current user. ACL failure is reported;
  the stored payload is already DPAPI ciphertext.
- **Atomic writes.** A temp file in the same directory is fsynced and then
  `os.replace`d over the target; no partial file is ever left behind.

The file holds: installation id, public key, sealed private key, API base URL,
host id, host display name, role and key version. It never holds an access
token, a refresh token, an account password or an add-device password.

Other Windows users, and anyone with the file alone, cannot use it. A user who
can already run code as you can unseal it — DPAPI is user-scope protection, not
protection from your own session.

## Transport rules

- HTTPS only. `http://` is accepted only for `localhost`, `127.0.0.0/8` and `::1`.
- Redirects are never followed, so a bearer token is never replayed to another
  origin.
- `trust_env=False`: system proxy settings and `.netrc` are ignored.
- Tokens travel in the `Authorization` header only, never in a URL.
- Errors are rendered from `detail.code` only; the server's free text is not
  replayed to the console.
- `redact()` strips anything shaped like `kat_…` / `krt_…` from every console line,
  plus any secret a caller explicitly passes (e.g. an add-device password).

## Canonical messages

Every signature is over a message the companion rebuilds locally with
`kanade.security.identity`:

| Purpose | Helper |
|---|---|
| Enroll | `identity.enrollment_message(...)` |
| Restart re-auth | `identity.device_login_message(...)` |
| Decision | `identity.decision_message(...)` |

`assert_canonical_message` then re-parses the server copy, checks `aud`, `v`,
`type`, rejects **unknown** fields (so a future server cannot smuggle extra
permissions into a signature), and requires every field the companion already
knows to match. If the server's message disagrees with the local one, nothing is
signed.

The private key never leaves the process: it is unsealed into an
`IdentityEnvelope` whose `repr` is masked, and is only passed to
`identity.sign_message`.

## API contract used

All paths live under `/v1` and use the bearer access token. This is what the
companion calls, in order.

| Call | Request | Response |
|---|---|---|
| `POST /auth/login` | `{login, password}` | `TokenPair` |
| `POST /installations/challenge` | `{role:"host", public_key, key_version, label}` | `{challenge_id, nonce, expires_at, canonical_message, purpose}` |
| `POST /installations` | `{challenge_id, proof}` | `201 {installation:{id, role, key_version}, created, tokens}`; `200` + no tokens when the same active key is re-posted |
| `POST /hosts` | `{display_name}` | `201 {host:{…}, device_code, device_code_formatted}` |
| `GET /hosts/{id}` | — | `HostOut` (no device code) |
| `POST /hosts/{id}/code:rotate` | `{}` | `{id, device_code, device_code_formatted, code_version, code_rotated_at}` |
| `PUT /hosts/{id}/add-password` | `{password}` | `{id, add_password_set, password_updated_at}` |
| `POST /installations/heartbeat` (alias `/heartbeat`) | `{}` | `{installation_id, host_id, code_version, last_seen_at}` |
| `GET /hosts/{id}/pair-requests?state=pending` | — | `{host_id, server_time, items:[…]}` |
| `POST /pair-requests/{id}/decision` | `{decision, nonce, proof}` | `PairRequestOut` (`id, state, grant_id?, decided_at`) |
| `POST /auth/device-challenge` | `{installation_id}` | `{challenge_id, nonce, expires_at, canonical_message, purpose}` |
| `POST /auth/device-token` | `{challenge_id, proof}` | `TokenPair` |
| `POST /auth/refresh` | `{refresh_token}` | `TokenPair` |

### Device code placement

An administrator or owner can open **Administration → 配对码管理** (`/admin/hosts`),
select an active Sunshine host, and enter a twelve-digit code or leave it blank
to generate one. The old code stops accepting new pairing requests; existing
grants are unchanged. A code already in use is rejected. Transfer the new code
securely to the intended operator; the portal cannot retrieve it later.

Heartbeat returns only the calling host's `host_id` and `code_version` (the
version is `null` for clients or disabled hosts), not plaintext. Sunshine must
only display a cached code if both its host ID and version match verified
heartbeat metadata. Hide a code that cannot be verified; if the version has
changed, ask the administrator for the new code rather than silently rotating
or claiming that the host received it. A change is discovered on the next
successful heartbeat; heartbeat is not a push channel.

`HostRegisteredOut` puts the code **beside** `host`, not inside it:

```json
{
  "host": { "id": "…", "display_name": "…", "code_version": 1, … },
  "device_code": "001234567890",
  "device_code_formatted": "0012-3456-7890"
}
```

New codes are twelve ASCII digits represented as strings, including leading
zeros. Existing alphanumeric codes continue to work until replaced. Registration
and successful rotation reveal the code only in that response. The companion flattens
it into one mapping so the code cannot be lost by reading `host` alone. If the
response is lost, the server answers a retry with `409 host_exists` and includes
`host_id` in `detail`; the companion then reads `GET /hosts/{id}` to recover the
record and tells the operator to rotate the code, because the original code is
unrecoverable. It never invents one. When that path runs without a live access
token (a restart rather than the first-run wizard), the companion first gets one
through the device challenge, so the recovery uses the same signed identity the
rest of the window uses.

### Pending item fields

`PairRequestOut` from the host-side list (the companion consumes exactly these):

```json
{
  "id": "…",
  "host_id": "…",
  "host_display_name": "Test Host",
  "method": "confirm",
  "state": "pending",
  "created_at": 1700000000,
  "expires_at": 1700000120,
  "decided_at": null,
  "requester_user_id": "…",
  "client_installation_id": "…",
  "grant_id": null,
  "idempotency_key": null,
  "nonce": "…",
  "requester_login": "friend@example.test",
  "client_label": "Friends-Laptop",
  "client_key_fingerprint": "<64 hex chars>",
  "client_key_version": 1,
  "client_installation_revoked": false
}
```

`nonce` and `expires_at` are required to sign anything. `client_key_fingerprint`
is required to **approve**: without a fingerprint the request is listed as
`deny only` and approval is refused, because PLAN.md §3 requires the host to see
a fingerprint digest before accepting.

If a list row carries a `host_id` that differs from the authenticating host, the
companion drops it: it never signs for a request addressed to another host.

`decision` is `approve` or `deny` — the values from
`kanade.security.identity.PAIR_DECISIONS`.

## Recovery behaviour

| Situation | Behaviour |
|---|---|
| Connect/TLS/timeout | Backoff from the poll interval, doubling up to 60 s, then keeps trying. Heartbeats keep their own schedule so a failing poll list cannot stretch the lease renewal too. |
| 5xx / 429 | Same backoff. |
| 401 on a normal call | One forced refresh and one retry, then proceeds. |
| Refresh rejected (401/403) | Tokens dropped, device login runs. |
| Refresh unavailable (5xx/429) | Treated as transient; tokens kept, because the refresh token may still be good. |
| Heartbeat failure | Warned once, retried on the next interval; the window stays open. |
| Installation unknown (401/403/404 on device login) | Fatal: the window stops with a message asking for `--force-enroll`. Retrying cannot fix a revoked installation, so it is not retried. |
| Host already registered (409 `host_exists`) | The existing host is read back using `detail.host_id`; the device code is reported as unknown with advice to rotate. |
| Decision returned 409 | Reported by code, list refreshed, window keeps running. |
| Request expired before signing | Refused locally, list refreshed, nothing signed. |
| Refresh forced by `--force-enroll` but credentials changed | Re-enrollment asks before replacing the sealed identity. |

Only the request deadlines drive polling; the wait between keystrokes is capped,
so `q` still works during a long backoff.

## Tests

`tests/test_companion.py` covers the full flow with a mock transport, a fake
clock and a scripted console. It needs no PostgreSQL, no network and no real
DPAPI; the one real-DPAPI test skips automatically when DPAPI is unavailable.

The suite overrides pytest's `tmp_path` so scratch state lands in
`D:\Github\RemoteAPP\build\kanade\tmp\companion-tests`, never in the system temp
directory. That keeps the tests under the same volume rule as production instead
of granting them an exemption production does not have.

Note: `tests/conftest.py` imports `fastapi` at module import time, so running
`pytest` at all requires a synced project virtualenv.

```powershell
uv run pytest tests/test_companion.py
```

## Boundaries with the rest of M1

| State | Owner |
|---|---|
| Added to Kanade (grant) | This program (approve/deny) and the password path on the client |
| Current connection authorized | Session/lease lane — **not** this program |
| Paired with Sunshine natively | Foundation panel, native PIN, manual |

Revoking a Kanade grant does not delete the Sunshine certificate, and this
program does not offer to. It also does not list or revoke grants; that belongs
to the host/client management surface.
