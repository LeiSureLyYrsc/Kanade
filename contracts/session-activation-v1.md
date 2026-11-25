# Session activation contract `session-activation-v1`

Status: **implemented on the control plane and on the host side.**
`src/kanade/windows_host_session.py` implements the host control-plane run
(`HostSessionOrchestrator`): one `accept` (reconciled by reading when the
response was lost), one host ticket, one verified transport channel from an
injected adapter, one `activate` bound to that channel's exporter, and a
fail-closed monotonic lease. The data plane is started only after the server
reports **both** activations for the session and the adapter still reports the
same live connection.

The reviewed QUIC/TLS transport itself is a **separate component** injected
through `TransportSession` (`establish` / `verified` / `release`); this module
never opens a socket, listens or forwards media. `KanadeTransportError` and
`HostRunFailed` mean the run failed closed; they are not evidence of a working
tunnel. The data path still requires that transport, real Windows DPAPI
identities and the dual-machine acceptance record described in
`MOONLIGHT-ONLINE-PLAN.md` §5.

## Purpose

`POST /v1/sessions/{session_id}/activate` lets each participant prove that it
holds its installation key and signed the binding it reports for an encrypted
connection. The opaque ticket is single-use and is never treated as an offline
token: possession of a live ticket is not sufficient on its own.

Kanade attests *that two participants agreed on one binding digest*. It cannot
attest which transport produced it. Consumers must independently enforce the
verified channel binding and keep their own monotonic lease deadlines.

## Request

```json
{
  "version": 1,
  "ticket": "<the caller's single-use ticket>",
  "channel_binding": "<43 chars, unpadded base64url, 32 raw bytes>",
  "proof": "<88 chars, standard base64, padded, 64 raw bytes>"
}
```

- `version` is a strict integer and only `1` exists. `true`, `"1"` and `1.0`
  are rejected (the published schema pins `const: 1`).
- `ticket` is the caller's own ticket, obtained from `accept` (host) or
  `POST /sessions/{id}/tickets` (either side).
- `channel_binding` is the **strict, canonical, unpadded base64url** encoding of
  exactly 32 bytes: the SHA-256-sized TLS exporter digest of the one encrypted
  connection both participants claim to share. Padding, the standard alphabet,
  whitespace and any second spelling of the same bytes are refused.
- `proof` is the **canonical** Ed25519 wire spelling: standard base64, padded,
  exactly 64 raw bytes. URL-safe spellings and missing padding are refused
  before verification.

Unknown fields are forbidden. `role`, `installation_id`, `session_id` and
`key_version` are **never** accepted from the caller.

## Canonical signed message

The signed bytes are the domain-separation prefix

```
kanade.session-activation.v1\n
```

followed by canonical JSON (sorted keys, compact separators, ASCII) of exactly
nine top-level fields:

```json
{
  "channel_binding": "<64 lowercase hex chars>",
  "client_installation_id": "<uuid>",
  "client_key_version": 1,
  "host_installation_id": "<uuid>",
  "host_key_version": 1,
  "role": "host" | "client",
  "session_id": "<uuid>",
  "ticket_sha256": "<64 lowercase hex chars>",
  "version": 1
}
```

- `channel_binding` is the **hex** digest, i.e. the decoded form of the wire
  field, so the signed value and the stored value are the same thing.
- `ticket_sha256` is `SHA-256(UTF-8(ticket))` in lowercase hex — the same digest
  the server stores. The ticket itself never appears in the message.
- Both installation ids and both key versions come from the locked session row.
- `role` is the signing participant's own role.

`src/kanade/security/session_activation.py` is the single place these bytes are
built, so server and client cannot drift.

## Response

```json
{
  "session": { ... },
  "role": "host" | "client",
  "activation": {
    "host":   {"activated": true, "activated_at": 1760000000},
    "client": {"activated": false, "activated_at": null},
    "both_activated": false
  },
  "server_time": 1760000000
}
```

Only *common* activation state is returned: booleans and timestamps. The ticket,
the proof, the binding digest and the per-side ticket id are never echoed, in
the body or in an error. `server_time` is read after the transaction commits, so
it is never earlier than the state it accompanies.

Subtract the authenticated `server_time` from `lease_until`, conservatively
allow for second-level quantization, and anchor that remaining interval on
the **local monotonic request-start time**, not the time a reply arrives. A
read or the peer's renewal must not extend a previously confirmed local
deadline. See `contracts/events.md` for the notification channel.

## Refusals

Errors use the shared envelope `{"detail": {"code": ..., "message": ...}}`.
Messages are static and never contain the ticket, the proof or the binding.

| Code | HTTP | Meaning |
|---|---|---|
| `channel_binding_invalid` | 400 | not a canonical 32-byte base64url digest |
| `activation_proof_invalid` | 401 | non-canonical spelling or signature mismatch |
| `ticket_invalid` | 401 | used, expired, revoked or scoped elsewhere |
| `not_session_participant` | 403 | caller is not a party to this session |
| `session_not_accepted` | 409 | host has not accepted yet |
| `lease_expired` | 409 | lease lapsed (recorded, `state_changed`) |
| `session_key_version_stale` | 409 | a participant rekeyed; session closed |
| `activation_conflict` | 409 | a different activation exists for this role; closed |
| `activation_mismatch` | 409 | the two participants disagreed on the binding; closed |

`state_changed: true` refusals are committed, because the transition they
describe is real; everything else is rolled back.

## Order of enforcement

All steps run in the caller's transaction under the standard lock order
(grant → installations ascending → session).

1. Decode the wire binding strictly (exactly 32 bytes, canonical spelling).
2. Decode the proof strictly (canonical standard base64, 64 bytes).
3. Lock; recheck grant, host, both installations, owner and rekey state.
4. Sample the clock **again after the locks** and require a live `active`
   session — time spent queued on a lock can only make refusals stricter.
5. Derive role, both installation ids and both key versions from the row; verify
   the Ed25519 proof against the caller's own installation key.
6. Exact replay (same installation, ticket digest, key version and binding) is a
   **nonextending receipt**: the recorded row is returned, no second ticket is
   spent, and `lease_until` never moves. It is only honoured while the session is
   open and the lease live, so a receipt can never revive a lapsed session.
7. Any other pre-existing row for this role closes the session
   (`activation_conflict`); a peer row with a different binding closes the
   session (`activation_mismatch`).
8. Spend the ticket with the same atomic single-row
   `UPDATE … WHERE scope AND unused AND unexpired` used by ticket consumption,
   then record the activation.

## Recovery read

`GET /v1/sessions/current` returns the caller's **own** open session, or
`{"session": null, "role": null, "activation": null, "server_time": ...}`. It is
scoped strictly to the calling client *or* host installation, never a listing.
It is registered before `/v1/sessions/{session_id}` on purpose.

Unlike `GET /v1/sessions/{id}`, recovery is an authorization path: a session
whose participant key was rotated is not recoverable — the rekey recheck runs and
records the `key_rotated` closure before reporting "no session".

## Host-side consumption

`HostSessionOrchestrator` (`src/kanade/windows_host_session.py`) is the only
host implementation. Its order is fixed:

1. **Read-only preflight** against the same exact participant/role/key scopes
   the contract uses, plus sidecar provenance (Foundation pin, `127.0.0.1`, the
   locked six ports) and a real transport-runtime liveness probe. Only a fresh
   `offered` snapshot passes: an `active` or settled session is refused, never
   adopted, re-accepted, re-ticketed or `DELETE`d. A refusal here sends nothing
   and leaves the offer to expire.
2. **One `accept`, exactly once.** A definite server refusal (including
   `session_already_accepted`) is reported by name and closes nothing. An
   unknown outcome (transport fault) is diagnosed with one read-only
   `GET /v1/sessions/current`, then the run fails closed with
   `accept_ambiguous`: no replacement ticket is minted, the mutation is not
   re-sent and the session is not closed. `session-activation-v1` carries no
   server-side run nonce, so an `active` snapshot with no activation cannot
   distinguish "this run's accept committed" from "a parallel host process on
   the same installation accepted it". The wrapper must close its local sidecar
   on **every** `begin` outcome and let the offer/lease reach its TTL.
3. **One verified channel** from the injected `TransportSession`. The adapter
   reports a 32-byte exporter, `peer_verified`, the peer installation id, its
   Ed25519 fingerprint and a strictly increasing generation; all of them are
   checked against the policy, and a reconnecting adapter invalidates the run.
4. **One `activate`** whose proof is signed over exactly that exporter. No
   activation is retried: a refused or ambiguous response fails the run closed
   and the channel is released.
5. **Both activations, same connection.** The data plane starts only when the
   server reports `both_activated` *and* `TransportSession.verified()` still
   returns the same connection id, exporter and generation, *and* the local
   monotonic deadline is live, *and* provenance plus runtime liveness still
   hold. Every later `poll()` re-reads the session, so a revocation after
   streaming started stops the run.
6. **Local lease**, identical arithmetic to
   `agents/windows/kanade_win32/lease.py` and independent of it:
   `deadline = request_start_mono + min(lease_until - server_time - 1,
   max_local_lease_seconds)`. Deadlines only move strictly forward; a
   non-extending, replayed, backwards or post-expiry renewal fails closed. A
   renewal whose response was lost is not retried, and the old deadline stands.

Any post-accept failure releases the channel, best-effort `DELETE`s the session,
and leaves the run terminal. The one exception is an **unknown accept outcome**,
where ownership was never established: nothing is closed there, and the session
is left to its owner and TTL. A run is never restarted implicitly.

## Deliberately out of scope

- No opaque ticket is accepted as an offline verifiable token.
- No ICE candidate or media signalling is added to the event socket.
- The control plane never carries media, and this contract is not evidence of a
  working tunnel.
- The reviewed QUIC/TLS transport process/pipe is a separate component. Its
  absence, non-verification or loss is a refusal, never a fallback: there is no
  mock, plaintext or "always ready" adapter in this module.
