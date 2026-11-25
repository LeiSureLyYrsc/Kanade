# M1 notification contract

Connect to `/v1/events` with `Authorization: Bearer <installation access token>` over WSS (plain WS only for loopback development). Never place tokens in a URL. Authentication is checked again on each poll. There are no incoming application messages. Use REST for decisions and heartbeat; transport ping/pong is independent of a host's presence lease.

Each notification contains `event_id`, `type`, `object_id`, `session_id` (null except for session events), a socket-local `seq`, and Unix `expires_at`. Only the target installation can see the notification. Delivery can repeat across reconnects. De-duplicate by event ID; fetch the authoritative REST object before acting. A queue exceeding the 100-event replay window produces `snapshot.required` and a disconnect. After reconnecting always reload pending requests, devices and any known session. No PIN, ticket, TURN password or media is carried on this socket. Candidate signalling is outside M1.

## Session notifications and recovery

Session events use these types and carry only ids:

| Event | Sent when |
|---|---|
| `session.offered` | a client offered a session on a grant |
| `session.accepted` | the host accepted; the client may begin the tunnel |
| `session.closed` | either side, a revoke, a rekey, a lease/offer expiry or an activation conflict closed it |

A host that receives `session.offered` must read `GET /v1/sessions/{id}` before
acting. A participant that lost its response, or was told `snapshot.required`,
reads `GET /v1/sessions/current` — its own open session or `null`, never another
installation's. Both reads include `server_time`; anchor deadlines as
`lease_until - server_time` seconds on a monotonic clock (see
`session-activation-v1.md`).

No mutation is retried on this socket or after an ambiguous timeout: `accept`,
`tickets`, `activate`, `renew` and `DELETE` are at most once per run and a lost
response is reconciled by reading, not by re-sending.
