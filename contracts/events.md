# M1 notification contract

Connect to `/v1/events` with `Authorization: Bearer <installation access token>` over WSS (plain WS only for loopback development). Never place tokens in a URL. Authentication is checked again on each poll. There are no incoming application messages. Use REST for decisions and heartbeat; transport ping/pong is independent of a host's presence lease.

Each notification contains `event_id`, `type`, `object_id`, `session_id` (null except for session events), a socket-local `seq`, and Unix `expires_at`. Only the target installation can see the notification. Delivery can repeat across reconnects. De-duplicate by event ID; fetch the authoritative REST object before acting. A queue exceeding the 100-event replay window produces `snapshot.required` and a disconnect. After reconnecting always reload pending requests, devices and any known session. No PIN, ticket, TURN password or media is carried on this socket. Candidate signalling is outside M1.
