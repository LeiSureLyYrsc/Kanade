module github.com/LeiSureLyYrsc/Kanade/agents/windows/transport

go 1.26.0

// The only transport library. Pinned exactly; the release audit for this ref is
// v0.66.0 (published 2026-11-24), the first release after GHSA-vvgj-x9jq-8cj9
// (CVE-2026-40898, <= v0.59.0) and after the v0.49.1/v0.54.1/v0.55.0
// HANDSHAKE_DONE crash fix. No htts3/http3 packages are imported, so the QPACK
// advisories cannot be reached; the transport fix is still required.
require github.com/quic-go/quic-go v0.66.0

require (
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/net v0.56.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
)
