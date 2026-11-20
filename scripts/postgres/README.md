# Disposable PostgreSQL artifacts (prepared, verified, never started)

Status: **archive + extracted tree are pinned and verified on disk. No PostgreSQL
process has ever been executed from this host.** The PostgreSQL gate runs in the
D-backed VM, not here.

## What is on disk

| Item | Path |
|---|---|
| Archive | `D:\Github\RemoteAPP\.cache\pg\downloads\postgresql-17.12.0-x86_64-pc-windows-msvc.zip` |
| Vendor checksum | `...\postgresql-17.12.0-x86_64-pc-windows-msvc.zip.sha256` |
| Extracted tree | `D:\Github\RemoteAPP\.cache\pg\tools\theseus-pg-17.12.0-win64-msvc\postgresql-17.12.0-x86_64-pc-windows-msvc` |
| Pin manifest | `Kanade\scripts\postgres\pg_toolchain.json` |

## Exact identity

Source: <https://github.com/theseus-rs/postgresql-binaries> release `17.12.0`
(published 2026-11-12T19:43:32Z), asset
`postgresql-17.12.0-x86_64-pc-windows-msvc.zip`.

| Field | Value |
|---|---|
| Size | 49,403,508 bytes |
| SHA-256 | `e45909100dd4d7309981054d5625e70612150999d106741d1c01a5443be918bf` |
| Vendor `.sha256` | `e45909100dd4d7309981054d5625e70612150999d106741d1c01a5443be918bf` |
| GitHub release API `digest` | `sha256:e45909100dd4d7309981054d5625e70612150999d106741d1c01a5443be918bf` |

PostgreSQL 17.12, built from `REL_17_12` at commit
`702b3dc86d35bcc08c8e23cffa3c4d9fe9d32c85`, `source_patches: []`, MSVC x64
(PE machine `0x8664`). Vendor records `signature_verified: false`: trust rests on
TLS to github.com plus the three matching digests above and the pinned per-file
hashes.

## Verify (read-only, safe to run any time)

```
D:\Dev\Python312\python.exe Kanade\scripts\postgres\prepare.py verify
D:\Dev\Python312\python.exe Kanade\scripts\postgres\prepare.py status
D:\Dev\Python312\python.exe Kanade\scripts\postgres\inspect_archive.py
```

Expected: `archive pin: PASS`, `tree pin: PASS (16 files)`. `prepare.py` contains
no token, ACL, job-object or process-launch code and cannot start a database.
`inspect_archive.py` separately re-reads the archive, checks each pinned member
hash and PE machine, and confirms the embedded build manifest's source commit.

## Prepare (only if the archive or tree is missing)

```
D:\Dev\Python312\python.exe Kanade\scripts\postgres\prepare.py -Download
```

Downloads to the pinned SHA-256, rejects zip-slip/absolute/foreign-root entries,
refuses reparse points, then re-verifies all pinned hashes. Still starts nothing.

## Not included, on purpose

No lifecycle runner, no `initdb`/`postmaster`/`pg_ctl` driver, no sandbox
implementation. Enforcement and execution belong to the VM gate. See
`pg_toolchain.json` for the rejected candidates (`pgserver` wheel writes state
under `%LOCALAPPDATA%`; EDB official zips publish no checksum) and for the
policy/whitelist fields.
