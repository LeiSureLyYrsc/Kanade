# Two-PC offline input check (Windows)

Copy only the reviewed host manifest, Moonlight managed runtime JSON and the portable Core's `config/sunshine.conf` into a private local staging directory. Do not copy a state directory, sealed key, credential, private CA key, token, or pairing/session record. Public keys are expected, but IDs, paths and addresses are still private operational data: do not publish the copies. Neither PC needs the other PC's disks mounted. Paths **inside** each manifest describe that PC and are not opened by this tool.

From the Kanade checkout with its installed Python environment, use an independently reviewed **tagged sidecar artifact's SHA-256** (lowercase hex), not a digest copied from either manifest:

```powershell
.\.venv\Scripts\python.exe scripts/lab/check_inputs.py .\stage\host.json .\stage\runtime.json .\stage\sunshine.conf $TaggedSha256 'D:\MoonlightLab'
```

The last argument is the client's actual approved root, not the staging directory. The check reads the three named local files only as configuration inputs, writes nothing, and emits fixed result codes. Exit 0 means consistent declarations, 1 refusal, 2 incorrect usage. `tests/test_online_lab_inputs.py` contains a complete synthetic pair illustrating both schemas; the fixture's fake pins and keys are **not** deployment defaults.

Host `peer_key` and `peer_installation_id` identify the **client**. Moonlight `peer.host_public_key` and `peer.host_installation_id` identify the **host**; compare those plus host ID and key version against the host's independently verified enrollment, as the host manifest doesn't declare its own identity. The outer QUIC endpoints reverse between manifests; Core stays loopback-only. Use the identical canonical remote HTTPS origin in both files. Verify DNS, certificate trust and actual remote service identity on each PC: no network lookup is performed here.

The checker compares sidecar pins but does not authenticate a tag or hash either installed executable. It checks Core config bytes against the host pin, permitted settings and portable path layout. It cannot attest to a disk layout, detect a reparse point on a remote disk, check loaded process identity, prove credentials or test isolation/connectivity. Retain all native per-PC preflight, provenance, authorization and runtime checks. No live settings are changed.
