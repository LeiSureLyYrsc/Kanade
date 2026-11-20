# Kanade sandbox — D-only, fail-closed execution for M1 trusted tools

A self-contained Python 3.12 package (`kanade_sandbox`) that runs one approved
command under a Windows **write-restricted token**, where the only writable
locations are explicit directories on `D:`. It depends on nothing but the Python
standard library and reads no environment or global configuration to decide what
is allowed.

```
Kanade/scripts/sandbox/
├── README.md                  ← this contract
├── kanade_sandbox/
│   ├── __init__.py            public interface
│   ├── win32.py               ctypes bindings (no impersonation APIs bound at all)
│   ├── tokens.py              token field decoding (restricted SIDs, privileges…)
│   ├── policy.py              root/command allowlists (pure functions, no Win32)
│   ├── probe.py               kernel AccessCheck verification (read-only)
│   └── sandbox.py             token construction, ACL grant/restore, launch
└── tests/test_policy.py       37 read-only structural tests
```

---

## 1. Runner contract (for the Windows lane)

### Single entry point

```python
from kanade_sandbox import SandboxPolicy, run_sandboxed, SandboxUnavailable, SandboxViolation

policy = SandboxPolicy.default()          # Kanade, .cache, build on D:
result = run_sandboxed(
    [r"D:\Dev\Python312\python.exe", "-X", "utf8", "-m", "kanade.some_tool"],
    policy=policy,
    timeout=600,
)
```

`run_sandboxed` **raises** instead of returning a degraded result. The only two
failure types a caller must distinguish:

| Exception | Meaning | Correct reaction |
|---|---|---|
| `SandboxUnavailable` | The sandbox could not be *established* (token construction, verification, or `CreateProcessAsUserW` failed). **Nothing ran.** | Treat as a hard error; do not retry unsandboxed. |
| `SandboxViolation` | A security invariant did not hold (a control was writable, a root was not writable, an unknown verdict, or ACL restore failed). **Nothing ran, or it ran and ACLs could not be put back.** | Treat as a hard error and alert. |

`DeniedCommandError` / `DeniedRootError` / `ReparsePointError` (all subclasses of
`PolicyError`) mean the *request* was rejected before any token existed.

A returned `SandboxResult` means the sandbox was established, verified, and the
command was launched. Its fields:

```python
result.ok                  # exit_code == 0 and not timed_out
result.exit_code           # child's exit status
result.stdout / .stderr    # captured text (UTF-8, replacement on error)
result.restricted_sid      # the per-run random SID that was granted
result.child_token         # TokenReport read back from the live child
result.grants              # list of {path, access_mask, sddl_before, …}
result.restored            # [{"path": …, "restored": True}]
result.verification        # {"pre_grant": {...}, "post_grant": {...}}
result.notes               # human-readable trail of what was verified
result.to_dict()           # everything above, JSON-serialisable
```

**A non-zero exit code is not a sandbox failure.** It is the child's own result.
Check `result.ok`; inspect `result.notes` and `result.verification` when you need
to prove the isolation held.

### What the caller must supply

* An **absolute** path to an approved executable (basename must be one of
  `python.exe`, `pythonw.exe`, `uv.exe`, `uvx.exe`, `psql.exe`, `pg_ctl.exe`,
  `initdb.exe`, `postgres.exe`, `createdb.exe`, `dropdb.exe`).
* The executable must physically live inside `D:\Github\RemoteAPP\{Kanade,.cache,build}`
  or one of the approved read-only tool directories (`D:\Dev\Python312`,
  `D:\Dev\uv`, `D:\Dev\uv-tools`, `D:\Dev\uv-python`, `.cache\python-bin`,
  `.cache\uv-bin`).
* `D:\Dev\Python312\python.exe` and `D:\Dev\uv\uv.exe` are approved tool dirs, so
  both resolve without consulting `PATH`.

### What the sandbox guarantees

| Guarantee | Mechanism | Verified by |
|---|---|---|
| Only `D:` directories writable | fresh random restricted SID + `WRITE_RESTRICTED`; only that SID is granted, only on allowlisted roots | kernel `AccessCheck(FILE_ADD_FILE)` pre- and post-grant, plus deny controls on real `C:` paths |
| No ambient write access | pre-grant probe requires *every* target denied | `SandboxViolation` if any target is already writable |
| Inherited ACLs cannot widen access | `WRITE_RESTRICTED` is *additive*: a write check must be satisfied by the restricted SID, not just by `Users`/`Authenticated Users` | post-grant controls must still be denied |
| No privilege can bypass the check | `DISABLE_MAX_PRIVILEGE`; only `SeChangeNotifyPrivilege` may remain enabled (Windows keeps it, and it satisfies no write check) | `verify_restricted_token` rejects any other enabled privilege |
| Child cannot escape the token | child token read back while suspended, before `ResumeThread` | `SandboxViolation` if the child's restricted SID set differs |
| No user impersonation | no `LogonUser`/`ImpersonateLoggedOnUser`/`SetThreadToken` binding exists in `win32.py` | code surface |
| ACLs always restored | pre-change DACL snapshotted into Python memory; restored in `finally` on every path | `result.restored`; restore failure raises |
| No writes performed to check writes | probes are `AccessCheck` only; no file is created, opened for write, renamed or deleted | `tests/test_policy.py::TestProbeIsReadOnly` |
| Fail closed | every uncertainty raises | see exception table |

### Allowed roots

```
D:\Github\RemoteAPP\Kanade
D:\Github\RemoteAPP\.cache
D:\Github\RemoteAPP\build
```

Rejected unconditionally: `C:` in any form, UNC paths, `\\?\` / `\\.\` device
paths, drive roots, relative paths, any directory not named exactly
`Kanade`/`.cache`/`build`, any path whose ancestors include a reparse point, and
any path that resolves outside `D:\Github\RemoteAPP`. `.cache\tmp` contains a
junction to `C:\Windows\Temp` on this host — that is exactly what the reparse
check exists to refuse.

### Diagnostics (safe to call anywhere, writes nothing)

```python
from kanade_sandbox import describe_current_token, describe_process_token, probe_write_bit

print(describe_current_token().summary())
# user=S-1-5-21-… integrity=Medium restricted=False write_restricted=False \
# restricted_sids=0 privileges=5/1 enabled

report = describe_current_token().to_dict()   # user, groups, privileges,
                                              # restricted_sids, is_restricted,
                                              # has_restrictions, integrity_*,
                                              # statistics, default_dacl, errors
```

`probe_write_bit(token_handle, path, policy)` returns a tri-state `Verdict`
(`ALLOWED` / `DENIED` / `UNKNOWN` / `MISSING` / `REPARSE`). `UNKNOWN` is **not**
denial — the check itself failed, and a verification matrix containing an
`UNKNOWN` is reported as a violation.

### Recovery

If a process is killed between grant and restore, an ACE for a random SID may
remain on an allowed root. It grants access to a SID no account possesses, so it
is not a security hole, but it is litter. `sweep_stale_sid(roots, sid_string)`
removes ACEs referencing that SID and leaves a clean system byte-identical. The
SID of any run is in `result.restricted_sid` (and in `result.grants`).

---

## 2. Design notes

### Why a random restricted SID, not a deny-list

A deny-list has to enumerate everything to protect and loses to any new path. The
write-restricted token inverts that: a write succeeds only where an ACE names the
sandbox's SID. Since the SID is generated fresh per run (`S-1-5-<160 random bits>`,
no domain prefix, cannot collide with an account), a stale or forgotten ACL can
never grant anyone access, and no pre-existing ACE on the machine can satisfy a
write check.

### Why `AccessCheck` rather than a test write

Writing to prove a write is denied is itself a write. `AccessCheck` is the same
kernel routine the object manager uses, honours restricted SIDs, and touches no
filesystem state. It requires:

* an **impersonation** token (a primary token yields `ERROR_NO_IMPERSONATION_TOKEN`);
  a read-only impersonation duplicate is created and closed per call — this does
  not impersonate anyone on the thread;
* a descriptor containing **owner, group and DACL**; a DACL-only descriptor is
  rejected with `ERROR_INVALID_SECURITY_DESCR`. `SecurityInfo` therefore captures
  all three and every setter rewrites only the DACL.

### Two `CreateProcessAsUserW` findings worth knowing

1. `CreateRestrictedToken` returns a handle **without** `TOKEN_ASSIGN_PRIMARY`, so
   passing it straight to `CreateProcessAsUserW` fails with `ERROR_ACCESS_DENIED`
   even though the token is legal to launch. The handle is duplicated with
   `TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY` first.
2. `DETACHED_PROCESS` is **required**. Without it, a console-attached child fails
   during DLL initialisation under a write-restricted token (`0xC0000142`,
   `STATUS_DLL_INIT_FAILED`). A detached child has no console, which suits a
   sandbox that captures output over pipes anyway.

Neither finding relaxes isolation: the launched token is verified to carry exactly
the expected restricted SID and no extra enabled privileges.

---

## 3. Known limitation — read before relying on this for CPython

**On this host, CPython and `uv.exe` cannot initialise under a non-`Everyone`
restricted SID.** They exit `0xC0000142` (`STATUS_DLL_INIT_FAILED`). Observed:

| Restricted SID used | `python.exe -c "print(1)"` |
|---|---|
| random `S-1-5-<…>` | `0xC0000142` |
| `Users` (`S-1-5-32-545`) | `0xC0000142` |
| `Authenticated Users` (`S-1-5-11`) | `0xC0000142` |
| own user SID | `0xC0000142` |
| `Everyone` (`S-1-1-0`) | **works** |

Granting the restricted SID `FILE_ALL_ACCESS` on `D:\Dev\Python312` (ACE confirmed
present on `python.exe` itself as `(A;ID;FA;;;S-1-5-…)`) did **not** help, nor did
setting `cwd` to the interpreter directory or adding a `PATH`. `cmd.exe` *does*
start under a random restricted SID (and is correctly denied write on `C:`), which
shows the restriction itself is in force.

Using `Everyone` as the restricted SID would make the process start, but it is
**not an isolation boundary** — every token holds `Everyone`, so the write
restriction would stop restricting anything. This package therefore does **not**
offer that as an option, and a caller that needs CPython under the sandbox must
resolve the loader failure first.

Consequences for M1: the disk gate cannot be enforced by this mechanism for
Python/uv workloads yet. The sandbox is correct and proves its own isolation; the
payload it is meant to run cannot start. Do not work around it by dropping
`WRITE_RESTRICTED`, by substituting `Everyone`, or by falling back to
`CreateProcessW`.

---

## 4. Running the tests

```powershell
$env:TEMP = 'D:\Github\RemoteAPP\.cache\tmp'
$env:TMP  = $env:TEMP
python Kanade\scripts\sandbox\tests\test_policy.py
```

37 tests, read-only: policy rejections, reparse-point refusal, command allowlist,
token field decoding cross-checked against `TOKEN_STATISTICS`, tri-state verdict
aggregation, and a test that a probe on a missing path does not create it.