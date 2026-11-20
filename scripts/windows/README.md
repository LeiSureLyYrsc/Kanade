# Kanade M1: Windows targets on D:

One entry point, no bypass. Every target runs inside the restricted-token
sandbox in `Kanade/scripts/sandbox`.

## Current status on this host: BLOCKED

The gate proves the ACL barrier works and then correctly refuses to run anything:

```
[PASS] sandbox:package      ...\scripts\sandbox\kanade_sandbox
[FAIL] sandbox:blocked      status=blocked  ACL barrier holds but no child can
                            start under it (child exit 0xC0000142);
                            this host cannot run sandboxed targets
```

`0xC0000142` is `STATUS_DLL_INIT_FAILED`. It happens **before** Python
initialises, for `python.exe`, `pythonw.exe` and `uv.exe` alike. The sandbox
lane's ACL logic is sound — the pre-grant write matrix denies everything and the
post-grant matrix grants exactly `Kanade`, `.cache` and `build` — but a child
created under this restricted token cannot load its DLLs on this machine.

Consequences, all intentional:

* `gate`, `lock`, `sync`, `build`, `test`, `alembic`, `cli`, `serve` and
  `companion` all exit **7 (BLOCKED)** and start nothing.
* There is no `-AllowUnsandboxed`, no `-SkipBarrier`, no interactive escape
  hatch. A bypass that "works" on a host where the real path cannot run would
  produce artefacts whose isolation was never demonstrated.
* A `--describe` that only inspects a token is **not** accepted as proof. The
  report must carry `can_execute: true`, which comes from actually running a
  canary child end-to-end.

Run these on a D-backed Windows VM guest, where the restricted token can start
processes. Nothing in the scripts is host-specific; only the verdict changes.

## First run

```powershell
# 1. create the D: layout (directories + generated uv.toml only; no network)
powershell -NoProfile -ExecutionPolicy Bypass `
  -File Kanade\scripts\windows\Initialize-KanadeDDrive.ps1

# 2. gate: toolchain, paths, config, barrier, execution canary
powershell -NoProfile -ExecutionPolicy Bypass `
  -File Kanade\scripts\windows\Test-KanadeDDiskPreflight.ps1
```

The gate is read-only: it writes nothing, downloads nothing, and exits non-zero
on the first blocking finding.

## Targets

```powershell
$L = 'Kanade\scripts\windows\Invoke-KanadeTarget.ps1'

powershell -NoProfile -ExecutionPolicy Bypass -File $L gate
powershell -NoProfile -ExecutionPolicy Bypass -File $L lock
powershell -NoProfile -ExecutionPolicy Bypass -File $L sync
powershell -NoProfile -ExecutionPolicy Bypass -File $L build
powershell -NoProfile -ExecutionPolicy Bypass -File $L test
powershell -NoProfile -ExecutionPolicy Bypass -File $L alembic
powershell -NoProfile -ExecutionPolicy Bypass -File $L cli
powershell -NoProfile -ExecutionPolicy Bypass -File $L serve
powershell -NoProfile -ExecutionPolicy Bypass -File $L companion
```

| target | needs | effect |
|---|---|---|
| `gate` | nothing | preflight only |
| `lock` | network | writes `Kanade/uv.lock` |
| `sync` | `uv.lock` | creates `Kanade/.venv` |
| `build` | synced env | wheel -> `build\kanade\dist` |
| `test` | `KANADE_TEST_DATABASE_URL` | pytest over `tests/` |
| `alembic` | `KANADE_DATABASE_URL`, `KANADE_SECRET` | `upgrade head` |
| `cli` | `KANADE_DATABASE_URL` | admin console |
| `serve` | `KANADE_DATABASE_URL`, `KANADE_SECRET` | uvicorn on `127.0.0.1:8000` |
| `companion` | none (remote client) | host companion window |

### Interactive targets and the console

The sandboxed child is created with `DETACHED_PROCESS | CREATE_NO_WINDOW` and
`hStdInput = None`: it has **no console and no stdin**. That is a property of the
barrier, not a launcher choice, so `cli` and `companion` cannot be run
interactively under it.

They are kept as fail-closed targets rather than special-cased, because a
password prompt needs a console and the only way to give it one is to leave the
barrier. `cli` and `companion` therefore run on the VM guest, where the console
question is answered by the guest's own procedure. `test`, `alembic`, `serve`,
`lock`, `sync` and `build` are non-interactive and need no console.

Passwords are never passed on a command line: `kanade.cli` reads them with
`getpass` (or `--password-stdin`), and the launcher never writes a target's
stdout to a log — it can contain device codes or tokens.

## Required settings

Read from the calling shell and forwarded to the child:

```powershell
$env:KANADE_DATABASE_URL      = 'postgresql+psycopg://kanade@127.0.0.1:5432/kanade'
$env:KANADE_SECRET            = '<>= 32 bytes of random text>'
$env:KANADE_TEST_DATABASE_URL = 'postgresql+psycopg://kanade@127.0.0.1:5432/kanade_test'
```

The test database name must end in `_test`; `tests/conftest.py` creates a private
schema per case and drops it afterwards.

`companion` needs no database at all: it is a remote client of the Kanade API.
The launcher gives it an explicit D: state directory
(`KANADE_COMPANION_STATE_DIR=`R\.cache\companion-state`) so its sealed identity
never defaults to `%LOCALAPPDATA%` on C:.

## Isolation layers

1. **Path audit.** Every writable path is canonicalised with
   `GetFinalPathNameByHandleW`, so a junction or mount point re-pointing a
   `D:\...` name at `C:\...` is caught before anything is created (exit 4).
2. **Environment override.** The child block is built from scratch: `TEMP`,
   `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, all `XDG_*`, all `UV_*` and
   `PIP_*` storage paths are on D:. `UV_CONFIG_FILE` replaces every discovered uv
   config (including `%APPDATA%\uv\uv.toml` on C:) and `PIP_CONFIG_FILE=NUL`
   disables pip's. Only variable *names* — never values — of the caller's
   `KANADE_*` variables appear in any report.
3. **Kernel barrier.** The restricted token. Mandatory, and additionally
   required to demonstrate a working child.

### Reparse points

Only *redirecting* reparse points can move a write onto C:. A junction,
symlink, mount point, or any directory carrying the reparse attribute is
canonicalised and must resolve to `D:\`. An AF_UNIX socket
(`IO_REPARSE_TAG_AF_UNIX`) also carries the attribute but is a leaf that
redirects nothing — it is counted and reported as inert, never as an escape and
never as a pass by omission.


### uv / Python policy

`--no-build` everywhere: an sdist is never built, so no dependency compiles C
code. `--no-python-downloads --no-managed-python` pin the approved
`D:\Dev\Python312`. `--default-index https://pypi.org/simple` is the only index,
and the generated `uv.toml` marks it `default = true`, which disables uv's
built-in PyPI default so a second source cannot be added implicitly.

`uv build` uses `--no-build-isolation` with `hatchling==1.27.0` pinned in the
dev group, so the backend comes from `uv.lock` instead of an ad-hoc environment
that would need an sdist.

`uv sync` uses `--no-install-project`. The project is imported from `src/`
through a `.pth` file in the venv
(`.venv\Lib\site-packages\kanade-src.pth`), because `PYTHONPATH` is on the
sandbox's denylist and `python -I` would discard it anyway.

## Exit codes

| code | meaning |
|---|---|
| 0 | success |
| 2 | D: volume or toolchain problem |
| 4 | a path resolves outside D: |
| 5 | configuration could redirect a cache or index |
| 6 | `uv.lock` missing when required |
| 7 | **BLOCKED**: sandbox unusable or cannot start a child |
| 8 | repository incomplete |
| 9 | C: watchdog saw changes |
| 10 | the target itself failed |
| 11 | the barrier could not be verified |
| 12 | invalid arguments |

## Logs

`build\kanade\logs\<target>-<utc>.log` holds driver-level diagnostics and the
target's exit status. Target stdout/stderr is printed to the console and kept out
of the log on purpose. `.cache\config\sandbox-policy.json` records the policy
that was in force.
