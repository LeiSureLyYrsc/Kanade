# Sandbox integration: launcher <-> scripts/sandbox

The sandbox lane ships a **library**, not a CLI. This is the exact interface the
launcher uses as of today, taken from the lane's source and exercised against it.

## What the launcher calls

```
D:\Dev\Python312\python.exe -I -S -B <K>\config\sandbox-driver.py
    --library   <Kanade>\scripts\sandbox
    --json
    --report    <B>\kanade\tmp\sandbox-report-<guid>.json
    --timeout   <seconds>
    --policy    <K>\config\sandbox-policy.json     (audit copy only)
    --allow-env <NAME>                              (repeatable)
    --          <exe> <args...>
```

- `-I -S -B` — isolated, no site-packages, no bytecode. The driver is
  stdlib-only.
- `-I` drops `PYTHONPATH` and `sys.path[0]`, so the driver inserts the lane's
  directory itself: `sys.path.insert(0, abspath(--library))`.
- `--allow-env` exists because `SandboxPolicy.inherit_environment` defaults to
  `False` and the child would otherwise receive only the lane's `DEFAULT_ENV`.
  The launcher allow-lists exactly the D: storage overrides plus `KANADE_*`.

The driver lives in `R\.cache\config\sandbox-driver.py`. It is launcher-owned:
nothing under `scripts/sandbox` is modified.

## What the library provides

```python
SandboxPolicy.default()            # roots confined to D:\Github\RemoteAPP,
                                   # names Kanade / .cache / build
ks.run_sandboxed(argv, policy=, timeout=, env_extra=)  -> SandboxResult
ks.build_restricted_token(base_token_handle)           -> RestrictedToken
ks.build_matrix(token_handle, policy, phase="pre-grant") -> ProbeMatrix
```

`SandboxResult` carries `exit_code`, `stdout`, `stderr`, `restricted_sid`,
`child_pid`, `grants`, `restored`, `notes`, `verification`.

## Report the driver emits

`--describe`:

```json
{ "status": "ok", "write_barrier": true, "write_barrier_kind": "restricted-token",
  "denies_c_drive": true, "restricted_token": true,
  "can_execute": true, "canary_exit_code": 0,
  "controls_denied": ["C:\\Windows\\System32", "C:\\Windows", "C:\\Program Files"],
  "roots_writable_before_grant": [], "undetermined": [] }
```

A normal run is the same plus `exit_code`, `stdout`, `stderr`, `restricted_sid`,
`verification`, `notes`.

## Acceptance conditions (all mandatory)

| field | required |
|---|---|
| `status` | absent or `"ok"` |
| `write_barrier` | `true` — from a real pre-grant probe matrix |
| `write_barrier_kind` | non-empty |
| `denies_c_drive` | `true` — at least one C: control definitely denied, none writable, none `UNKNOWN` |
| `can_execute` | `true` — a real child ran and exited 0 |

`can_execute` is not a formality. **A token that merely looks restricted is not
accepted as proof that targets can run.** On this host the barrier is correct and
every child still dies with `STATUS_DLL_INIT_FAILED` (`0xC0000142`), so the report
is `status: "blocked"` and the launcher exits 7.

Reserved exit codes: the driver returns **90–99** for its own failures
(90 bad args, 91 import failure, 92 no target, 93 token unavailable,
94 violation, 95 exception, 96 unverified). The launcher treats any of them as
"no verified result", never as a target exit code.

## Constraints the launcher must live with

Taken from `kanade_sandbox/sandbox.py` and `policy.py`:

- `ENV_DENYLIST` refuses to forward `PATH`, `PYTHONPATH`, `PYTHONHOME`,
  `USERPROFILE`, `HOMEDRIVE`, `HOMEPATH`, `APPDATA`, `LOCALAPPDATA`,
  `PSModulePath`, `SSH_AUTH_SOCK`, `GIT_ASKPASS`, `NODE_OPTIONS`. `env_extra`
  cannot reintroduce them, so `PYTHONPATH` is unusable — the working tree is
  exposed with a `.pth` file in the venv instead.
- `ALLOWED_COMMAND_BASENAMES` is `python.exe`, `pythonw.exe`, `uv.exe`, `uvx.exe`
  and the PostgreSQL tools. `cmd.exe`/`powershell.exe` are explicitly forbidden.
- `_launch` sets `DETACHED_PROCESS | CREATE_NO_WINDOW` and `hStdInput = None`:
  **no console, no stdin.** An interactive program cannot be sandboxed.
- Child writes are granted only under `Kanade`, `.cache`, `build` beneath
  `D:\Github\RemoteAPP`.

## What the launcher will not do

- Run a target when the report lacks `can_execute`.
- Offer a flag that disables the barrier. There is none.
- Write a target's stdout to a log; it can contain device codes or tokens.
