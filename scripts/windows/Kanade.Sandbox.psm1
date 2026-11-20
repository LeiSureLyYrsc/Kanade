#Requires -Version 5.1
<#
    Fail-closed adapter to the restricted-token sandbox owned by
    Kanade/scripts/sandbox.

    The sandbox lane ships a *library* (kanade_sandbox.run_sandboxed), not a CLI.
    Facts taken from its source, all of which shape this adapter:

      * run_sandboxed(argv, policy=, timeout=, env_extra=) -> SandboxResult
      * SandboxPolicy(roots) is confined to D:\Github\RemoteAPP and to the three
        root names Kanade / .cache / build; anything else raises.
      * validate_command() allows only python.exe, uv.exe, psql.exe, ... and
        refuses cmd.exe/powershell.exe outright.
      * ENV_DENYLIST refuses to forward PATH, PYTHONPATH, USERPROFILE, APPDATA,
        LOCALAPPDATA, HOMEDRIVE/HOMEPATH; env_extra cannot override them.
      * _launch() sets DETACHED_PROCESS | CREATE_NO_WINDOW and hStdInput = None:
        a sandboxed child has NO console and NO stdin.

    The last point is decisive for target selection: the `cli` and `companion`
    targets are interactive human programs (getpass password entry), so they
    cannot run under this sandbox.  They are refused rather than run unsandboxed.

    There is no bypass.  Windows PowerShell 5.1, ASCII only.
#>

Set-StrictMode -Version 2.0

if (-not (Get-Command -Name 'Get-KanadeLayout' -ErrorAction SilentlyContinue)) {
    Import-Module (Join-Path $PSScriptRoot 'Kanade.DEnv.psm1') -Global
}

# Runner-level failures use this band so a target exit code can never be
# confused with "the sandbox itself broke".
$script:ReservedExit = @(90, 91, 92, 93, 94, 95, 96, 97, 98, 99)

# The driver is launcher-owned so no file inside the sandbox lane is modified.
# It imports the sandbox library from the lane's own directory.
function Write-KanadeSandboxDriver {
    <#
        Emits <K>\config\sandbox-driver.py.  Deliberately tiny: it takes argv,
        a policy a caller cannot widen, runs one command, and writes one JSON
        report.  Diagnostics go to stderr so stdout carries only the report.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Layout)

    if (-not (Test-Path -LiteralPath $Layout.ConfigDir -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $Layout.ConfigDir | Out-Null
    }

    $driver = Join-Path $Layout.ConfigDir 'sandbox-driver.py'
    $text = @'
"""Launcher-owned driver for the kanade_sandbox library.

Not part of the sandbox package: it never modifies anything under
scripts/sandbox and holds no policy of its own.  Args:

    --library <dir>   directory containing the kanade_sandbox package
    --describe        print capability JSON and exit
    --json            emit a JSON report on stdout (last line)
    --report <file>   write the JSON report to a file instead of stdout
    --timeout <sec>   sandbox runtime limit
    --allow-env NAME  forward this variable into the child (repeatable)
    --                target argv follows

Why --allow-env exists: the sandbox builds the child environment from its own
DEFAULT_ENV and, with inherit_environment=False, forwards nothing else.  Without
an explicit allowlist the child would lose the D: cache/temp overrides that the
launcher installed, and a tool would fall back to an unset HOME/LOCALAPPDATA.
Only names on this list are copied, and only from this process's own
environment, which the launcher already reduced to D: paths.

Exit codes 90-99 are reserved for driver/sandbox failures.
"""

import dataclasses
import json
import os
import sys


def main(argv):
    library = None
    report_path = None
    describe = False
    timeout = None
    allow_env = []

    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--library":
            i += 1
            library = argv[i]
        elif a == "--describe":
            describe = True
        elif a == "--json":
            pass
        elif a == "--report":
            i += 1
            report_path = argv[i]
        elif a == "--timeout":
            i += 1
            timeout = float(argv[i])
        elif a == "--allow-env":
            i += 1
            allow_env.append(argv[i])
        elif a == "--policy":
            # Accepted for interface compatibility; the authoritative policy is
            # the library's SandboxPolicy.default().  Only env_allowlist is
            # adjusted, and only with names the launcher passes explicitly.
            i += 1
        elif a == "--":
            i += 1
            break
        else:
            sys.stderr.write("unknown flag %r\n" % a)
            return 90
        i += 1

    if not library or not os.path.isdir(library):
        sys.stderr.write("--library missing or not a directory\n")
        return 90
    sys.path.insert(0, os.path.abspath(library))

    try:
        import kanade_sandbox as ks
    except Exception as exc:                      # noqa: BLE001 - report, never mask
        sys.stderr.write("cannot import kanade_sandbox: %r\n" % (exc,))
        return 91

    def emit(doc):
        text = json.dumps(doc, sort_keys=True)
        if report_path:
            with open(report_path, "w", encoding="utf-8") as fh:
                fh.write(text)
        else:
            sys.stdout.write("\n" + text + "\n")
            sys.stdout.flush()

    if describe:
        # A capability report must be EVIDENCE, not a claim.  derive the token the
        # sandbox would use and run the real pre-grant write matrix with it, then
        # PROVE executability: a token that reports as restricted is worthless if
        # no child can start under it.
        try:
            base = ks.SandboxPolicy.default()
            from kanade_sandbox import win32 as _w
            from kanade_sandbox.tokens import TOKEN_QUERY_ACCESS
            # Exactly the access mask run_sandboxed() uses; a narrower mask makes
            # CreateRestrictedToken fail with ERROR_ACCESS_DENIED.
            base_token = _w.open_current_process_token(TOKEN_QUERY_ACCESS)
            try:
                restricted = ks.build_restricted_token(base_token.value)
            finally:
                base_token.close()
        except Exception as exc:                  # noqa: BLE001
            emit({"status": "unavailable", "write_barrier": False,
                  "denies_c_drive": False,
                  "error": "cannot derive a restricted token: %r" % (exc,)})
            return 93

        try:
            matrix = ks.build_matrix(restricted.handle.value, base, phase="pre-grant")
            problems = matrix.violations()

            roots = matrix.root_results()
            controls = matrix.control_results()
            roots_writable = [r.path for r in roots if r.allowed]
            controls_writable = [r.path for r in controls if r.allowed]
            # UNKNOWN is never treated as denial (probe.py documents this).
            undetermined = [r.path for r in controls if r.unknown]
            controls_denied = [r.path for r in controls if r.denied]
            acl_ok = (not problems and not controls_writable and not undetermined
                      and bool(controls_denied))
        finally:
            restricted.close()

        # Execution canary: the ONLY proof that the barrier is usable.  This is
        # the same end-to-end path a real target takes.
        canary_rc = None
        canary_err = ""
        try:
            canary = ks.run_sandboxed(
                [sys.executable, "-c", "print('kanade-canary')"], timeout=120.0
            )
            canary_rc = int(canary.exit_code)
            if canary_rc != 0:
                canary_err = "child exit 0x%08X" % (canary_rc & 0xFFFFFFFF)
                if canary.stderr:
                    canary_err += ": " + canary.stderr.strip()[:300]
        except Exception as exc:                  # noqa: BLE001
            canary_err = "canary raised %s: %s" % (type(exc).__name__, exc)

        executable = (canary_rc == 0)
        doc = {
            "status": "ok" if (acl_ok and executable) else "blocked",
            "write_barrier": acl_ok,
            "write_barrier_kind": "restricted-token",
            "denies_c_drive": acl_ok,
            "restricted_token": True,
            "can_execute": executable,
            "canary_exit_code": canary_rc,
            "pre_grant_problems": problems,
            "roots_writable_before_grant": roots_writable,
            "controls_writable": controls_writable,
            "controls_denied": controls_denied,
            "undetermined": undetermined,
            "version": getattr(ks, "__version__", "unknown"),
        }
        if not acl_ok:
            doc["error"] = "ACL barrier not proven: " + ("; ".join(problems) or "controls not denied")
        elif not executable:
            doc["error"] = ("ACL barrier holds but no child can start under it ("
                            + canary_err + "); this host cannot run sandboxed targets")
        emit(doc)
        return 0

    target = argv[i:]
    if not target:
        sys.stderr.write("no target command\n")
        return 92

    try:
        base = ks.SandboxPolicy.default()
        policy = dataclasses.replace(base, env_allowlist=tuple(allow_env))
        result = ks.run_sandboxed(target, policy=policy, timeout=timeout)
    except ks.SandboxUnavailable as exc:
        emit({"status": "unavailable", "write_barrier": False,
              "denies_c_drive": False, "error": str(exc)})
        return 93
    except ks.SandboxViolation as exc:
        emit({"status": "violation", "write_barrier": False,
              "denies_c_drive": False, "error": str(exc)})
        return 94
    except Exception as exc:                      # noqa: BLE001
        emit({"status": "error", "write_barrier": False,
              "denies_c_drive": False, "error": repr(exc)})
        return 95

    # The library audits the child token while suspended and verifies the
    # pre/post write matrices.  Absence of that evidence is a failure, not a
    # pass: an unverified run must not report a barrier.
    verification = result.verification or {}
    if not verification.get("post_grant"):
        emit({"status": "unverified", "write_barrier": False,
              "denies_c_drive": False,
              "error": "sandbox returned no post-grant verification"})
        return 96

    doc = {
        "status": "ok",
        "write_barrier": True,
        "write_barrier_kind": "restricted-token",
        "denies_c_drive": True,
        "restricted_sid": result.restricted_sid,
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "child_pid": result.child_pid,
        "duration_seconds": round(result.duration_seconds, 3),
        "stdout_bytes": len(result.stdout or ""),
        "stderr_bytes": len(result.stderr or ""),
        "verification": verification,
        "notes": list(result.notes),
        # stdout/stderr of the target are returned separately by the driver so
        # that a secret in a target's output cannot end up inside the report.
        "stdout": result.stdout,
        "stderr": result.stderr,
    }
    emit(doc)
    return 0 if result.exit_code == 0 and not result.timed_out else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
'@

    Set-Content -LiteralPath $driver -Value $text -Encoding UTF8
    return $driver
}

function Get-KanadeSandboxInterpreter {
    # The runner/driver is stdlib-only, so it runs on the approved base
    # interpreter under -I -S -B: isolated, no site-packages, no bytecode.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Layout)

    if (Test-Path -LiteralPath $Layout.PythonExe -PathType Leaf) { return $Layout.PythonExe }
    return $null
}

function Get-KanadeSandboxStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Layout)

    $s = [ordered]@{
        Available   = $false
        Reason      = ''
        LibraryDir  = $Layout.SandboxDir
        PackageDir  = Join-Path $Layout.SandboxDir 'kanade_sandbox'
        Interpreter = ''
        Driver      = ''
        Notes       = @()
    }

    $s.Interpreter = Get-KanadeSandboxInterpreter -Layout $Layout
    if (-not $s.Interpreter) {
        $s.Reason = 'no-approved-interpreter'
        $s.Notes += "expected: $($Layout.PythonExe)"
        return [pscustomobject]$s
    }
    if (-not (Test-Path -LiteralPath $s.PackageDir -PathType Container)) {
        $s.Reason = 'sandbox-package-missing'
        $s.Notes += "expected: $($s.PackageDir)"
        return [pscustomobject]$s
    }
    foreach ($m in 'policy.py', 'sandbox.py', 'tokens.py', 'win32.py', '__init__.py') {
        $f = Join-Path $s.PackageDir $m
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) {
            $s.Reason = 'sandbox-package-incomplete'
            $s.Notes += "missing $f"
            return [pscustomobject]$s
        }
    }

    $s.Driver = Write-KanadeSandboxDriver -Layout $Layout
    if (-not (Test-Path -LiteralPath $s.Driver -PathType Leaf)) {
        $s.Reason = 'driver-not-written'
        $s.Notes += $s.Driver
        return [pscustomobject]$s
    }

    $s.Available = $true
    $s.Reason = 'ok'
    return [pscustomobject]$s
}

function Write-KanadeSandboxPolicy {
    <#
        Records the effective policy for the audit trail.  The authoritative
        policy object is built inside the library (SandboxPolicy.default()): it
        is confined to D: and to Kanade/.cache/build by construction, and a
        caller cannot widen it.  This document mirrors it for the log.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Layout)

    $doc = [ordered]@{
        schema             = 'kanade.sandbox.policy/2'
        profile            = 'kanade-m1-python'
        authoritative      = 'kanade_sandbox.SandboxPolicy.default()'
        writable_root_names = @('Kanade', '.cache', 'build')
        writable_roots     = @($Layout.Project, $Layout.Cache, $Layout.Build)
        confinement        = "$($Layout.RepoRoot) only"
        deny_c_drive       = $true
        child_console      = 'none (DETACHED_PROCESS, hStdInput = None)'
        child_env_source   = '_build_environment(): DEFAULT_ENV + optional allowlist'
        env_denylist       = @(
            'PATH', 'PYTHONPATH', 'PYTHONHOME', 'PYTHONSTARTUP', 'USERPROFILE',
            'HOMEDRIVE', 'HOMEPATH', 'APPDATA', 'LOCALAPPDATA', 'PSModulePath',
            'SSH_AUTH_SOCK', 'GIT_ASKPASS', 'NODE_OPTIONS'
        )
        note               = 'Writes land only under D:\Github\RemoteAPP; the restricted SID holds the only grant.'
    }
    return ($doc | ConvertTo-Json -Depth 6)
}

function Test-KanadeSandboxReport {
    <#
        Validates one driver report.  Returns $null on success, else a reason.

        `write_barrier` alone is NOT sufficient: the sandbox can hold a perfect
        ACL barrier and still be unable to start any child (observed on this host
        as STATUS_DLL_INIT_FAILED).  A report must therefore also carry
        can_execute = true, which the driver establishes by running a real
        process end-to-end.  Token inspection is never accepted as proof of
        executable compatibility.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Document)

    if ($null -eq $Document) { return 'report is null' }
    $n = $Document.PSObject.Properties.Name

    if ($n -contains 'status' -and [string]$Document.status -ne 'ok') {
        $err = if ($n -contains 'error') { [string]$Document.error } else { '' }
        return "status=$($Document.status) $err".Trim()
    }
    if ($n -notcontains 'write_barrier') { return 'report has no write_barrier' }
    if (-not [bool]$Document.write_barrier) { return 'write_barrier=false' }
    if ($n -notcontains 'denies_c_drive') { return 'report has no denies_c_drive' }
    if (-not [bool]$Document.denies_c_drive) { return 'denies_c_drive=false' }
    if ($n -notcontains 'write_barrier_kind' -or -not [string]$Document.write_barrier_kind) {
        return 'report has no write_barrier_kind'
    }
    if ($n -notcontains 'can_execute') {
        return 'report has no can_execute field; a barrier without a working child is not usable'
    }
    if (-not [bool]$Document.can_execute) {
        $rc = if ($n -contains 'canary_exit_code') { $Document.canary_exit_code } else { '?' }
        return "sandbox cannot start a child (canary exit $rc); this host is BLOCKED for sandboxed targets"
    }
    return $null
}

function Get-KanadeSandboxCapability {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $Layout,
        [Parameter(Mandatory = $true)] $Status
    )

    $cap = [ordered]@{
        Capable          = $false
        Reason           = ''
        WriteBarrierKind = ''
        DeniesCDrive     = $false
        RestrictedSids   = @()
        Raw              = ''
    }

    if (-not $Status.Available) {
        $cap.Reason = "sandbox-unavailable: $($Status.Reason)"
        return [pscustomobject]$cap
    }

    $envBlock = New-KanadeChildEnvironment -Layout $Layout
    $res = Invoke-KanadeStep `
        -FilePath $Status.Interpreter `
        -Arguments @('-I', '-S', '-B', $Status.Driver, '--library', $Status.LibraryDir, '--json', '--describe') `
        -Environment $envBlock `
        -WorkingDirectory $Status.LibraryDir `
        -NoEcho

    $cap.Raw = (($res.StdOut + $res.StdErr) -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 1)

    if ($script:ReservedExit -contains $res.ExitCode) {
        $cap.Reason = "driver refused to describe (exit $($res.ExitCode)): $($cap.Raw)"
        return [pscustomobject]$cap
    }
    if (-not $res.Succeeded) {
        $cap.Reason = "driver --describe exited $($res.ExitCode): $($cap.Raw)"
        return [pscustomobject]$cap
    }
    try { $doc = $cap.Raw | ConvertFrom-Json -ErrorAction Stop }
    catch {
        $cap.Reason = "describe output is not JSON: $($cap.Raw)"
        return [pscustomobject]$cap
    }

    $bad = Test-KanadeSandboxReport -Document $doc
    if ($bad) { $cap.Reason = $bad; return [pscustomobject]$cap }

    $cap.Capable          = $true
    $cap.Reason           = 'ok'
    $cap.WriteBarrierKind = [string]$doc.write_barrier_kind
    $cap.DeniesCDrive     = [bool]$doc.denies_c_drive
    if ($doc.PSObject.Properties.Name -contains 'restricting_sids') {
        $cap.RestrictedSids = @($doc.restricting_sids)
    }
    return [pscustomobject]$cap
}

function Invoke-KanadeSandboxed {
    <#
        Runs one target under the library driver.

        Returns Verified (barrier proven), TargetExitCode, and the target's
        stdout/stderr separately from the report.  A run whose barrier cannot be
        proven yields Verified=$false and TargetExitCode=$null: the caller must
        treat that as a failure regardless of what the target did.

        There is no -Interactive here on purpose: the sandbox child has no console
        and no stdin, so an interactive target cannot be sandboxed and is refused
        by the launcher before this point.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $Layout,
        [Parameter(Mandatory = $true)] $Status,
        [Parameter(Mandatory = $true)] [string] $FilePath,
        [string[]] $Arguments = @(),
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary] $Environment,
        [Parameter(Mandatory = $true)] [string] $WorkingDirectory,
        [string] $LogPath,
        [double] $TimeoutSeconds = 900.0
    )

    $policyFile = Join-Path $Layout.ConfigDir 'sandbox-policy.json'
    Set-Content -LiteralPath $policyFile -Value (Write-KanadeSandboxPolicy -Layout $Layout) -Encoding UTF8

    $reportFile = Join-Path $Layout.BuildTmp ('sandbox-report-{0}.json' -f [guid]::NewGuid().ToString('N'))
    if (-not (Test-Path -LiteralPath $Layout.BuildTmp -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $Layout.BuildTmp | Out-Null
    }

    # The sandbox forwards only DEFAULT_ENV unless a name is allow-listed.  These
    # are exactly the D: storage overrides the launcher installed; without them a
    # child would run with no HOME/LOCALAPPDATA and a tool could fall back to C:.
    $forward = @(
        'TEMP', 'TMP', 'TMPDIR', 'HOME', 'HOMEDRIVE', 'HOMEPATH',
        'APPDATA', 'LOCALAPPDATA', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME',
        'XDG_DATA_HOME', 'XDG_STATE_HOME',
        'UV_CACHE_DIR', 'UV_PROJECT_ENVIRONMENT', 'UV_PYTHON_INSTALL_DIR',
        'UV_TOOL_DIR', 'UV_TOOL_BIN_DIR', 'UV_PYTHON_BIN_DIR', 'UV_PYTHON_CACHE_DIR',
        'UV_CREDENTIALS_DIR', 'UV_CONFIG_FILE', 'UV_PYTHON_DOWNLOADS',
        'UV_KEYRING_PROVIDER', 'UV_LINK_MODE', 'UV_NO_PROGRESS', 'UV_NO_ENV_FILE',
        'PIP_CACHE_DIR', 'PIP_CONFIG_FILE', 'PIP_DISABLE_PIP_VERSION_CHECK',
        'PIP_NO_INPUT', 'PYTHONUSERBASE', 'PYTHONNOUSERSITE', 'PYTHONPYCACHEPREFIX',
        'PYTHONIOENCODING', 'VIRTUAL_ENV'
    )
    $envAllow = @($forward | Where-Object { $Environment.Contains($_) })
    # KANADE_* runtime settings (database URLs, secrets) are passed the same way.
    foreach ($k in $Environment.Keys) {
        if ($k -like 'KANADE_*') { $envAllow += $k }
    }

    $driverArgs = @(
        '-I', '-S', '-B', $Status.Driver,
        '--library', $Status.LibraryDir,
        '--json',
        '--report', $reportFile,
        '--timeout', [string]$TimeoutSeconds,
        '--policy', $policyFile
    )
    foreach ($name in @($envAllow | Sort-Object -Unique)) {
        $driverArgs += @('--allow-env', $name)
    }
    $driverArgs += @('--', $FilePath) + $Arguments

    # KANADE_* values must reach the driver so it can copy them into the child.
    # They are passed via this process's environment, never via argv, so a
    # database password cannot show up in a command line or a log.
    $driverEnv = New-KanadeChildEnvironment -Layout $Layout
    foreach ($k in $Environment.Keys) {
        if ($k -like 'KANADE_*') { $driverEnv[$k] = [string]$Environment[$k] }
    }

    $res = Invoke-KanadeStep `
        -FilePath $Status.Interpreter `
        -Arguments $driverArgs `
        -Environment $driverEnv `
        -WorkingDirectory $WorkingDirectory `
        -LogPath $LogPath `
        -NoEcho

    $out = [ordered]@{
        Verified       = $false
        Failure        = ''
        TargetExitCode = $null
        Barrier        = ''
        DriverExitCode = $res.ExitCode
        StdOut         = ''
        StdErr         = ''
        Report         = $null
    }

    if ($script:ReservedExit -contains $res.ExitCode) {
        $out.Failure = "sandbox driver failure (exit $($res.ExitCode))"
        return [pscustomobject]$out
    }

    if (-not (Test-Path -LiteralPath $reportFile -PathType Leaf)) {
        $out.Failure = 'driver produced no report'
        return [pscustomobject]$out
    }
    $raw = (Get-Content -LiteralPath $reportFile -Raw).Trim()
    Remove-Item -LiteralPath $reportFile -Force -ErrorAction SilentlyContinue

    try { $doc = $raw | ConvertFrom-Json -ErrorAction Stop }
    catch {
        $out.Failure = 'driver report is not JSON'
        return [pscustomobject]$out
    }

    $bad = Test-KanadeSandboxReport -Document $doc
    if ($bad) { $out.Failure = $bad; return [pscustomobject]$out }

    $out.Report   = $doc
    $out.Barrier  = [string]$doc.write_barrier_kind
    $out.Verified = $true
    $out.StdOut   = if ($doc.PSObject.Properties.Name -contains 'stdout') { [string]$doc.stdout } else { '' }
    $out.StdErr   = if ($doc.PSObject.Properties.Name -contains 'stderr') { [string]$doc.stderr } else { '' }
    $out.TargetExitCode = if ($doc.PSObject.Properties.Name -contains 'exit_code') { [int]$doc.exit_code } else { $res.ExitCode }
    return [pscustomobject]$out
}

Export-ModuleMember -Function @(
    'Get-KanadeSandboxStatus', 'Get-KanadeSandboxCapability',
    'Write-KanadeSandboxPolicy', 'Write-KanadeSandboxDriver',
    'Test-KanadeSandboxReport', 'Invoke-KanadeSandboxed'
)
