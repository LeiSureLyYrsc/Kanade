#Requires -Version 5.1
<#
    Fail-closed D-disk preflight for the Kanade M1 targets.

    Read-only.  Performs NO writes, creates NO directories and runs no
    dependency action.  It either authorises a later launcher run or exits
    non-zero; every mutating step happens after a clean exit.

    Check order matters: the volume and toolchain are validated first, then every
    path the launcher would write to is canonicalised (junctions and symlinks
    resolved through the kernel), and only then are configuration and the sandbox
    barrier examined.  A path that escapes D: is never created.

    What is proven here: configured paths, the single index, lockfile presence,
    that the child environment block is D:-canonical, and that the restricted
    sandbox reports a D:-denying write barrier.
    What is NOT proven: that no write reaches C: at runtime.  That is the
    sandbox's job and is verified per target.

    Exit codes
      0 pass                   5 redirecting configuration present
      2 disk/toolchain         6 uv.lock missing when required
      4 path outside D:        7 sandbox missing or barrier unproven
      8 repository incomplete

    Windows PowerShell 5.1. ASCII only.
#>

[CmdletBinding()]
param(
    [ValidateSet('gate', 'lock', 'sync', 'build', 'test', 'alembic', 'cli', 'serve', 'companion')]
    [string] $Mode = 'gate',

    [switch] $RequireLock,

    [switch] $Json,

    [int] $MinimumFreeGiB = 5
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'Kanade.DEnv.psm1') -Global
Import-Module (Join-Path $PSScriptRoot 'Kanade.Sandbox.psm1') -Global

$layout = Get-KanadeLayout
$checks = New-Object System.Collections.ArrayList
$fails  = New-Object System.Collections.ArrayList
$script:LockMissing = $false

function Add-Check {
    param([string]$Name, [string]$Status, [string]$Detail, [int]$Code = 0)

    [void]$checks.Add([pscustomobject]@{ name = $Name; status = $Status; detail = $Detail })
    if ($Status -eq 'fail') {
        [void]$fails.Add([pscustomobject]@{ name = $Name; detail = $Detail; code = $Code })
    }
    if (-not $Json) {
        $tag = switch ($Status) { 'pass' { 'PASS' } 'warn' { 'WARN' } 'fail' { 'FAIL' } default { 'SKIP' } }
        Write-Host ("[{0}] {1,-38} {2}" -f $tag, $Name, $Detail)
    }
}

function Complete {
    param([int] $Code)

    $report = [ordered]@{
        schema    = 'kanade.ddisk.preflight/3'
        mode      = $Mode
        timestamp = (Get-Date).ToUniversalTime().ToString('o')
        passed    = ($fails.Count -eq 0)
        exit_code = if ($fails.Count -eq 0) { 0 } else { $Code }
        checks    = $checks.ToArray()
        findings  = $fails.ToArray()
        writable  = @(Get-KanadeWritableDirs -Layout $layout)
    }
    if ($Json) { Write-Output ($report | ConvertTo-Json -Depth 6) }
    else {
        Write-Host ''
        if ($report.passed) { Write-Host "PREFLIGHT PASSED (mode=$Mode)" }
        else {
            Write-Host "PREFLIGHT FAILED (mode=$Mode): $($fails.Count) finding(s)"
            foreach ($f in $fails) { Write-Host "  - $($f.name): $($f.detail)" }
        }
    }
    exit $report.exit_code
}

# -- 1. volume and toolchain (nothing is created) ---------------------------
try { $free = [math]::Round((Get-PSDrive -Name D -ErrorAction Stop).Free / 1GB, 2) }
catch { Add-Check 'volume:D' 'fail' 'D: volume unavailable' 2; Complete 2 }

if ($free -lt $MinimumFreeGiB) {
    Add-Check 'volume:D-free' 'fail' "$free GiB free < $MinimumFreeGiB GiB required" 2
    Complete 2
}
Add-Check 'volume:D-free' 'pass' "$free GiB free"

foreach ($tool in @(
    @{ Name = 'tool:uv';     Path = $layout.UvExe;     Args = @('--version') },
    @{ Name = 'tool:python'; Path = $layout.PythonExe; Args = @('-V') }
)) {
    if (-not (Test-Path -LiteralPath $tool.Path -PathType Leaf)) {
        Add-Check $tool.Name 'fail' "missing: $($tool.Path)" 2
        continue
    }
    if (-not (Test-KanadePathUnderD -Path $tool.Path)) {
        Add-Check $tool.Name 'fail' "resolves outside D:: $($tool.Path)" 4
        continue
    }
    try   { $v = (& $tool.Path @($tool.Args) 2>&1 | Out-String).Trim() -replace '\s+', ' ' }
    catch { Add-Check $tool.Name 'fail' "cannot execute: $($_.Exception.Message)" 2; continue }
    Add-Check $tool.Name 'pass' $v
}

foreach ($dir in @($layout.UvPythonDir, $layout.UvToolDir, $layout.DevRoot)) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        Add-Check "toolchain:$dir" 'fail' 'missing' 2
    }
    elseif (-not (Test-KanadePathUnderD -Path $dir)) {
        Add-Check "toolchain:$dir" 'fail' 'resolves outside D:' 4
    }
    else { Add-Check "toolchain:$dir" 'pass' 'present on D:' }
}

# -- 2. repository contents -------------------------------------------------
foreach ($f in @(
    @{ Name = 'file:pyproject.toml';  Path = (Join-Path $layout.Project 'pyproject.toml') },
    @{ Name = 'file:.python-version'; Path = (Join-Path $layout.Project '.python-version') },
    @{ Name = 'file:src/kanade';      Path = (Join-Path $layout.Src 'kanade\__init__.py') },
    @{ Name = 'file:tests';           Path = (Join-Path $layout.Project 'tests\conftest.py') }
)) {
    if (Test-Path -LiteralPath $f.Path -PathType Leaf) { Add-Check $f.Name 'pass' 'present' }
    else { Add-Check $f.Name 'fail' "missing: $($f.Path)" 8 }
}

if (Test-Path -LiteralPath $layout.LockFile -PathType Leaf) {
    Add-Check 'file:uv.lock' 'pass' 'present'
}
elseif ($RequireLock) {
    # Recorded but decided at the end: on a blocked host the sandbox verdict must
    # be the reported reason, not a missing lockfile.
    Add-Check 'file:uv.lock' 'warn' 'absent; the lock target must run before sync/build/test'
    $script:LockMissing = $true
}
else { Add-Check 'file:uv.lock' 'warn' 'absent (allowed for mode=lock)' }

# -- 3. every path the launcher would write to, canonicalised ---------------
# Runs before any directory is created, so a planted junction is reported rather
# than written through.
$escaped = 0
foreach ($dir in @(Get-KanadeWritableDirs -Layout $layout)) {
    try { $real = Resolve-KanadeRealPath -Path $dir }
    catch {
        Add-Check "path:$dir" 'fail' "cannot canonicalise: $($_.Exception.Message)" 4
        $escaped++
        continue
    }
    if ($real -notlike '\\?\D:\*') {
        Add-Check "path:$dir" 'fail' "escapes D: -> $real" 4
        $escaped++
    }
}
if ($escaped -eq 0) {
    $n = @(Get-KanadeWritableDirs -Layout $layout).Count
    Add-Check 'paths:writable' 'pass' "$n targets canonicalise to \\?\D:\..."
}

foreach ($f in @($layout.UvConfig, $layout.LockFile, (Join-Path $layout.Venv 'pyvenv.cfg'))) {
    if (-not (Test-Path -LiteralPath $f)) { continue }
    try { $real = Resolve-KanadeRealPath -Path $f }
    catch { Add-Check "path:$f" 'fail' "cannot canonicalise: $($_.Exception.Message)" 4; continue }
    if ($real -notlike '\\?\D:\*') { Add-Check "path:$f" 'fail' "escapes D: -> $real" 4 }
}

# -- 4. reparse points inside the project (re-checked every run) -----------
# Only redirecting reparse points (junctions, symlinks, mount points, anything
# that is a directory) can move a write onto C:.  Inert ones such as AF_UNIX
# sockets carry the same attribute but redirect nothing; they are counted and
# reported, never treated as an escape.
$leaks = 0
$inertCount = 0
foreach ($root in @($layout.Project, $layout.Cache, $layout.Build)) {
    $scan = Get-KanadeReparsePoints -Root $root -Depth 4 -MaxEntries 20000
    $inertCount += @($scan.Inert).Count
    foreach ($item in $scan.Items) {
        try { $real = Resolve-KanadeRealPath -Path $item.FullName } catch { $real = '<unresolvable>' }
        if ($real -like '\\?\D:\*') { continue }
        Add-Check 'reparse:escape' 'fail' "$($item.FullName) [$($item.LinkType)] -> $real" 4
        $leaks++
    }
    if ($scan.Truncated) {
        Add-Check "reparse:$root" 'warn' "scan truncated at $($scan.Scanned) entries"
    }
}
if ($leaks -eq 0) {
    Add-Check 'reparse:none-escaping' 'pass' (
        "no redirecting reparse point leaves D:" +
        $(if ($inertCount -gt 0) { " ($inertCount inert leaf reparse point(s) ignored)" } else { '' })
    )
}

# -- 5. configuration that could redirect caches onto C: -------------------
foreach ($cfg in @(
    @{ Kind = 'uv-user';        Path = (Join-Path $env:APPDATA 'uv\uv.toml') },
    @{ Kind = 'uv-system';      Path = 'C:\ProgramData\uv\uv.toml' },
    @{ Kind = 'pip-user';       Path = (Join-Path $env:APPDATA 'pip\pip.ini') },
    @{ Kind = 'pip-user-local'; Path = (Join-Path $env:LOCALAPPDATA 'pip\pip.ini') },
    @{ Kind = 'pip-system';     Path = 'C:\ProgramData\pip\pip.ini' }
)) {
    if (Test-Path -LiteralPath $cfg.Path -PathType Leaf) {
        # Presence is not a failure: --config-file replaces all discovered uv
        # config and PIP_CONFIG_FILE is NUL.  Recorded so the report shows what
        # would otherwise have applied.
        Add-Check "config:$($cfg.Kind)" 'pass' "present, superseded: $($cfg.Path)"
    }
}

# Only variable NAMES are reported, never values: a caller's KANADE_DATABASE_URL
# must not be echoed into a report that gets copied into an issue.
$names = @()
foreach ($name in @(
    'UV_INDEX', 'UV_INDEX_URL', 'UV_EXTRA_INDEX_URL', 'UV_FIND_LINKS', 'UV_NO_CACHE',
    'UV_NO_BINARY', 'UV_OFFLINE', 'UV_PYTHON_PREFERENCE', 'UV_ENV_FILE',
    'PIP_INDEX_URL', 'PIP_EXTRA_INDEX_URL', 'PIP_FIND_LINKS', 'PIP_TARGET',
    'PYTHONHOME', 'PYTHONSTARTUP'
)) {
    if ([System.Environment]::GetEnvironmentVariable($name, 'Process')) { $names += $name }
}
if ($names.Count -gt 0) {
    Add-Check 'env:parent' 'fail' ("redirecting variables set: " + ($names -join ', ')) 5
}
else {
    Add-Check 'env:parent' 'pass' 'no redirecting variables in the calling shell'
}

# -- 6. the exact block the launcher installs ------------------------------
$childEnv = New-KanadeChildEnvironment -Layout $layout
$envViolations = Test-KanadeChildEnvironment -Environment $childEnv
foreach ($v in $envViolations) {
    Add-Check "env:$($v.Name)" 'fail' "$($v.Note): $($v.Value)" 5
}
if ($envViolations.Count -eq 0) {
    Add-Check 'env:child' 'pass' "$($childEnv.Count) variables, all D:-canonical"
}

if (Test-Path -LiteralPath $layout.UvConfig -PathType Leaf) {
    $probeEnv = New-KanadeChildEnvironment -Layout $layout
    foreach ($pair in @(
        @{ Key = 'uv.cache-dir';  Args = @('cache', 'dir') },
        @{ Key = 'uv.python-dir'; Args = @('python', 'dir') },
        @{ Key = 'uv.tool-dir';   Args = @('tool', 'dir') }
    )) {
        $res = Invoke-KanadeStep -FilePath $layout.UvExe `
            -Arguments (@('--config-file', $layout.UvConfig) + $pair.Args) `
            -Environment $probeEnv -WorkingDirectory $layout.Project -NoEcho
        $value = ($res.StdOut -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 1)
        if ($res.ExitCode -ne 0 -or $value -notlike 'D:\*') {
            Add-Check "resolved:$($pair.Key)" 'fail' 'uv reports an unexpected path' 5
        }
        else { Add-Check "resolved:$($pair.Key)" 'pass' $value }
    }
}
else { Add-Check 'resolved:uv' 'warn' 'uv.toml not generated; run Initialize-KanadeDDrive.ps1' }

# -- 7. sandbox barrier + executable compatibility -------------------------
# Two independent conditions, both mandatory:
#   (a) the ACL barrier holds (pre-grant: nothing writable, C: controls denied);
#   (b) a real child starts and exits 0 under it.
# (b) is not implied by (a): on this host every sandboxed child dies with
# STATUS_DLL_INIT_FAILED before Python initialises.  A token that merely *looks*
# restricted is never accepted as proof that targets can run.
#
# Checked before the lockfile/configuration findings are acted upon so the
# reported reason is the real blocker.  When the sandbox cannot start a child,
# no target may run no matter how complete the rest of the tree is.
$status = Get-KanadeSandboxStatus -Layout $layout
$blocked = $false
if (-not $status.Available) {
    Add-Check 'sandbox:package' 'fail' "$($status.Reason): $($status.Notes -join '; ')" 7
    $blocked = $true
}
else {
    Add-Check 'sandbox:package' 'pass' $status.PackageDir
    $cap = Get-KanadeSandboxCapability -Layout $layout -Status $status
    if ($cap.Capable) {
        Add-Check 'sandbox:barrier' 'pass' "$($cap.WriteBarrierKind); denies C: = $($cap.DeniesCDrive)"
        Add-Check 'sandbox:execution' 'pass' 'canary child exited 0'
    }
    else {
        # Report the reason verbatim.  "unavailable", "violation" and "blocked"
        # are all findings; none of them may be reported as a pass.
        Add-Check 'sandbox:blocked' 'fail' $cap.Reason 7
        $blocked = $true
    }
}

# -- 7. lockfile (only reported as blocking when the sandbox is usable) ----
# A missing lockfile is real, but on a blocked host it is not the reason the run
# cannot proceed, so it is recorded as a warning and the blocked verdict governs.
# -- 8. verdict ------------------------------------------------------------
# Priority: a blocked host is the reason nothing can run; a missing lockfile only
# matters once the sandbox is usable.
if ($blocked) {
    Add-Check 'verdict' 'fail' 'host is BLOCKED: the ACL barrier holds but no sandboxed child can execute; no target may run here' 7
}
elseif ($script:LockMissing) {
    Add-Check 'verdict' 'fail' 'uv.lock is absent; run the lock target first' 6
}

$code = if ($fails.Count -gt 0) { ($fails | Select-Object -First 1).code } else { 0 }
if (-not $code -or $code -eq 0) { $code = 1 }
Complete $code
