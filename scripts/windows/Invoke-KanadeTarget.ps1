#Requires -Version 5.1
<#
    Single entry point for every Kanade M1 target on D:.

    Targets
      gate       preflight only; no target starts.
      lock       uv lock               -> writes Kanade/uv.lock (needs network).
      sync       uv sync --locked      (binary-only, explicit index).
      build      uv build --wheel      -> R\build\kanade\dist.
      test       pytest                (needs KANADE_TEST_DATABASE_URL).
      alembic    alembic upgrade head  (needs KANADE_DATABASE_URL).
      cli        kanade.cli admin console (needs KANADE_DATABASE_URL).
      serve      uvicorn on loopback   (needs KANADE_DATABASE_URL).
      companion  host companion window (remote client: no database needed).

    No bypass exists.  Every target runs inside the restricted-token sandbox, and
    the sandbox must prove TWO things before a target is allowed to start:

      1. the ACL barrier holds (pre-grant: nothing writable, C: controls denied);
      2. a real child can start and exit 0 under it (the execution canary).

    (2) is not a formality.  On this host the barrier is correct but every
    sandboxed child dies with STATUS_DLL_INIT_FAILED (0xC0000142) before Python
    initialises, so all targets correctly report BLOCKED here.  A sandboxed run
    is not "working" because the token looks right.

    Exit codes
      0 success              7 sandbox blocked/unusable      10 target failed
      2-6 preflight failure  9 C: watchdog saw changes       11 barrier unverified
      8 repo incomplete      12 invalid arguments

    Windows PowerShell 5.1. ASCII only.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('gate', 'lock', 'sync', 'build', 'test', 'alembic', 'cli', 'serve', 'companion')]
    [string] $Target,

    [switch] $Offline,

    [ValidateSet('locked', 'frozen')]
    [string] $LockMode = 'locked',

    [string] $ServeHost = '127.0.0.1',

    [int] $ServePort = 8000,

    [string[]] $ExtraArgs = @(),

    [switch] $Json
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'Kanade.DEnv.psm1') -Global
Import-Module (Join-Path $PSScriptRoot 'Kanade.Sandbox.psm1') -Global

$layout = Get-KanadeLayout
$stamp  = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$log    = Join-Path $layout.Logs "$Target-$stamp.log"

$run = [ordered]@{
    schema     = 'kanade.target.run/4'
    target     = $Target
    started_at = (Get-Date).ToUniversalTime().ToString('o')
    barrier    = ''
    steps      = @()
    cwatch     = @()
    exit_code  = 0
    reason     = ''
    log        = $log
}

function Stop-Run {
    param([int] $Code, [string] $Reason)

    $run.exit_code   = $Code
    $run.reason      = $Reason
    $run.finished_at = (Get-Date).ToUniversalTime().ToString('o')
    if ($Json) { Write-Output ($run | ConvertTo-Json -Depth 8) }
    elseif ($Code -eq 0) { Write-Host "OK: $Target" -ForegroundColor Green }
    elseif ($Code -eq 7) { Write-Host "BLOCKED: $Target ($Reason)" -ForegroundColor Yellow }
    else { Write-Host "FAILED: $Target ($Reason)" -ForegroundColor Red }
    exit $Code
}

# -- argument validation -----------------------------------------------------
# Only variable NAMES are ever echoed back, never values.
if ($Target -eq 'test' -and -not $env:KANADE_TEST_DATABASE_URL) {
    Stop-Run 12 'KANADE_TEST_DATABASE_URL is not set; tests need a disposable *_test PostgreSQL database'
}
if ($Target -in @('alembic', 'cli', 'serve') -and -not $env:KANADE_DATABASE_URL) {
    Stop-Run 12 "KANADE_DATABASE_URL is not set; $Target needs a postgresql+psycopg URL"
}
if ($Target -in @('alembic', 'serve') -and -not $env:KANADE_SECRET) {
    Stop-Run 12 "KANADE_SECRET is not set; $Target builds Settings() which needs >= 32 bytes"
}
if ($Target -eq 'serve' -and $ServeHost -ne '127.0.0.1') {
    Stop-Run 12 'serve binds loopback only in M1'
}
if ($Target -eq 'companion' -and -not $env:KANADE_COMPANION_STATE_DIR) {
    # Explicit D: home so the sealed identity never defaults to %LOCALAPPDATA% on C:.
    $env:KANADE_COMPANION_STATE_DIR = Join-Path $layout.Cache 'companion-state'
}

# -- preflight (read-only; nothing is created before it passes) --------------
Write-Host "== preflight ($Target) ==" -ForegroundColor Cyan
$pfArgs = @{
    Mode        = $Target
    RequireLock = ($Target -in @('sync', 'build', 'test', 'alembic', 'cli', 'serve', 'companion'))
}
if ($Json) {
    $pfJson = & (Join-Path $PSScriptRoot 'Test-KanadeDDiskPreflight.ps1') @pfArgs -Json
    $pfCode = $LASTEXITCODE
    try { $run['preflight'] = ($pfJson | Out-String) | ConvertFrom-Json } catch { $run['preflight'] = $pfJson }
}
else {
    & (Join-Path $PSScriptRoot 'Test-KanadeDDiskPreflight.ps1') @pfArgs
    $pfCode = $LASTEXITCODE
}
if ($pfCode -ne 0) {
    if ($pfCode -eq 7) { Stop-Run 7 'sandbox blocked: no target may start on this host' }
    Stop-Run $pfCode "preflight failed with exit $pfCode"
}

if ($Target -eq 'gate') { Stop-Run 0 'gate only' }

# -- only now may anything be created ---------------------------------------
$created = New-Object System.Collections.ArrayList
foreach ($dir in @(Get-KanadeWritableDirs -Layout $layout)) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        [void]$created.Add($dir)
    }
}
if ($created.Count -gt 0 -and -not $Json) {
    Write-Host "[init] created $($created.Count) directory(ies) on D:"
}
$null = Write-KanadeUvConfig -Layout $layout

# -- command construction ----------------------------------------------------
$uv   = $layout.UvExe
$venv = $layout.VenvPython
$prj  = $layout.Project
$needVenv = $Target -in @('build', 'test', 'alembic', 'cli', 'serve', 'companion')

if ($needVenv -and -not (Test-Path -LiteralPath $venv -PathType Leaf)) {
    Stop-Run 10 "$Target needs a synced environment; run the sync target first"
}

# PYTHONPATH is unusable inside the sandbox (denylisted) and under `python -I`,
# so the working tree is exposed through a .pth file in the venv instead.
if ($Target -in @('test', 'alembic', 'cli', 'serve')) {
    $pth = Install-KanadeSrcPathFile -Layout $layout
    if (-not $pth.Written) { Stop-Run 10 "cannot expose Kanade/src to the venv: $($pth.Reason)" }
}

$envBlock = New-KanadeChildEnvironment -Layout $layout -IncludeVenvOnPath:$needVenv

$uvFlags = @(
    '--config-file', $layout.UvConfig
    '--no-python-downloads'
    '--no-managed-python'
    '--cache-dir', $layout.UvCache
    '--default-index', $layout.DefaultIndex
    '--no-build'
    '--link-mode', 'copy'
    '--no-progress'
)
if ($Offline) { $uvFlags += '--offline' }

$step = switch ($Target) {

    'lock' {
        [pscustomobject]@{
            Name = 'uv lock'
            Exe  = $uv
            Args = @('lock') + $uvFlags + @('--python', $layout.PythonExe)
            Cwd  = $prj
        }
    }

    'sync' {
        $mode = if ($LockMode -eq 'frozen') { '--frozen' } else { '--locked' }
        [pscustomobject]@{
            Name = "uv sync $mode"
            Exe  = $uv
            Args = @('sync') + $uvFlags + @(
                '--project', $prj, '--python', $layout.PythonExe,
                '--no-install-project', $mode
            )
            Cwd  = $prj
        }
    }

    'build' {
        $backend = Join-Path $layout.Venv 'Lib\site-packages\hatchling\__init__.py'
        if (-not (Test-Path -LiteralPath $backend -PathType Leaf)) {
            Stop-Run 10 'build backend (hatchling) is not in .venv; re-run sync (dev group pins it)'
        }
        [pscustomobject]@{
            Name = 'uv build --wheel'
            Exe  = $uv
            Args = @('build', '--wheel') + $uvFlags + @(
                '--no-build-isolation'
                '--project', $prj
                '--python', $venv
                '--out-dir', $layout.Dist
            )
            Cwd  = $prj
        }
    }

    'test' {
        [pscustomobject]@{
            Name = 'pytest'
            Exe  = $venv
            Args = @(
                '-m', 'pytest'
                (Join-Path $prj 'tests')
                '--rootdir', $prj
                '-p', 'no:cacheprovider'
                '--basetemp', (Join-Path $layout.BuildTmp 'pytest')
            ) + $ExtraArgs
            Cwd  = $prj
        }
    }

    'alembic' {
        [pscustomobject]@{
            Name = 'alembic'
            Exe  = $venv
            Args = @('-m', 'alembic', '-c', (Join-Path $prj 'alembic.ini')) +
                   $(if ($ExtraArgs.Count -gt 0) { $ExtraArgs } else { @('upgrade', 'head') })
            Cwd  = $prj
        }
    }

    'cli' {
        [pscustomobject]@{
            Name = 'kanade cli'
            Exe  = $venv
            Args = @('-m', 'kanade.cli') + $ExtraArgs
            Cwd  = $prj
        }
    }

    'serve' {
        [pscustomobject]@{
            Name = 'uvicorn'
            Exe  = $venv
            Args = @(
                '-m', 'uvicorn', 'kanade.main:app'
                '--host', $ServeHost
                '--port', [string]$ServePort
                # M1 hardening: bounded frame size and a shallow incoming queue.
                '--ws-max-size', '65536'
                '--ws-max-queue', '4'
                '--no-server-header'
                '--no-access-log'
            ) + $ExtraArgs
            Cwd  = $prj
        }
    }

    'companion' {
        [pscustomobject]@{
            Name = 'kanade companion'
            Exe  = $venv
            Args = @('-m', 'kanade.companion') + $ExtraArgs
            Cwd  = $prj
        }
    }
}

# -- execute (single path: always sandboxed) --------------------------------
$status = Get-KanadeSandboxStatus -Layout $layout
if (-not $status.Available) {
    Stop-Run 7 "restricted-token sandbox unavailable: $($status.Reason) ($($status.Notes -join '; '))"
}
$cap = Get-KanadeSandboxCapability -Layout $layout -Status $status
if (-not $cap.Capable) { Stop-Run 7 "sandbox blocked: $($cap.Reason)" }

$run.barrier = $cap.WriteBarrierKind
if (-not $Json) {
    Write-Host "[sandbox] barrier $($cap.WriteBarrierKind); child execution verified" -ForegroundColor Cyan
}

$cwatchBefore = Get-KanadeCWatchSnapshot
$rendered = $step.Args | ForEach-Object { if ($_ -match '[\s"]') { '"' + $_ + '"' } else { $_ } }

if (-not $Json) {
    Write-Host ''
    Write-Host "== $($step.Name) ==" -ForegroundColor Cyan
    Write-Host "   $($step.Exe) $($rendered -join ' ')"
    Write-Host ''
}

$r = Invoke-KanadeSandboxed `
    -Layout $layout `
    -Status $status `
    -FilePath $step.Exe `
    -Arguments $step.Args `
    -Environment $envBlock `
    -WorkingDirectory $step.Cwd `
    -LogPath $log

$run.steps = @([pscustomobject]@{
    name = $step.Name; barriered = $true; verified = $r.Verified
    exit_code = $r.TargetExitCode; driver_exit = $r.DriverExitCode; failure = $r.Failure
})

if (-not $r.Verified) { Stop-Run 11 "sandbox did not verify the barrier: $($r.Failure)" }

# Target output is shown but never written to a log: it can contain device codes,
# credentials or prompts.
if ($r.StdOut) { Write-Host $r.StdOut.TrimEnd() }
if ($r.StdErr) { Write-Host $r.StdErr.TrimEnd() }

if ($r.TargetExitCode -ne 0) {
    Stop-Run 10 ("$($step.Name) exited $($r.TargetExitCode)" +
                 $(if ($r.Report -and $r.Report.PSObject.Properties.Name -contains 'notes') { '' } else { '' }))
}

$cwatchAfter = Get-KanadeCWatchSnapshot
$diff = Compare-KanadeCWatch -Before $cwatchBefore -After $cwatchAfter
$run.cwatch = $diff

if ($diff.Count -gt 0) {
    if (-not $Json) {
        Write-Host ''
        Write-Host "[cwatch] $($diff.Count) change(s) in watched C: locations during the run:" -ForegroundColor Yellow
        foreach ($d in ($diff | Select-Object -First 20)) { Write-Host "  $($d.Change)  $($d.Key)" -ForegroundColor Yellow }
        Write-Host '  The watchdog has no attribution: confirm these are unrelated before trusting the run.' -ForegroundColor Yellow
    }
    Stop-Run 9 'C: write watchdog reported changes during a sandboxed run'
}

if (Test-Path -LiteralPath $layout.Logs -PathType Container) {
    $run | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $layout.Logs "$Target-$stamp.json") -Encoding UTF8
}
if (-not $Json) { Write-Host "   log: $log" }
Stop-Run 0 'ok'
