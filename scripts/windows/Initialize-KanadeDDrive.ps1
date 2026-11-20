#Requires -Version 5.1
<#
    Creates the D:-only directory layout for the Kanade M1 Python target.

    Idempotent bootstrap: creates R\.cache\* and R\build\kanade\* and writes the
    generated R\.cache\config\uv.toml.  Creates directories only -- it never
    runs uv, never installs, never touches C:.

    Fails before creating anything if an anchor resolves outside D: (a junction
    to C: must be reported, not silently written through).

    Windows PowerShell 5.1. ASCII only.
#>

[CmdletBinding()]
param(
    [switch] $Force,
    [switch] $Json
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'Kanade.DEnv.psm1') -Global

$layout = Get-KanadeLayout
$result = [ordered]@{
    schema    = 'kanade.ddrive.init/2'
    timestamp = (Get-Date).ToUniversalTime().ToString('o')
    created   = @()
    escapes   = @()
    uv_config = ''
    ok        = $false
}

function Finish {
    param([bool] $Ok)
    $result.ok = $Ok
    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 5) }
    exit $(if ($Ok) { 0 } else { 4 })
}

# 1. Validate every target BEFORE creating any of them.
$escaped = $false
foreach ($dir in @($layout.RepoRoot, $layout.Cache, $layout.Build, $layout.UvConfig) + @(Get-KanadeWritableDirs -Layout $layout)) {
    try { $real = Resolve-KanadeRealPath -Path $dir }
    catch { $real = "<unresolvable: $($_.Exception.Message)>" }
    if ($real -notlike '\\?\D:\*') {
        $result.escapes += "$dir -> $real"
        $escaped = $true
    }
}
if ($escaped) {
    if (-not $Json) {
        Write-Host 'Refusing to bootstrap: these paths resolve outside D:' -ForegroundColor Red
        foreach ($e in $result.escapes) { Write-Host "  $e" -ForegroundColor Red }
        Write-Host 'Remove or re-point them, then run this script again.' -ForegroundColor Red
    }
    Finish $false
}

if (-not (Test-Path -LiteralPath $layout.RepoRoot -PathType Container)) {
    if (-not $Json) { Write-Host "Repository root missing: $($layout.RepoRoot)" -ForegroundColor Red }
    Finish $false
}

# 2. Create.
if (-not $Json) {
    Write-Host 'Kanade D-drive bootstrap'
    Write-Host "  cache : $($layout.Cache)"
    Write-Host "  build : $($layout.Build)"
    Write-Host ''
}
foreach ($dir in @(Get-KanadeWritableDirs -Layout $layout)) {
    if (Test-Path -LiteralPath $dir -PathType Container) { continue }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $result.created += $dir
    if (-not $Json) { Write-Host "[new ] $dir" }
}

# 3. Generated uv.toml (deterministic, safe to regenerate).
if ($Force -or -not (Test-Path -LiteralPath $layout.UvConfig -PathType Leaf)) {
    $result.uv_config = Write-KanadeUvConfig -Layout $layout
    if (-not $Json) { Write-Host "[uv  ] wrote $($result.uv_config)" }
}
else {
    $result.uv_config = $layout.UvConfig
}

# 4. Post-condition: nothing created may escape D:.
foreach ($dir in $result.created) {
    if (-not (Test-KanadePathUnderD -Path $dir)) {
        $result.escapes += "$dir (created but escapes D:)"
        Finish $false
    }
}

if (-not $Json) {
    Write-Host ''
    Write-Host "OK: $($result.created.Count) directory(ies) created"
}
Finish $true
