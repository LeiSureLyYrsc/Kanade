param(
    [Parameter(Mandatory)][ValidateSet('msvc','mingw')][string]$Abi,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Revision,
    [Parameter(Mandatory)][string]$Destination,
    [string]$CC,
    [switch]$PeerSmoke
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$module = "$root/agents/windows/transport"
$out = [IO.Path]::GetFullPath($Destination)
New-Item -ItemType Directory -Force $out | Out-Null
if (!$CC) { $CC = 'C:/msys64/ucrt64/bin/gcc.exe' }
$ccPath = (Get-Command $CC -ErrorAction Stop).Source
$env:PATH = "$(Split-Path $ccPath);$env:PATH"
$env:CC = $ccPath
$env:CGO_ENABLED = '1'; $env:GOARCH = 'amd64'; $env:GOOS = 'windows'; $env:GOTOOLCHAIN = 'local'; $env:GOWORK = 'off'
$env:GOFLAGS = '-mod=readonly'
function Native([string]$program, [string[]]$arguments) {
    & $program @arguments
    if ($LASTEXITCODE -ne 0) { throw "$program failed with exit code $LASTEXITCODE" }
}
Push-Location $module
try {
    if ((go env GOVERSION) -ne 'go1.26.11') { throw 'Unexpected Go toolchain' }
    Native 'go' @('mod','download'); Native 'go' @('mod','verify')
    $mode = if ($Abi -eq 'msvc') {'c-shared'} else {'c-archive'}
    $file = if ($Abi -eq 'msvc') {'kanade_transport.dll'} else {'libkanade_transport.a'}
    Native 'go' @('build','-trimpath','-buildvcs=false','-tags=kanade_transport',"-buildmode=$mode",'-o',"$out/$file",'./cmd/kanade-embedded')
    Copy-Item -Force 'embed/kanade_transport.h' "$out/kanade_transport.h"
    $licenses = Join-Path $out 'licenses'
    New-Item -ItemType Directory -Force $licenses | Out-Null
    Copy-Item "$(go env GOROOT)/LICENSE" "$licenses/go-LICENSE.txt" -Force
    $modules = go list -tags=kanade_transport -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}|{{.Dir}}{{end}}{{end}}' ./cmd/kanade-embedded
    if ($LASTEXITCODE -ne 0) { throw 'Unable to enumerate linked Go modules' }
    foreach ($moduleLine in @($modules | Where-Object { $_ } | Sort-Object -Unique)) {
        $name, $src = $moduleLine -split '\|',2
        $license = Get-ChildItem -LiteralPath $src -File | Where-Object Name -Match '^LICEN[SC]E(\.txt|\.md)?$' | Select-Object -First 1
        if (!$license) { throw "No dependency license found for $name" }
        Copy-Item -LiteralPath $license.FullName -Destination (Join-Path $licenses (($name -replace '[^a-zA-Z0-9.-]','_') + '-LICENSE.txt')) -Force
    }
    $smoke = "$PSScriptRoot/embedded-abi-smoke.c"
    if ($Abi -eq 'msvc') {
        @('LIBRARY kanade_transport.dll','EXPORTS','kanade_transport_abi','kanade_transport_open','kanade_transport_send','kanade_transport_poll','kanade_transport_close') | Set-Content -Encoding ascii "$out/exports.def"
        $vswhere = "${env:ProgramFiles(x86)}/Microsoft Visual Studio/Installer/vswhere.exe"
        $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if (!$vs) { throw 'MSVC not installed' }
        # Exercise exactly the consumer linker/CRT family. A GCC import archive
        # is not an MSVC import library and a MinGW Go .a is not a VC library.
        $bat = @"
@echo off
call "$vs\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cd /d "$out" || exit /b 1
lib /nologo /def:exports.def /machine:x64 /out:kanade_transport.lib || exit /b 1
cl /nologo /O2 /GL /MD /I. "$smoke" kanade_transport.lib /link /LTCG /OUT:kt-smoke.exe || exit /b 1
"@
        $bat | Set-Content -Encoding ascii "$out/msvc-link.cmd"
        Native $env:ComSpec @('/d','/c',"`"$out/msvc-link.cmd`"")
    } else {
        Native $ccPath @('-O2',"-I$out",$smoke,"$out/$file",'-lntdll','-lws2_32','-lwinmm','-lbcrypt','-o',"$out/kt-smoke.exe")
    }
    if ($PeerSmoke) {
        $peer = "$module/embed/smoke/peer.c"
        if ($Abi -eq 'mingw') {
            Native $ccPath @('-O2',"-I$out",$peer,"$out/$file",'-lntdll','-lws2_32','-lwinmm','-lbcrypt','-o',"$out/kt-peer.exe")
        } else {
            $bat.Replace($smoke,$peer).Replace('kt-smoke.exe','kt-peer.exe') | Set-Content -Encoding ascii "$out/msvc-peer.cmd"
            Native $env:ComSpec @('/d','/c',"`"$out/msvc-peer.cmd`"")
        }
        Native 'python' @('embed/smoke/run.py',"$out/kt-peer.exe")
    }
    # Export-table presence is not evidence that the Go runtime initialized.
    # Run the consuming toolchain's EXE without adding the compiler runtime to
    # the search path, and terminate a hung constructor/smoke rather than CI.
    $previousPath = $env:PATH
    try {
        $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
        $proc = Start-Process -FilePath "$out/kt-smoke.exe" -WorkingDirectory $out -PassThru
        if (!$proc.WaitForExit(30000)) { $proc.Kill(); throw 'Embedded runtime initialization timed out' }
        if ($proc.ExitCode -ne 0) { throw "Embedded runtime smoke failed: $($proc.ExitCode)" }
    } finally { $env:PATH = $previousPath }
    $hashes = [ordered]@{}
    foreach($f in @($file,'kanade_transport.h') + $(if($Abi -eq 'msvc') {@('kanade_transport.lib')} else {@()})) {
        if($f){$hashes[$f] = (Get-FileHash -LiteralPath "$out/$f").Hash.ToLowerInvariant()}
    }
    @{source_sha=$Revision; abi=1; target='windows-amd64'; mode=$mode; go=(go env GOVERSION); files=$hashes} | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 "$out/kanade-transport-build.json"
} finally { Pop-Location }
