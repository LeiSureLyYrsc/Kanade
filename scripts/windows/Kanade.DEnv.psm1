#Requires -Version 5.1
<#
    D-only environment model for the Kanade M1 Python target.

    Responsibilities, and nothing else:
      1. Canonical layout (R/K/B).
      2. A child environment block built FROM SCRATCH (never inherited) whose every
         path value resolves to D:.
      3. Fail-closed path canonicalisation, so a junction/symlink/mount point
         cannot smuggle a write onto C:.

    Environment variables are configuration, not isolation (PLAN.md section 7).
    The kernel-level write barrier lives in Kanade/scripts/sandbox and is
    mandatory for every target; see Kanade.Sandbox.psm1.

    Windows PowerShell 5.1. ASCII only, so no BOM is required to parse this file.
#>

Set-StrictMode -Version 2.0

$script:RepoRoot  = 'D:\Github\RemoteAPP'
$script:Project   = 'D:\Github\RemoteAPP\Kanade'
$script:CacheRoot = 'D:\Github\RemoteAPP\.cache'
$script:BuildRoot = 'D:\Github\RemoteAPP\build'

$script:DevRoot     = 'D:\Dev'
$script:UvExe       = 'D:\Dev\uv\uv.exe'
$script:PythonExe   = 'D:\Dev\Python312\python.exe'
$script:UvPythonDir = 'D:\Dev\uv-python'
$script:UvToolDir   = 'D:\Dev\uv-tools'

$script:PyPI = 'https://pypi.org/simple'

# Presence of any of these in a child environment would redirect resolution,
# add an unapproved source, or disable the binary-only policy.
$script:ForbiddenVars = @(
    'UV_INDEX', 'UV_INDEX_URL', 'UV_EXTRA_INDEX_URL', 'UV_FIND_LINKS', 'UV_OFFLINE',
    'UV_NO_CACHE', 'UV_NO_BINARY', 'UV_PYTHON_PREFERENCE', 'UV_ENV_FILE',
    'PIP_INDEX_URL', 'PIP_EXTRA_INDEX_URL', 'PIP_TRUSTED_HOST', 'PIP_FIND_LINKS',
    'PIP_TARGET', 'PYTHONHOME', 'PYTHONSTARTUP', 'PYTHONEXECUTABLE',
    'ProgramData', 'PUBLIC', 'ALLUSERSPROFILE', 'ProgramFiles', 'ProgramFiles(x86)',
    'ProgramW6432', 'OneDrive', 'OneDriveConsumer', 'OneDriveCommercial',
    'MSBuildUserExtensionsPath'
)

function Get-KanadeLayout {
    [CmdletBinding()]
    param()

    $k = $script:CacheRoot
    $b = $script:BuildRoot
    $p = $script:Project

    [pscustomobject]@{
        RepoRoot     = $script:RepoRoot
        Project      = $p
        Cache        = $k
        Build        = $b

        Temp         = Join-Path $k 'tmp'
        Home         = Join-Path $k 'home'
        AppDataRoam  = Join-Path $k 'appdata\roaming'
        AppDataLocal = Join-Path $k 'appdata\local'
        XdgCache     = Join-Path $k 'xdg\cache'
        XdgConfig    = Join-Path $k 'xdg\config'
        XdgData      = Join-Path $k 'xdg\data'
        XdgState     = Join-Path $k 'xdg\state'
        UvCache      = Join-Path $k 'uv'
        UvBin        = Join-Path $k 'uv-bin'
        PythonBin    = Join-Path $k 'python-bin'
        UvPycache    = Join-Path $k 'uv-python-cache'
        UvCreds      = Join-Path $k 'uv-credentials'
        PipCache     = Join-Path $k 'pip'
        PythonUser   = Join-Path $k 'python-user'
        PyCache      = Join-Path $k 'pycache'
        ConfigDir    = Join-Path $k 'config'
        UvConfig     = Join-Path $k 'config\uv.toml'

        KanadeBuild  = Join-Path $b 'kanade'
        Dist         = Join-Path $b 'kanade\dist'
        TestResults  = Join-Path $b 'kanade\test-results'
        Logs         = Join-Path $b 'kanade\logs'
        BuildTmp     = Join-Path $b 'kanade\tmp'

        Venv         = Join-Path $p '.venv'
        VenvPython   = Join-Path $p '.venv\Scripts\python.exe'
        Src          = Join-Path $p 'src'
        LockFile     = Join-Path $p 'uv.lock'

        DevRoot      = $script:DevRoot
        UvExe        = $script:UvExe
        PythonExe    = $script:PythonExe
        UvPythonDir  = $script:UvPythonDir
        UvToolDir    = $script:UvToolDir
        DefaultIndex = $script:PyPI

        SandboxDir   = Join-Path $p 'scripts\sandbox'
        SandboxRunner= Join-Path $p 'scripts\sandbox\runner.py'
    }
}

function Get-KanadeWritableDirs {
    <#
        Every directory a target may write to.  Ordered so the bootstrap creates
        parents before children.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Layout)

    @(
        $Layout.Cache, $Layout.Temp, $Layout.Home,
        $Layout.AppDataRoam, $Layout.AppDataLocal,
        $Layout.XdgCache, $Layout.XdgConfig, $Layout.XdgData, $Layout.XdgState,
        $Layout.UvCache, $Layout.UvBin, $Layout.PythonBin, $Layout.UvPycache,
        $Layout.UvCreds, $Layout.PipCache, $Layout.PythonUser, $Layout.PyCache,
        $Layout.ConfigDir,
        $Layout.Build, $Layout.KanadeBuild, $Layout.Dist, $Layout.TestResults,
        $Layout.Logs, $Layout.BuildTmp
    )
}

function Write-KanadeUvConfig {
    <#
        Writes R\.cache\config\uv.toml, passed as --config-file.  uv then uses it
        *in place of* every discovered configuration, so %APPDATA%\uv\uv.toml and
        %PROGRAMDATA%\uv\uv.toml on C: cannot influence a build.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Layout)

    if (-not (Test-Path -LiteralPath $Layout.ConfigDir -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $Layout.ConfigDir | Out-Null
    }

    $esc = { param($v) $v.Replace('\', '\\') }
    # Only keys that exist in uv.toml.  Storage locations other than the cache
    # (python-install-dir, tool-dir, python-bin-dir, ...) and CLI-only switches
    # such as --no-progress have no config-file equivalent; they are set
    # exclusively through the child environment block and the command line, which
    # is why Test-KanadeChildEnvironment audits every one of them.
    $lines = @(
        '# Generated by Kanade/scripts/windows. Do not edit.',
        "cache-dir = `"$(& $esc $Layout.UvCache)`"",
        'link-mode = "copy"',
        'python-downloads = "never"',
        'keyring-provider = "disabled"',
        'no-build = true',
        '',
        '# One index only; `default = true` disables the built-in PyPI default.',
        '[[index]]',
        "url = `"$($Layout.DefaultIndex)`"",
        'default = true'
    )
    Set-Content -LiteralPath $Layout.UvConfig -Value ($lines -join "`r`n") -Encoding UTF8
    return $Layout.UvConfig
}

# ---- path canonicalisation -------------------------------------------------

function Resolve-KanadeRealPath {
    <#
        Canonical final path, resolving junctions/symlinks/mount points through
        the kernel (GetFinalPathNameByHandleW).  Managed APIs report the lexical
        path for junctions, which is exactly the false negative this must avoid.

        A non-existent path is folded onto its nearest existing ancestor; the
        missing tail cannot itself be a reparse point.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { throw 'empty path' }

    $probe = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($probe.Length -eq 2 -and $probe[1] -eq ':') { $probe += '\' }

    $suffix = ''
    while (-not (Test-Path -LiteralPath $probe)) {
        # Split-Path has no -LiteralPath on PowerShell 5.1; use .NET so a real
        # '[' or ']' in a path is not treated as a glob.
        $parent = [System.IO.Path]::GetDirectoryName($probe)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $probe) {
            throw "no existing ancestor for $Path"
        }
        $leaf = [System.IO.Path]::GetFileName($probe)
        if ([string]::IsNullOrEmpty($leaf)) { throw "cannot split $probe" }
        $suffix = if ($suffix) { Join-Path $leaf $suffix } else { $leaf }
        $probe = $parent
    }

    $real = [Kanade.NativeFs]::FinalPath($probe)
    if ($suffix) { $real = $real.TrimEnd('\') + '\' + $suffix }
    return $real
}

function Test-KanadePathUnderD {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string] $Path)

    try { $real = Resolve-KanadeRealPath -Path $Path } catch { return $false }
    return ($real -like '\\?\D:\*') -or ($real -eq '\\?\D:\')
}

function Test-KanadePathList {
    <#
        Splits a ';'-separated path list and reports which entries leave D:.
        C:\Windows* entries are accepted as read/execute only.
    #>
    [CmdletBinding()]
    param([string] $Value)

    $bad = New-Object System.Collections.ArrayList
    foreach ($seg in ($Value -split ';')) {
        if ([string]::IsNullOrWhiteSpace($seg)) { continue }
        if (-not [System.IO.Path]::IsPathRooted($seg)) {
            [void]$bad.Add("relative:$seg"); continue
        }
        if ($seg -like 'C:\Windows*') { continue }
        if (-not (Test-KanadePathUnderD -Path $seg)) { [void]$bad.Add($seg) }
    }
    return , $bad.ToArray()
}

function Get-KanadeReparsePoints {
    <#
        Bounded enumeration of reparse points under $Root, split into those that
        can redirect a write path and those that cannot.

        Why the distinction matters: Windows marks several unrelated things with
        FILE_ATTRIBUTE_REPARSE_POINT.  A junction or symlink can point at C: and
        must be canonicalised; an AF_UNIX socket (IO_REPARSE_TAG_AF_UNIX) also
        carries the attribute but is a leaf file that redirects nothing, and
        GetFinalPathNameByHandleW cannot even open it.  Treating the two the same
        would fail the gate on a socket, and quietly ignoring all reparse points
        would miss a junction.

        A reparse point is therefore treated as a *redirect* when PowerShell
        reports a Junction/SymbolicLink/MountPoint link type, when it has a
        non-empty Target, or when it is a directory (anything that can contain
        children, or that something could be written through).  Everything else
        is reported as informational and is additionally required to be a
        non-directory leaf.

        Truncation is reported, never hidden: a partial audit must not read as a
        clean one.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $Root,
        [int] $Depth = 4,
        [int] $MaxEntries = 20000
    )

    if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
        return [pscustomobject]@{ Root = $Root; Items = @(); Inert = @(); Truncated = $false; Scanned = 0 }
    }

    $items  = New-Object System.Collections.ArrayList
    $inert  = New-Object System.Collections.ArrayList
    $scanned = 0
    $truncated = $false

    foreach ($entry in @(Get-ChildItem -LiteralPath $Root -Force -Recurse -Depth $Depth -ErrorAction SilentlyContinue)) {
        if (++$scanned -gt $MaxEntries) { $truncated = $true; break }
        if (-not ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { continue }

        $linkType = if ($entry.PSObject.Properties.Name -contains 'LinkType') { [string]$entry.LinkType } else { '' }
        $target   = if ($entry.PSObject.Properties.Name -contains 'Target')   { [string]$entry.Target }   else { '' }
        $isDir    = [bool]($entry.Attributes -band [System.IO.FileAttributes]::Directory)

        $redirecting = $isDir -or
                       $target -ne '' -or
                       $linkType -in @('Junction', 'SymbolicLink', 'MountPoint')

        $record = [pscustomobject]@{
            FullName = $entry.FullName
            LinkType = $linkType
            Display  = $target
            IsDirectory = $isDir
        }
        if ($redirecting) { [void]$items.Add($record) } else { [void]$inert.Add($record) }
    }

    [pscustomobject]@{
        Root      = $Root
        Items     = $items.ToArray()
        Inert     = $inert.ToArray()
        Truncated = $truncated
        Scanned   = $scanned
    }
}

# ---- child environment -----------------------------------------------------

function New-KanadeChildEnvironment {
    <#
        Complete, from-scratch environment block for a child process.

        Nothing is inherited.  Note what is deliberately ABSENT: PYTHONPATH.
        The sandbox's ENV_DENYLIST refuses to forward it (and `python -I` would
        drop it anyway), so the working tree is made importable with a .pth file
        inside the venv instead; see Install-KanadeSrcPathFile.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $Layout,
        [string[]] $PassthroughPrefixes = @('KANADE_'),
        [System.Collections.IDictionary] $ParentEnvironment = $null,
        [switch] $IncludeVenvOnPath
    )

    if ($null -eq $ParentEnvironment) {
        $ParentEnvironment = [System.Environment]::GetEnvironmentVariables('Process')
    }

    $e = [ordered]@{}

    # C: read/execute only: required to load DLLs and create processes.
    $e['SystemRoot']             = 'C:\Windows'
    $e['windir']                 = 'C:\Windows'
    $e['ComSpec']                = 'C:\Windows\System32\cmd.exe'
    $e['PATHEXT']                = '.COM;.EXE;.BAT;.CMD'
    $e['OS']                     = 'Windows_NT'
    $e['PROCESSOR_ARCHITECTURE'] = 'AMD64'
    $e['NUMBER_OF_PROCESSORS']   = [string][System.Environment]::ProcessorCount

    # Every one of these is a documented C: write trap.
    $e['TEMP']              = $Layout.Temp
    $e['TMP']               = $Layout.Temp
    $e['TMPDIR']            = $Layout.Temp
    $e['HOME']              = $Layout.Home
    $e['USERPROFILE']       = $Layout.Home
    $e['HOMEDRIVE']         = 'D:'
    $e['HOMEPATH']          = $Layout.Home.Substring(2)
    $e['APPDATA']           = $Layout.AppDataRoam
    $e['LOCALAPPDATA']      = $Layout.AppDataLocal
    $e['XDG_CACHE_HOME']    = $Layout.XdgCache
    $e['XDG_CONFIG_HOME']   = $Layout.XdgConfig
    $e['XDG_DATA_HOME']     = $Layout.XdgData
    $e['XDG_STATE_HOME']    = $Layout.XdgState

    $e['UV_CACHE_DIR']           = $Layout.UvCache
    $e['UV_PROJECT_ENVIRONMENT'] = $Layout.Venv
    $e['UV_PYTHON_INSTALL_DIR']  = $Layout.UvPythonDir
    $e['UV_TOOL_DIR']            = $Layout.UvToolDir
    $e['UV_TOOL_BIN_DIR']        = $Layout.UvBin
    $e['UV_PYTHON_BIN_DIR']      = $Layout.PythonBin
    $e['UV_PYTHON_CACHE_DIR']    = $Layout.UvPycache
    $e['UV_CREDENTIALS_DIR']     = $Layout.UvCreds
    $e['UV_CONFIG_FILE']         = $Layout.UvConfig
    $e['UV_PYTHON_DOWNLOADS']    = 'never'
    $e['UV_KEYRING_PROVIDER']    = 'disabled'
    # copy, not hardlink: .venv stays self-contained, so a cache clean cannot
    # break it and a cross-volume cache cannot force a C: staging fallback.
    $e['UV_LINK_MODE']           = 'copy'
    $e['UV_NO_PROGRESS']         = '1'
    $e['UV_NO_ENV_FILE']         = '1'

    $e['PIP_CACHE_DIR']               = $Layout.PipCache
    $e['PIP_CONFIG_FILE']             = 'NUL'
    $e['PIP_DISABLE_PIP_VERSION_CHECK'] = '1'
    $e['PIP_NO_INPUT']                = '1'
    $e['PYTHONUSERBASE']              = $Layout.PythonUser
    $e['PYTHONNOUSERSITE']            = '1'
    $e['PYTHONPYCACHEPREFIX']         = $Layout.PyCache
    $e['PYTHONIOENCODING']            = 'utf-8'

    $path = @()
    if ($IncludeVenvOnPath) { $path += (Join-Path $Layout.Venv 'Scripts') }
    $path += @(
        (Join-Path $Layout.DevRoot 'Python312')
        (Split-Path -Path $Layout.UvExe -Parent)
        'C:\Windows\system32'
        'C:\Windows\System32\Wbem'
        'C:\Windows'
    )
    $e['PATH'] = ($path -join ';')

    foreach ($key in $ParentEnvironment.Keys) {
        foreach ($prefix in $PassthroughPrefixes) {
            if ($key -like "$prefix*") { $e[$key] = [string]$ParentEnvironment[$key]; break }
        }
    }

    return $e
}

function Test-KanadeChildEnvironment {
    <#
        Audits a constructed block.  Returns violations; empty means clean.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][System.Collections.IDictionary] $Environment)

    $v = New-Object System.Collections.ArrayList

    foreach ($name in $script:ForbiddenVars) {
        if ($Environment.Contains($name)) {
            [void]$v.Add([pscustomobject]@{
                Name = $name; Value = [string]$Environment[$name]
                Note = 'forbidden: would redirect resolution or disable binary-only policy'
            })
        }
    }

    $mustBeD = @(
        'TEMP', 'TMP', 'TMPDIR', 'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA',
        'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME',
        'UV_CACHE_DIR', 'UV_PROJECT_ENVIRONMENT', 'UV_PYTHON_INSTALL_DIR',
        'UV_TOOL_DIR', 'UV_TOOL_BIN_DIR', 'UV_PYTHON_BIN_DIR', 'UV_PYTHON_CACHE_DIR',
        'UV_CREDENTIALS_DIR', 'UV_CONFIG_FILE', 'PIP_CACHE_DIR', 'PYTHONUSERBASE',
        'PYTHONPYCACHEPREFIX'
    )
    foreach ($name in $mustBeD) {
        if (-not $Environment.Contains($name)) {
            [void]$v.Add([pscustomobject]@{ Name = $name; Value = ''; Note = 'missing' })
            continue
        }
        $value = [string]$Environment[$name]
        if ($value -notlike 'D:\*') {
            [void]$v.Add([pscustomobject]@{ Name = $name; Value = $value; Note = 'not a D:\ path' })
        }
    }

    $literal = @(
        'SystemRoot', 'windir', 'ComSpec', 'PATHEXT', 'OS',
        'PROCESSOR_ARCHITECTURE', 'NUMBER_OF_PROCESSORS', 'HOMEDRIVE',
        'PYTHONIOENCODING', 'UV_PYTHON_DOWNLOADS', 'UV_LINK_MODE',
        'UV_KEYRING_PROVIDER', 'PIP_CONFIG_FILE', 'UV_NO_PROGRESS', 'UV_NO_ENV_FILE',
        'PIP_DISABLE_PIP_VERSION_CHECK', 'PIP_NO_INPUT', 'PYTHONNOUSERSITE'
    )

    foreach ($key in @($Environment.Keys)) {
        $value = [string]$Environment[$key]
        if ([string]::IsNullOrWhiteSpace($value)) { continue }

        if ($key -eq 'PATH') {
            foreach ($bad in (Test-KanadePathList -Value $value)) {
                [void]$v.Add([pscustomobject]@{ Name = $key; Value = $bad; Note = 'entry leaves D:' })
            }
            continue
        }
        if ($literal -contains $key) { continue }
        if ($key -like 'KANADE_*') { continue }
        if (-not [System.IO.Path]::IsPathRooted($value)) { continue }
        if (-not (Test-KanadePathUnderD -Path $value)) {
            [void]$v.Add([pscustomobject]@{ Name = $key; Value = $value; Note = 'canonical path leaves D:' })
        }
    }

    return , $v.ToArray()
}

function Install-KanadeSrcPathFile {
    <#
        Makes Kanade/src importable from the venv without PYTHONPATH.

        PYTHONPATH cannot be used: the sandbox's ENV_DENYLIST refuses to forward
        it, and `python -I` discards it regardless.  A .pth file in the venv's
        site-packages is read by `site` at interpreter start-up and survives both,
        so `import kanade` works for test/alembic/cli/serve.

        The file contains one absolute D: path.  A .pth line that begins with
        "import" is executed, so the value is validated to be an existing
        directory before being written; nothing else is ever emitted.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Layout)

    $sitePackages = Join-Path $Layout.Venv 'Lib\site-packages'
    if (-not (Test-Path -LiteralPath $sitePackages -PathType Container)) {
        return [pscustomobject]@{ Written = $false; Reason = 'venv has no site-packages yet'; Path = '' }
    }
    if (-not (Test-Path -LiteralPath $Layout.Src -PathType Container)) {
        return [pscustomobject]@{ Written = $false; Reason = "missing $($Layout.Src)"; Path = '' }
    }
    if (-not (Test-KanadePathUnderD -Path $Layout.Src)) {
        return [pscustomobject]@{ Written = $false; Reason = 'src resolves outside D:'; Path = '' }
    }

    $pth = Join-Path $sitePackages 'kanade-src.pth'
    Set-Content -LiteralPath $pth -Value $Layout.Src -Encoding ASCII
    return [pscustomobject]@{ Written = $true; Reason = 'ok'; Path = $pth }
}

# ---- process execution -----------------------------------------------------

function ConvertTo-KanadeArg {
    <#
        CommandLineToArgvW / MSVCRT quoting.  PowerShell 5.1 runs on .NET
        Framework, which has no ProcessStartInfo.ArgumentList, so the command
        line is built here.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][string] $Value)

    if ([string]::IsNullOrEmpty($Value)) { return '""' }
    if ($Value -notmatch '[\s"]' -and $Value -notmatch '\\$') { return $Value }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq '\') { $bs++; continue }
        if ($ch -eq '"') {
            [void]$sb.Append('\' * ($bs * 2 + 1)); [void]$sb.Append('"'); $bs = 0; continue
        }
        [void]$sb.Append('\' * $bs); $bs = 0; [void]$sb.Append($ch)
    }
    if ($bs -gt 0) { [void]$sb.Append('\' * ($bs * 2)) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Join-KanadeArgs {
    [CmdletBinding()]
    param([string[]] $Arguments = @())

    $parts = foreach ($a in $Arguments) { ConvertTo-KanadeArg -Value $a }
    return (@($parts) -join ' ')
}

function Invoke-KanadeStep {
    <#
        Runs one child process with an explicit, complete environment.

        Never inherits the parent environment.  Echoes output and appends it to
        $LogPath.  Returns ExitCode / StdOut / StdErr / LogPath.  No retries, no
        swallowed failures.

        There is deliberately no mode that hands a child the console: every
        Kanade target runs under the sandbox, which has no console anyway, and an
        unsandboxed variant would be a bypass.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string] $FilePath,
        [string[]] $Arguments = @(),
        [Parameter(Mandatory = $true)][System.Collections.IDictionary] $Environment,
        [Parameter(Mandatory = $true)][string] $WorkingDirectory,
        [string] $LogPath,
        [switch] $NoEcho,
        [int[]] $SuccessExitCodes = @(0)
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName               = $FilePath
    $psi.UseShellExecute        = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.RedirectStandardInput  = $true
    $psi.CreateNoWindow         = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding  = [System.Text.Encoding]::UTF8
    $psi.WorkingDirectory       = $WorkingDirectory
    $psi.Arguments              = (Join-KanadeArgs -Arguments $Arguments)

    $psi.EnvironmentVariables.Clear()
    foreach ($key in $Environment.Keys) { $psi.EnvironmentVariables[$key] = [string]$Environment[$key] }

    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = $outTask.Result
    $stderr = $errTask.Result
    $exit = $proc.ExitCode
    $proc.Dispose()

    if ($LogPath) {
        $parent = [System.IO.Path]::GetDirectoryName($LogPath)
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
        }
        $body = @(
            "# command : $FilePath $($psi.Arguments)"
            "# cwd     : $WorkingDirectory"
            "# exit    : $exit"
            '# --- stdout -------------------------------------------------------'
            $stdout
            '# --- stderr -------------------------------------------------------'
            $stderr
        )
        Add-Content -LiteralPath $LogPath -Value ($body -join [Environment]::NewLine) -Encoding UTF8
    }

    if (-not $NoEcho) {
        if ($stdout) { Write-Host $stdout.TrimEnd() }
        if ($stderr) { Write-Host $stderr.TrimEnd() }
    }

    [pscustomobject]@{
        FilePath  = $FilePath
        Arguments = $Arguments
        ExitCode  = $exit
        StdOut    = $stdout
        StdErr    = $stderr
        LogPath   = $LogPath
        Succeeded = ($SuccessExitCodes -contains $exit)
    }
}

# ---- advisory C: watchdog --------------------------------------------------

function Get-KanadeCWatchSnapshot {
    <#
        Bounded fingerprint of the C: locations an override failure would hit.
        Advisory only: it cannot prove absence of writes, and it has no
        attribution.  Undetectable without a kernel barrier -- which is why the
        barrier is mandatory rather than optional.
    #>
    [CmdletBinding()]
    param()

    $profile = $env:USERPROFILE
    $roots = @(
        "$profile\.cache", "$profile\.npm", "$profile\.nuget", "$profile\.cargo",
        "$profile\AppData\Local\uv", "$profile\AppData\Roaming\uv",
        "$profile\AppData\Local\pip", "$profile\AppData\Roaming\pip",
        "$profile\AppData\Local\Temp",
        "$profile\AppData\Local\Microsoft\Windows\INetCache",
        'C:\ProgramData\uv', 'C:\ProgramData\pip', 'C:\Windows\Temp'
    )

    $entries = New-Object System.Collections.ArrayList
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        try {
            $children = @(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop)
        }
        catch {
            [void]$entries.Add([pscustomobject]@{ Path = $root; Name = '<unreadable>'; Stamp = ''; Length = -1 })
            continue
        }
        if ($children.Count -eq 0) {
            [void]$entries.Add([pscustomobject]@{ Path = $root; Name = '<empty>'; Stamp = ''; Length = 0 })
            continue
        }
        foreach ($c in $children) {
            [void]$entries.Add([pscustomobject]@{
                Path   = $root
                Name   = $c.Name
                Stamp  = $c.LastWriteTimeUtc.ToString('o')
                Length = if ($c.PSIsContainer) { -1 } else { $c.Length }
            })
        }
    }
    return , $entries.ToArray()
}

function Compare-KanadeCWatch {
    [CmdletBinding()]
    param([object[]] $Before = @(), [object[]] $After = @())

    $b = @{}
    foreach ($e in $Before) { $b["$($e.Path)|$($e.Name)"] = $e }
    $a = @{}
    foreach ($e in $After)  { $a["$($e.Path)|$($e.Name)"] = $e }

    $changed = New-Object System.Collections.ArrayList
    foreach ($key in $a.Keys) {
        if (-not $b.ContainsKey($key)) { [void]$changed.Add([pscustomobject]@{ Change = 'created'; Key = $key }) }
        elseif ($a[$key].Stamp -ne $b[$key].Stamp -or $a[$key].Length -ne $b[$key].Length) {
            [void]$changed.Add([pscustomobject]@{ Change = 'modified'; Key = $key })
        }
    }
    foreach ($key in $b.Keys) {
        if (-not $a.ContainsKey($key)) { [void]$changed.Add([pscustomobject]@{ Change = 'deleted'; Key = $key }) }
    }
    return , $changed.ToArray()
}

# ---- native shim -----------------------------------------------------------

if (-not ('Kanade.NativeFs' -as [type])) {
    $sig = @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(
    string lpFileName, uint dwDesiredAccess, uint dwShareMode, System.IntPtr lpSecurityAttributes,
    uint dwCreationDisposition, uint dwFlagsAndAttributes, System.IntPtr hTemplateFile);

[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern uint GetFinalPathNameByHandleW(
    Microsoft.Win32.SafeHandles.SafeFileHandle hFile, System.Text.StringBuilder lpszFilePath,
    uint cchFilePath, uint dwFlags);

public static string FinalPath(string path) {
    // FILE_READ_ATTRIBUTES | share r/w/d | OPEN_EXISTING | BACKUP_SEMANTICS
    var h = CreateFileW(path, 0x0080, 0x7, System.IntPtr.Zero, 3, 0x02000000, System.IntPtr.Zero);
    if (h.IsInvalid) {
        throw new System.ComponentModel.Win32Exception(
            System.Runtime.InteropServices.Marshal.GetLastWin32Error(), "CreateFileW failed: " + path);
    }
    try {
        var sb = new System.Text.StringBuilder(1024);
        uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
        if (n == 0) {
            throw new System.ComponentModel.Win32Exception(
                System.Runtime.InteropServices.Marshal.GetLastWin32Error(), "GetFinalPathNameByHandleW failed");
        }
        if (n > sb.Capacity) {
            sb = new System.Text.StringBuilder((int)n + 1);
            n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
            if (n == 0 || n > sb.Capacity) { throw new System.ComponentModel.Win32Exception("size race"); }
        }
        return sb.ToString(0, (int)n);
    }
    finally { h.Dispose(); }
}
'@
    Add-Type -Namespace Kanade -Name NativeFs -MemberDefinition $sig -ErrorAction Stop
}

Export-ModuleMember -Function @(
    'Get-KanadeLayout', 'Get-KanadeWritableDirs', 'Write-KanadeUvConfig',
    'Resolve-KanadeRealPath', 'Test-KanadePathUnderD', 'Test-KanadePathList',
    'Get-KanadeReparsePoints', 'New-KanadeChildEnvironment', 'Test-KanadeChildEnvironment',
    'Install-KanadeSrcPathFile',
    'ConvertTo-KanadeArg', 'Join-KanadeArgs', 'Invoke-KanadeStep',
    'Get-KanadeCWatchSnapshot', 'Compare-KanadeCWatch'
)
