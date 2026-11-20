# M2a only: run reviewed fixture sources in the existing D-backed Ubuntu guest.
# Run from a fresh PowerShell process. No guest file share or artifact server.
param([switch]$TransportOnly,[switch]$KernelOnly)
$ErrorActionPreference = 'Stop'
$root = 'D:\Github\RemoteAPP'
$vm = "$root\.cache\vm"
$qemu = "$vm\msys64\ucrt64\bin\qemu-system-x86_64.exe"
$out = "$root\build\kanade\test-results\m2a"
$stamp = [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$env:TEMP = $env:TMP = 'D:\tmp\opencode-temp'
$env:HOME = "$vm\profile"
$env:XDG_CACHE_HOME = "$vm\profile\cache"
$env:XDG_CONFIG_HOME = "$vm\profile\config"
$env:XDG_DATA_HOME = "$vm\profile\data"
function Assert-DPath([string]$path) {
    $item = Get-Item -LiteralPath $path
    while ($null -ne $item) {
        if ($item.FullName -notlike 'D:\*' -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Unexpected path: $($item.FullName)"
        }
        if ($item -is [IO.FileInfo]) { $item = $item.Directory } else { $item = $item.Parent }
    }
}
foreach ($p in @($vm,$qemu,"$vm\disk\root.qcow2","$vm\iso\seed.iso","$vm\logs",$env:HOME,"$root\build\kanade\test-results",$env:TEMP)) { Assert-DPath $p }
[void][IO.Directory]::CreateDirectory($out)
Assert-DPath $out
$log = "$out\vm-$stamp.txt"

$ssh = "$env:WINDIR\System32\OpenSSH\ssh.exe"
$connection = @('-F','NUL','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=NUL',
    '-o',"UserKnownHostsFile=$vm\ssh\known_hosts",'-o','IdentitiesOnly=yes','-o','IdentityAgent=none',
    '-o','ConnectionAttempts=1','-o','ConnectTimeout=5','-i',"$vm\ssh\id_ed25519",'-p','2222','kanade@127.0.0.1')
function Get-Listener { Get-NetTCPConnection -LocalPort 2222 -State Listen -ErrorAction SilentlyContinue }
function Match-Guest($listener) {
    if (@($listener).Count -ne 1 -or $listener.LocalAddress -ne '127.0.0.1') { return $false }
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)"
    return ($proc.ExecutablePath -eq $qemu -and $proc.CommandLine.Contains("file=$vm\disk\root.qcow2,") -and
        $proc.CommandLine.Contains('kanade-m2a-isolated') -and $proc.CommandLine.Contains('restrict=on') -and
        $proc.CommandLine.Contains('hostfwd=tcp:127.0.0.1:2222-:22'))
}
$owned = $false
$listener = Get-Listener
if ($listener) {
    if (!(Match-Guest $listener)) { throw 'Port 2222 is not the isolated M2a VM. Stop here; do not displace its owner.' }
} else {
    if (Get-Process qemu-system-x86_64 -ErrorAction SilentlyContinue) { throw 'Another VM may own the disk. Stop here.' }
    $argsVm = @('-name','kanade-m2a-isolated','-machine','q35,accel=tcg,usb=off','-cpu','max','-smp','4','-m','4096',
        '-nodefaults','-no-user-config','-display','none','-vga','none','-serial',"file:$vm\logs\m2a-boot-$stamp.log",'-monitor','none','-parallel','none',
        '-drive',"if=none,id=hd0,file=$vm\disk\root.qcow2,format=qcow2,cache=writeback",'-device','virtio-blk-pci,drive=hd0,bootindex=1',
        '-drive',"if=none,id=cd0,file=$vm\iso\seed.iso,format=raw,media=cdrom,readonly=on",'-device','virtio-blk-pci,drive=cd0,bootindex=2',
        '-netdev','user,id=n0,restrict=on,net=192.168.77.0/24,host=192.168.77.1,dhcpstart=192.168.77.15,hostfwd=tcp:127.0.0.1:2222-:22',
        '-device','virtio-net-pci,netdev=n0,romfile=','-device','virtio-rng-pci','-no-reboot')
    $proc = Start-Process $qemu -ArgumentList $argsVm -WorkingDirectory $vm -WindowStyle Hidden -PassThru
    $owned = $true
}
try {
    if ($owned) {
        $ready = $false
        for ($i = 0; $i -lt 90 -and !$proc.HasExited; $i++) {
            $listener = Get-Listener
            if ($listener -and (Match-Guest $listener)) {
                & $ssh @connection true
                if ($LASTEXITCODE -eq 0) { $ready = $true; break }
            }
            Start-Sleep -Seconds 2
        }
        if (!$ready) { throw 'Existing guest did not boot with its pinned SSH identity.' }
    }
    # File list and test entry point are fixed: never archive the M1 worktree.
    $files = @('agents/m2a/lib/m2a-common.sh','tests/m2a/esp_fixture.sh','tests/m2a/check_esp.sh','tests/m2a/wire_observer.py')
    if (!$TransportOnly) {
        $files += @('agents/m2a/lib/m2a-net.sh','agents/m2a/m2a-proto.sh','tests/m2a/run_m2a.py','tests/m2a/kernel_path.sh','tests/m2a/kernel_probe.py','tests/m2a/cases.py')
        $files += @('__init__','certs','clientops','driver','dut','lab','netlab','probe_relay','standin_upstream') | ForEach-Object { "tests/m2a/harness/$_.py" }
    }
    $script = [Text.StringBuilder]::new()
    [void]$script.AppendLine('exec 2>&1; set -eu; umask 077; export LC_ALL=C PYTHONDONTWRITEBYTECODE=1')
    [void]$script.AppendLine('cd "$(mktemp -d "$HOME/kanade-m2a-XXXXXXXX")"; uname -srm; python3 --version; ip -V; openssl version')
    foreach ($f in $files) {
        $src = "$root\Kanade\$f"
        Assert-DPath $src
        $bytes = [IO.File]::ReadAllBytes($src)
        $sha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
        [void]$script.AppendLine("mkdir -p `$(dirname '$f'); base64 -d > '$f' <<'M2A_FILE'")
        [void]$script.AppendLine([Convert]::ToBase64String($bytes,[Base64FormattingOptions]::InsertLineBreaks).Replace("`r",''))
        [void]$script.AppendLine('M2A_FILE')
        [void]$script.AppendLine("echo '$sha  $f' | sha256sum -c -; echo 'source $sha $f'")
    }
    # New PID, mount and network namespaces. There is no route to the guest NIC.
    $isolation = @'
exec sudo -n timeout -k 5 240 unshare -mnpf --mount-proc --propagation private bash -ec '
mount -t tmpfs tmpfs /run
mount -t tmpfs -o mode=1777 tmpfs /tmp
export TMPDIR=/tmp
ip link set lo up
export PYTHONDONTWRITEBYTECODE=1
sh tests/m2a/check_esp.sh
__MAPPING_CHECK__'
'@
    $check = if ($TransportOnly) { 'echo M2A_TRANSPORT_PASS' } elseif ($KernelOnly) { "sh tests/m2a/kernel_path.sh`necho M2A_KERNEL_PASS" } else { "python3 -B tests/m2a/run_m2a.py`necho M2A_ISOLATED_PASS" }
    $verdict = if ($TransportOnly) { 'M2A_TRANSPORT_PASS' } elseif ($KernelOnly) { 'M2A_KERNEL_PASS' } else { 'M2A_ISOLATED_PASS' }
    [void]$script.AppendLine($isolation.Replace('__MAPPING_CHECK__',$check))
    # Only ASCII shell + Base64 goes over stdin. The SSH implementation uses the
    # existing VM credential; this script does not open or copy identity files.
    $script.ToString().Replace("`r",'') | & $ssh @connection "tr -d '\r' | bash -e" | Tee-Object -FilePath $log
    if ($LASTEXITCODE -ne 0 -or !(Select-String -Quiet -SimpleMatch $verdict -LiteralPath $log)) { throw "Isolated run failed: $log" }
    Write-Host "Evidence: $log"
} finally {
    if ($owned -and !$proc.HasExited -and (Get-Listener) -and (Match-Guest (Get-Listener))) {
        & $ssh @connection 'sudo -n systemctl poweroff' | Out-Null
        if (!$proc.WaitForExit(120000)) { Write-Warning 'Guest shutdown did not finish; inspect the existing VM.' }
    }
}
