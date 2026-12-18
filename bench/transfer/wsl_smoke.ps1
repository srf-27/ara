#requires -Version 7.4
# Both test executables must come from the current checkout. Only public bootstrap records use stdio.
param([string]$WindowsTestBinary, [string]$LinuxTestBinary)
$ErrorActionPreference = 'Stop'
$base = (Resolve-Path "$PSScriptRoot/../..").Path
$raw = (New-Item -ItemType Directory -Path "$base/docs/benchmarks/raw" -Force).FullName
function Get-CargoTest([string]$dir, [string]$path, [string]$pattern) {
    $dir = (Resolve-Path -LiteralPath $dir).Path
    if ($path) {
        $file = Get-Item -LiteralPath $path
        if ($file.PSIsContainer -or $file.DirectoryName -ne $dir -or $file.Name -notmatch $pattern) {
            throw "Expected a quinn_file_smoke test executable under $dir"
        }
        return $file.FullName
    }
    $matches = @(Get-ChildItem -LiteralPath $dir -File | Where-Object Name -Match $pattern)
    if ($matches.Count -ne 1) { throw "Pass the exact test executable printed by cargo test --no-run for $dir" }
    return $matches[0].FullName
}
$exe = Get-CargoTest "$base/target/codex/debug/deps" $WindowsTestBinary '^quinn_file_smoke-[0-9a-f]+\.exe$'
$linux = Get-CargoTest "$base/target/codex/native-linux/debug/deps" $LinuxTestBinary '^quinn_file_smoke-[0-9a-f]+$'
$LinuxELF = wsl.exe -d Ubuntu -u nobody --exec /usr/bin/wslpath -a $linux
if ($LASTEXITCODE) { throw 'Cannot resolve Linux executable in WSL' }
$net = wsl.exe -d Ubuntu -u nobody --exec /usr/sbin/ip -4 -j route show default | ConvertFrom-Json
if ($LASTEXITCODE -or @($net).Count -ne 1 -or $net.dev -ne 'eth0') { throw 'Expected one WSL NAT gateway' }
$WindowsIP = $net.gateway
$link = wsl.exe -d Ubuntu -u nobody --exec /usr/sbin/ip -4 -j addr show dev eth0 | ConvertFrom-Json
if ($LASTEXITCODE -or @($link.addr_info).Count -ne 1) { throw 'Expected one WSL address' }
$GuestIP = $link.addr_info[0].local
$addr = @(Get-NetIPAddress -IPAddress $WindowsIP -AddressFamily IPv4)
$route = @(Find-NetRoute -RemoteIPAddress $GuestIP -LocalIPAddress $WindowsIP | Where-Object DestinationPrefix)
if ($addr.Count -ne 1 -or $addr[0].InterfaceAlias -notlike 'vEthernet (WSL*' -or
    $addr[0].AddressState -ne 'Preferred' -or $addr[0].PrefixLength -ne $link.addr_info[0].prefixlen -or
    $route.Count -ne 1 -or $route[0].InterfaceIndex -ne $addr[0].InterfaceIndex -or $route[0].NextHop -ne '0.0.0.0') {
    throw 'Expected a direct WSL private route'
}
$clock = [Diagnostics.Stopwatch]::StartNew()
$nonce = [Guid]::NewGuid().ToString('N')
$wire = [Text.UTF8Encoding]::new($false, $true)
$test = @('--ignored','--exact','quinn_file_vm','--nocapture','--test-threads=1')

function LeftMs {
    $left = 33000 - $clock.ElapsedMilliseconds
    if ($left -le 0) { throw 'deadline' }
    [int]$left
}
function StartPeer([bool]$guest) {
    $si = [Diagnostics.ProcessStartInfo]::new()
    $si.UseShellExecute = $false; $si.CreateNoWindow = $true
    $si.RedirectStandardInput = $true; $si.RedirectStandardOutput = $true; $si.RedirectStandardError = $true
    $si.StandardInputEncoding = $wire; $si.StandardOutputEncoding = $wire; $si.StandardErrorEncoding = $wire
    $si.Environment.Clear(); $si.Environment['SystemRoot'] = $env:SystemRoot
    $si.Environment['WINDIR'] = $env:SystemRoot; $si.Environment['PATH'] = "$env:SystemRoot\System32"
    if ($guest) {
        $si.FileName = "$env:SystemRoot\System32\wsl.exe"
        $av = @('-d','Ubuntu','-u','nobody','--exec','/usr/bin/timeout','-k','1s','32s',
            '/usr/bin/env','-i','PATH=/usr/bin:/bin',"ARA_VM_NONCE=$nonce",'ARA_VM_ROLE=receiver',
            "ARA_VM_WINDOWS_IP=$WindowsIP","ARA_VM_WSL_IP=$GuestIP",$LinuxELF) + $test
    } else {
        $si.FileName = $exe
        $si.Environment['ARA_VM_NONCE']=$nonce; $si.Environment['ARA_VM_ROLE']='sender'
        $si.Environment['ARA_VM_WINDOWS_IP']=$WindowsIP; $si.Environment['ARA_VM_WSL_IP']=$GuestIP
        $av=$test
    }
    foreach($item in $av) { $si.ArgumentList.Add($item) }
    $proc=[Diagnostics.Process]::Start($si)
    $proc.StandardInput.NewLine=[string][char]10; $proc.StandardInput.AutoFlush=$true
    return $proc
}
function ClosePeer($proc) {
    if (!$proc) {return}
    try { $proc.StandardInput.Close() } catch {}
    try {
        $ms=[int][Math]::Max(0L,34500L-$clock.ElapsedMilliseconds)
        if (!$proc.HasExited -and !$proc.WaitForExit($ms)) {
            $proc.Kill()
            $null=$proc.WaitForExit([int][Math]::Max(0L,34900L-$clock.ElapsedMilliseconds))
        }
    } finally { $proc.Dispose() }
}
function ReadLineBounded($proc) {
    $chars = [char[]]::new(4608)
    for ($i=0;$i -lt 4608;$i++) {
        $read=$proc.StandardOutput.ReadAsync($chars,$i,1)
        if (!$read.Wait((LeftMs)) -or $read.Result -ne 1) {throw 'pipe closed or late'}
        if ($chars[$i] -eq [char]10) {return [string]::new($chars,0,$i).TrimEnd([char]13)}
    }
    throw 'line too long'
}

function Relay($src,$dst,[string]$kind,[int[]]$limits) {
    $bound=$null
    for ($n=0;$n -lt 8;$n++) {
        $line=ReadLineBounded $src
        if ($line -cmatch '^(?:|running 1 test|test quinn_file_vm \.\.\. )$') {continue}
        if ($kind -eq 'server' -and !$bound -and $line -cmatch '^(?:test quinn_file_vm \.\.\. )?receiver local=([0-9.:]+) expected=([0-9.:]+)$') {
            $bound=$Matches[1]
            if ($Matches[2] -cne $clientAddr) {throw 'receiver expected wrong client'}
            continue
        }
        $parts=$line.Split(' ')
        if ($parts.Count -ne (3+$limits.Count) -or $parts[0] -cne 'ARA1' -or $parts[1] -cne $nonce -or $parts[2] -cne $kind) {throw 'unexpected record'}
        for ($i=0;$i -lt $limits.Count;$i++) {
            $v=$parts[$i+3]
            if ($v -cnotmatch '^[0-9a-f]+$' -or $v.Length%2) {throw 'non-hex field'}
            if ($limits[$i] -eq 1024) {
                if ($v.Length -lt 256 -or $v.Length -gt 2048) {throw 'public field size'}
            } elseif ($v.Length -ne (2*$limits[$i])) {throw 'fixed field size'}
        }
        if ($kind -ne 'snapshots') {
            $port=[Convert]::ToUInt16($parts[-1],16)
            if ($port -lt 1024) {throw 'non-ephemeral endpoint'}
            if ($kind -eq 'server' -and $bound -cne "$($GuestIP):$port") {throw 'receiver address mismatch'}
        }
        if ($src.HasExited -or $dst.HasExited) {throw 'early exit'}
        $write=$dst.StandardInput.WriteLineAsync($line)
        if (!$write.Wait((LeftMs))) {throw 'late relay'}
        "relayed=$kind public_chars=$($line.Length)" | Add-Content $log
        if ($kind -ne 'snapshots') {return $port}
        return
    }
    throw 'bootstrap preamble limit'
}

$log=Join-Path $raw ("file-retry-cross-"+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff')+'.log')
[IO.File]::Open($log,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write).Dispose()
$rx=$null; $tx=$null
try {
    $rx=StartPeer $true; $rxerr=$rx.StandardError.ReadToEndAsync()
    $tx=StartPeer $false; $txerr=$tx.StandardError.ReadToEndAsync()
    $clientAddr="$($WindowsIP):$(Relay $tx $rx 'client' @(32,1024,32,2))"
    $serverAddr="$($GuestIP):$(Relay $rx $tx 'server' @(32,1024,2))"
    Relay $tx $rx 'snapshots' @(1024,1024)
    $rx.StandardInput.Close(); $tx.StandardInput.Close()
    $txout=$tx.StandardOutput.ReadToEndAsync(); $rxout=$rx.StandardOutput.ReadToEndAsync()
    foreach ($p in @($tx,$rx)) {if (!$p.WaitForExit((LeftMs))) {throw 'peer deadline'}}
    foreach ($task in @($txout,$txerr,$rxout,$rxerr)) {
        if (!$task.Wait((LeftMs))) {throw 'pipe deadline'}
        $task.Result | Add-Content $log
    }
    if ($tx.ExitCode -or $rx.ExitCode -or $txout.Result -notmatch 'test result: ok. 1 passed' -or
        $rxout.Result -notmatch 'test result: ok. 1 passed' -or
        !$txout.Result.Contains("sender local=$clientAddr expected=$serverAddr") -or
        !$txout.Result.Contains('verified durable prefix=1048576 transmitted missing=19 published=1048595') -or
        !$rxout.Result.Contains('receiver synced + reopened bytes=131072')) {
        throw "QUIC transfer failed. See $log"
    }
    "PASS $log"
} finally {
    ClosePeer $tx
    ClosePeer $rx
}
