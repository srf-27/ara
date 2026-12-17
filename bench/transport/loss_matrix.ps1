#requires -Version 7.0
# Run from the repo root. One process per row keeps CPU and peak working set attributable.
[CmdletBinding(DefaultParameterSetName='Screen')]
param(
    [Parameter(ParameterSetName='Screen')][switch]$Matrix,
    [Parameter(ParameterSetName='Screen')][ValidateRange(1,60)][int]$Seconds=1,
    [Parameter(ParameterSetName='ConfirmLoss',Mandatory)][switch]$ConfirmLoss
)
$ErrorActionPreference = 'Stop'
$log = 'docs/benchmarks/raw/s2-2-loss.log'
New-Item -ItemType Directory -Path (Split-Path $log) -Force | Out-Null
$env:CARGO_TARGET_DIR = 'target/codex'
if ($ConfirmLoss) {
    $cold, $warm, $seeds, $losses = 10, 15, (36053030,36053031), (15,25)
} else {
    $cold, $warm, $seeds = $Seconds, $Seconds, 36053030
    $losses = if ($Matrix) { 0,5,15,25 } else { 0 }
}
"$(Get-Date -Format o) loss_matrix.ps1 Matrix=$Matrix ConfirmLoss=$ConfirmLoss cold_s=$cold warm_s=$warm LAB_ONLY" >> $log
"cargo +1.95.0 test --locked --release -p ara-transport --test s2_2_loss --no-run" >> $log
cargo +1.95.0 test --locked --release -p ara-transport --test s2_2_loss --no-run *>> $log
if ($LASTEXITCODE) { throw "build failed; see $log" }
$last = Get-Content $log -Tail 1
if ($last -notmatch 'Executable .+\((.+[\\/]s2_2_loss-[a-f0-9]+\.exe)\)$') { throw 'test binary missing' }
$exe = (Resolve-Path -LiteralPath $Matches[1]).Path
if ((Split-Path $exe) -ne (Resolve-Path "$env:CARGO_TARGET_DIR/release/deps").Path) { throw 'unexpected target' }
function HostCpu {
    try { (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime }
    catch { 'UNAVAILABLE' }
}
function RunCase($case) {
    $info = [Diagnostics.ProcessStartInfo]::new($exe, 'loss_case --exact --ignored --nocapture')
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.Environment['ARA_LOSS_CASE'] = $case
    $cpu = HostCpu
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $proc = [Diagnostics.Process]::Start($info)
    $stdout = $proc.StandardOutput.ReadToEndAsync()
    $stderr = $proc.StandardError.ReadToEndAsync()
    $peak = 0L
    try {
        while (!$proc.WaitForExit(100)) {
            $elapsed = $timer.Elapsed.TotalSeconds
            if ($elapsed -gt ($cold+$warm+15) -or
                ($elapsed -gt 1 -and $proc.TotalProcessorTime.TotalSeconds -gt $elapsed*1.25)) {
                "ABORT $case exceeded test runtime or CPU bound" >> $log
                $proc.Kill()
                $proc.WaitForExit()
                break
            }
            $proc.Refresh()
            try { $peak = [Math]::Max($peak, $proc.PeakWorkingSet64) }
            catch { if (!$proc.HasExited) { throw } }
        }
        $timer.Stop()
        $out = $stdout.GetAwaiter().GetResult()
        $out >> $log
        $stderr.GetAwaiter().GetResult() >> $log
        $cores = [Math]::Round($proc.TotalProcessorTime.TotalSeconds/$timer.Elapsed.TotalSeconds, 4)
        "$(Get-Date -Format o) process=$case cpu_cores=$cores peak_working_set_B=$peak host_cpu_before_pct=$cpu host_cpu_after_pct=$(HostCpu) exit=$($proc.ExitCode)" >> $log
        if ($proc.ExitCode -or !$peak -or $out -notmatch 'phase=warm .*?elapsed_ns=(\d+) verified_bytes=(\d+)') {
            "invalid=$case" >> $log
            return $null
        }
        ([decimal]$Matches[2] * 8000 / [decimal]$Matches[1])
    }
    finally {
        if (!$proc.HasExited) { $proc.Kill() }
        $proc.Dispose()
    }
}
$failed = $false
foreach ($seed in $seeds) {
    foreach ($pct in $losses) {
        $groups = if ($pct -and !$ConfirmLoss) { 1,4 } else { 1 }
        foreach ($group in $groups) {
            $profile = "${pct}:${group}:${cold}:${warm}:$seed"
            $raw = RunCase "raw:$profile"
            foreach ($mode in 'cubic','bbr') {
                $value = RunCase "${mode}:$profile"
                $floor = switch ($pct) { 15 {40} 25 {20} default {0} }
                $screen = if ($null -eq $raw -or $null -eq $value) { 'INVALID' }
                          elseif (!$floor) { 'BASELINE' }
                          elseif ($value -ge $floor -and $value -gt $raw) { 'FLOOR_ONLY' }
                          else { 'FAIL' }
                if ($screen -in 'FAIL','INVALID') { $failed = $true }
                "screen=$screen native=BLOCKED seed=$seed loss_pct=$pct group=$group raw=$raw $mode=$value floor_mbps=$floor" >> $log
            }
        }
    }
}
if ($failed) { throw "Weak-network screen failed; see $log" }
