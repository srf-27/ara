# PowerShell 7.4+, Windows. Run from the worktree to measure the release test.
param([ValidateRange(10,1800)][int]$Seconds = 1800)
$ErrorActionPreference = 'Stop'
$env:CARGO_TARGET_DIR = 'target/codex'
$raw = New-Item -ItemType Directory -Path docs/benchmarks/raw -Force
$prefix = Join-Path $raw.FullName "s22-proxy-$Seconds-$([DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff'))"
cargo +1.95.0 test --locked --release -p ara-proxy --test s2_2 --no-run --message-format=json > "$prefix.build.log" 2> "$prefix.build.err"
if ($LASTEXITCODE) { throw "Build failed. See $prefix.build.log and $prefix.build.err" }
$exe = Get-Content "$prefix.build.log" | ConvertFrom-Json | Where-Object { $_.target.name -eq 's2_2' -and $_.executable } | Select-Object -ExpandProperty executable
if (@($exe).Count -ne 1 -or !(Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Missing s2_2 binary' }
$cpu = Get-CimInstance Win32_Processor -Property Name,NumberOfLogicalProcessors
"utc=$([DateTimeOffset]::UtcNow.ToString('o')) cpu=$($cpu.Name) threads=$($cpu.NumberOfLogicalProcessors) os=$([Environment]::OSVersion) exe_sha256=$((Get-FileHash $exe).Hash)" |
    Set-Content "$prefix.log"
$timer = [Diagnostics.Stopwatch]::StartNew()
$jobs = @()
try {
    foreach ($flows in 1,16,128,512,1024) {
        $log = "$prefix-$flows"
        $p = Start-Process $exe -ArgumentList '--ignored --exact shards::soak --nocapture' -PassThru -WindowStyle Hidden -RedirectStandardOutput "$log.log" -RedirectStandardError "$log.err" -Environment @{ ARA_FLOWS = "$flows"; ARA_SECONDS = "$Seconds" }
        "flows=$flows pid=$($p.Id) start_utc=$($p.StartTime.ToUniversalTime().ToString('o'))" | Add-Content "$prefix.log"
        $jobs += [pscustomobject]@{ Flows=$flows; Process=$p; Done=$false; Log=$log }
    }
    $failed = $false
    while ($jobs.Done -contains $false) {
        $load = (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -Property PercentProcessorTime).PercentProcessorTime
        foreach ($job in $jobs) {
            if ($job.Done) { continue }
            $p = $job.Process
            $p.Refresh()
            if ($p.HasExited) {
                $p.WaitForExit()
                $job.Done = $true
                $ok = ($p.ExitCode -eq 0) -and (Select-String -Path "$($job.Log).log" -Quiet -SimpleMatch 'test result: ok. 1 passed')
                "flows=$($job.Flows) exit=$($p.ExitCode) verified=$ok end_utc=$($p.ExitTime.ToUniversalTime().ToString('o'))" | Add-Content "$prefix.log"
                if (!$ok) { $failed = $true }
                continue
            }
            try {
                [pscustomobject]@{
                    ElapsedMs=$timer.ElapsedMilliseconds; Flows=$job.Flows; PID=$p.Id
                    HostCpuPct=$load; ProcessCpuMs=$p.TotalProcessorTime.TotalMilliseconds
                    RssBytes=$p.WorkingSet64; PrivateBytes=$p.PrivateMemorySize64; Handles=$p.HandleCount
                } | Export-Csv "$prefix.csv" -Append -NoTypeInformation
            } catch { if (!$p.HasExited) { throw } }
        }
        if ($timer.Elapsed.TotalSeconds -gt $Seconds + 60) { throw 'Timed out waiting for test exit' }
        if ($jobs.Done -contains $false) { Start-Sleep -Seconds 2 }
    }
    if ($failed) { throw 'A soak failed: check logs' }
    'complete' | Add-Content "$prefix.log"
} finally {
    foreach ($job in $jobs) {
        if (!$job.Process.HasExited) { $job.Process.Kill(); $job.Process.WaitForExit() }
        $job.Process.Dispose()
    }
}
