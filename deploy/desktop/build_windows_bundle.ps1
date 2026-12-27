# Build and verify an isolated portable Windows x86_64 release ZIP bundle for Ara's 5 binaries.
# Produces no MSI/NSIS installer (those remain NOT_EVALUATED when WiX/NSIS/ISCC are absent).
# Never modifies host Registry, Services, or Program Files; extracts to temp dir and verifies SHA-256.
# Pass -VerifyHarness only for test-harness builds (`--features ara-desktop/test-harness`) to also run
# `ara-desktop.exe --offscreen-smoke` and `--verify-daemon-launch`.
param(
    [Parameter(Mandatory = $true)]
    [string]$ReleaseDir,
    [Parameter(Mandatory = $true)]
    [string]$OutZip,
    [string]$Version = "0.2.7-rc.1",
    [switch]$VerifyHarness,
    [switch]$ClientOnly
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($ReleaseDir) -or [string]::IsNullOrWhiteSpace($OutZip)) {
    Write-Error "ReleaseDir and OutZip must be non-empty"
    exit 2
}
if ($OutZip.StartsWith("-")) {
    Write-Error "OutZip must not start with '-': $OutZip"
    exit 2
}
if ($Version -notmatch '^[0-9][A-Za-z0-9.+~-]*$') {
    Write-Error "Invalid version string: $Version"
    exit 2
}

$resolvedRelease = (Resolve-Path -LiteralPath $ReleaseDir).Path
if ($ClientOnly) {
    $bins = @(
        "ara-client.exe",
        "ara-desktop.exe"
    )
} else {
    $bins = @(
        "ara-client.exe",
        "ara-desktop.exe",
        "ara-control.exe",
        "ara-relayd.exe",
        "ara-tcp-bridge.exe"
    )
}

foreach ($bin in $bins) {
    $full = Join-Path $resolvedRelease $bin
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "Missing release binary: $full"
    }
    $item = Get-Item -LiteralPath $full -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Symlink/reparse-point release binary rejected: $full"
    }
}

$work = Join-Path $env:TEMP ("ara-win-bundle-" + [guid]::NewGuid().ToString("N"))
$stage = Join-Path $work "pkg"
$bundleRoot = Join-Path $stage "ara-suite-$Version"
$binDir = Join-Path $bundleRoot "bin"
$extract = Join-Path $work "extract"
$desktopState = Join-Path $work "desktop-state"

try {
    New-Item -ItemType Directory -Path $binDir, $extract, $desktopState -Force | Out-Null

    $sumLines = New-Object System.Collections.Generic.List[string]
    $srcHashes = @{}
    foreach ($bin in $bins) {
        $src = Join-Path $resolvedRelease $bin
        $dst = Join-Path $binDir $bin
        $srcHash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant()
        Copy-Item -LiteralPath $src -Destination $dst -Force
        $dstHash = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($dstHash -ne $srcHash) {
            throw "SHA-256 mismatch while staging $bin"
        }
        $srcHashes[$bin] = $srcHash
        $sumLines.Add("$srcHash  bin/$bin")
    }
    [System.IO.File]::WriteAllLines((Join-Path $bundleRoot "SHA256SUMS.txt"), $sumLines, [System.Text.UTF8Encoding]::new($false))

    $readme = @"
Ara Suite $Version (Windows x86_64 portable release bundle)
Binaries are placed under bin\.
This bundle contains no pre-seeded keys, credentials, or active daemon state.
"@
    [System.IO.File]::WriteAllText((Join-Path $bundleRoot "README.txt"), $readme, [System.Text.UTF8Encoding]::new($false))

    $outParent = Split-Path -Parent $OutZip
    if (-not [string]::IsNullOrWhiteSpace($outParent) -and -not (Test-Path -LiteralPath $outParent)) {
        New-Item -ItemType Directory -Path $outParent -Force | Out-Null
    }
    if (Test-Path -LiteralPath $OutZip) {
        Remove-Item -LiteralPath $OutZip -Force
    }
    Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $OutZip -CompressionLevel Optimal

    Expand-Archive -LiteralPath $OutZip -DestinationPath $extract -Force
    $extRoot = Join-Path $extract "ara-suite-$Version"
    $extSumsPath = Join-Path $extRoot "SHA256SUMS.txt"
    $extSums = @{}
    foreach ($line in Get-Content -LiteralPath $extSumsPath) {
        if ($line -match '^([0-9a-f]{64})  bin/(.+)$') {
            $extSums[$Matches[2]] = $Matches[1]
        } else {
            throw "Malformed SHA256SUMS line: $line"
        }
    }
    if ($extSums.Count -ne $bins.Count) {
        throw "Unexpected SHA256SUMS entry count: $($extSums.Count)"
    }
    foreach ($bin in $bins) {
        $extBin = Join-Path (Join-Path $extRoot "bin") $bin
        if (-not (Test-Path -LiteralPath $extBin -PathType Leaf)) {
            throw "Extracted binary missing: $extBin"
        }
        $extHash = (Get-FileHash -LiteralPath $extBin -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($extHash -ne $extSums[$bin] -or $extHash -ne $srcHashes[$bin]) {
            throw "SHA-256 mismatch after extraction for $bin"
        }
    }

    if ($VerifyHarness) {
        $extDesktop = Join-Path (Join-Path $extRoot "bin") "ara-desktop.exe"
        $smokeOut = (& $extDesktop --offscreen-smoke | Select-Object -Last 1)
        if ($LASTEXITCODE -ne 0) {
            throw "Extracted ara-desktop.exe --offscreen-smoke failed rc=$LASTEXITCODE"
        }
        Write-Output "WIN_BUNDLE_SMOKE=$smokeOut"
        $smokeObj = $smokeOut | ConvertFrom-Json
        if ($smokeObj.status -ne "OK" -or $smokeObj.frames_rendered -le 0 -or $smokeObj.idle_zero_damage_checks -le 0) {
            throw "offscreen smoke check invalid: $smokeOut"
        }

        $launchOut = (& $extDesktop --verify-daemon-launch --state-dir $desktopState | Select-Object -Last 1)
        if ($LASTEXITCODE -ne 0) {
            throw "Extracted ara-desktop.exe --verify-daemon-launch failed rc=$LASTEXITCODE"
        }
        Write-Output "WIN_BUNDLE_LAUNCH=$launchOut"
        $launchObj = $launchOut | ConvertFrom-Json
        if ($launchObj.status -ne "OK" -or $launchObj.policy_revision -ne 1) {
            throw "daemon launch check failed: $launchOut"
        }
        $exitDeadline = (Get-Date).AddSeconds(3)
        while ($null -ne (Get-Process -Id ([int]$launchObj.daemon_pid) -ErrorAction SilentlyContinue)) {
            if ((Get-Date) -ge $exitDeadline) {
                throw "daemon PID $($launchObj.daemon_pid) still running after --verify-daemon-launch"
            }
            Start-Sleep -Milliseconds 50
        }
    }

    $zipItem = Get-Item -LiteralPath $OutZip
    $zipHash = (Get-FileHash -LiteralPath $zipItem.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Output ("WIN_BUNDLE_VERIFIED path={0} bytes={1} sha256={2}" -f $zipItem.FullName, $zipItem.Length, $zipHash)
}
finally {
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
