# Build the Windows x86_64 Inno Setup installer (`ara-v<Version>-windows-x86_64-setup.exe`).
param(
    [Parameter(Mandatory = $true)]
    [string]$ReleaseDir,
    [Parameter(Mandatory = $true)]
    [string]$OutDir,
    [string]$Version = "0.2.12",
    [switch]$FetchWintun,
    [string]$SignPfxPath = "",
    [string]$SignPasswordEnv = "ARA_WIN_SIGN_PFX_PASSWORD",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"

if ($Version -notmatch '^[0-9][A-Za-z0-9.+~-]*$') {
    throw "Invalid version string: $Version"
}

$ExpectedWintunAmd64Sha256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

$resolvedRelease = (Resolve-Path -LiteralPath $ReleaseDir).Path
foreach ($bin in @("ara-desktop.exe", "ara-client.exe")) {
    $full = Join-Path $resolvedRelease $bin
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "Missing release binary: $full"
    }
}

$wintunDll = Join-Path $resolvedRelease "wintun.dll"
$wintunLic = Join-Path $resolvedRelease "LICENSE-WINTUN.txt"
if ($FetchWintun -and ((-not (Test-Path -LiteralPath $wintunDll -PathType Leaf)) -or (-not (Test-Path -LiteralPath $wintunLic -PathType Leaf)))) {
    $fetchScript = Join-Path $PSScriptRoot "fetch_wintun.ps1"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $fetchScript -DestDir $resolvedRelease -Arch amd64
    if ($LASTEXITCODE -ne 0) {
        throw "fetch_wintun.ps1 failed with exit code $LASTEXITCODE"
    }
}
if (-not (Test-Path -LiteralPath $wintunDll -PathType Leaf)) {
    throw "Missing wintun.dll in $resolvedRelease (pass -FetchWintun or run deploy/installer/fetch_wintun.ps1)"
}
if (-not (Test-Path -LiteralPath $wintunLic -PathType Leaf)) {
    throw "Missing LICENSE-WINTUN.txt in $resolvedRelease"
}
$wintunHash = (Get-FileHash -LiteralPath $wintunDll -Algorithm SHA256).Hash.ToLowerInvariant()
if ($wintunHash -ne $ExpectedWintunAmd64Sha256) {
    throw "wintun.dll SHA-256 mismatch: expected $ExpectedWintunAmd64Sha256, got $wintunHash"
}
$wintunSig = Get-AuthenticodeSignature -LiteralPath $wintunDll
if ($wintunSig.Status -ne "Valid" -or -not ($wintunSig.SignerCertificate.Subject -like "*WireGuard LLC*")) {
    throw "wintun.dll Authenticode verification failed: status=$($wintunSig.Status)"
}

function Invoke-SignAndVerify {
    param([string]$TargetPath)
    $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue
    if (-not $signtool) {
        $kitsRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
        if (Test-Path -LiteralPath $kitsRoot) {
            $signtool = Get-ChildItem -LiteralPath $kitsRoot -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -like "*\x64\signtool.exe" } |
                Sort-Object FullName -Descending |
                Select-Object -First 1 -ExpandProperty FullName
        }
    }
    if (-not $signtool) {
        throw "signtool.exe not found; required when -SignPfxPath is supplied"
    }
    $pfxPass = [Environment]::GetEnvironmentVariable($SignPasswordEnv)
    if ([string]::IsNullOrEmpty($pfxPass)) {
        throw "Environment variable $SignPasswordEnv is required when -SignPfxPath is supplied"
    }
    & $signtool sign /fd SHA256 /td SHA256 /tr $TimestampUrl /f $SignPfxPath /p $pfxPass $TargetPath
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed for $TargetPath (exit $LASTEXITCODE)"
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $TargetPath
    if ($sig.Status -ne "Valid") {
        throw "Authenticode signature verification failed for ${TargetPath}: $($sig.Status)"
    }
}

if (-not [string]::IsNullOrEmpty($SignPfxPath)) {
    Invoke-SignAndVerify (Join-Path $resolvedRelease "ara-desktop.exe")
    Invoke-SignAndVerify (Join-Path $resolvedRelease "ara-client.exe")
}

$resolvedOut = (New-Item -ItemType Directory -Path $OutDir -Force).FullName
$issPath = Join-Path $PSScriptRoot "ara.iss"
if (-not (Test-Path -LiteralPath $issPath -PathType Leaf)) {
    throw "Missing Inno Setup script: $issPath"
}

$iconPath = Join-Path $PSScriptRoot "ara.ico"
if (-not (Test-Path -LiteralPath $iconPath -PathType Leaf)) {
    throw "Missing installer icon: $iconPath"
}

$isccCandidates = @(
    (Get-Command iscc.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
    "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) }

$iscc = $isccCandidates | Select-Object -First 1
if (-not $iscc) {
    throw "Inno Setup 6 (ISCC.exe) not found. Install via 'choco install innosetup' or 'winget install JRSoftware.InnoSetup'."
}

& $iscc "/DMyAppVersion=$Version" "/DReleaseDir=$resolvedRelease" "/DOutDir=$resolvedOut" $issPath
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed with exit code $LASTEXITCODE"
}

$setupExe = Join-Path $resolvedOut "ara-v$Version-windows-x86_64-setup.exe"
if (-not (Test-Path -LiteralPath $setupExe -PathType Leaf)) {
    throw "Expected installer output not found: $setupExe"
}
if (-not [string]::IsNullOrEmpty($SignPfxPath)) {
    Invoke-SignAndVerify $setupExe
}
$hash = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToLowerInvariant()
$bytes = (Get-Item -LiteralPath $setupExe).Length
Write-Output ("WIN_INSTALLER_BUILT path={0} bytes={1} sha256={2}" -f $setupExe, $bytes, $hash)
