# Build the Windows x86_64 Inno Setup installer (`ara-v<Version>-windows-x86_64-setup.exe`).
param(
    [Parameter(Mandatory = $true)]
    [string]$ReleaseDir,
    [Parameter(Mandatory = $true)]
    [string]$OutDir,
    [string]$Version = "0.2.7-rc.1"
)

$ErrorActionPreference = "Stop"

if ($Version -notmatch '^[0-9][A-Za-z0-9.+~-]*$') {
    throw "Invalid version string: $Version"
}

$resolvedRelease = (Resolve-Path -LiteralPath $ReleaseDir).Path
foreach ($bin in @("ara-desktop.exe", "ara-client.exe")) {
    $full = Join-Path $resolvedRelease $bin
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "Missing release binary: $full"
    }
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
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe"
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
$hash = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToLowerInvariant()
$bytes = (Get-Item -LiteralPath $setupExe).Length
Write-Output ("WIN_INSTALLER_BUILT path={0} bytes={1} sha256={2}" -f $setupExe, $bytes, $hash)
