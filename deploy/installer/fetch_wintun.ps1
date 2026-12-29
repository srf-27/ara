# Download and verify official signed Wintun 0.14.1 DLL + license into -DestDir (`IMP-04`).
param(
    [Parameter(Mandatory = $true)]
    [string]$DestDir,
    [ValidateSet("amd64", "arm64", "x86")]
    [string]$Arch = "amd64"
)

$ErrorActionPreference = "Stop"

$WintunVersion = "0.14.1"
$WintunUrl = "https://www.wintun.net/builds/wintun-$WintunVersion.zip"
$ExpectedZipSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
$ExpectedDllSha256 = @{
    "amd64" = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
    "arm64" = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80"
    "x86"   = "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931"
}[$Arch]

$resolvedDest = (New-Item -ItemType Directory -Path $DestDir -Force).FullName
$tmp = Join-Path $env:TEMP ("ara-wintun-fetch-" + $PID + "-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
try {
    $zipPath = Join-Path $tmp "wintun-$WintunVersion.zip"
    Invoke-WebRequest -UseBasicParsing -Uri $WintunUrl -OutFile $zipPath
    $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($zipHash -ne $ExpectedZipSha256) {
        throw "Wintun archive SHA-256 mismatch: expected $ExpectedZipSha256, got $zipHash"
    }
    Expand-Archive -LiteralPath $zipPath -DestinationPath $tmp -Force
    $srcDll = Join-Path $tmp "wintun\bin\$Arch\wintun.dll"
    $srcLic = Join-Path $tmp "wintun\LICENSE.txt"
    if (-not (Test-Path -LiteralPath $srcDll -PathType Leaf)) {
        throw "Missing expected DLL in archive: $srcDll"
    }
    if (-not (Test-Path -LiteralPath $srcLic -PathType Leaf)) {
        throw "Missing expected license in archive: $srcLic"
    }
    $dllHash = (Get-FileHash -LiteralPath $srcDll -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($dllHash -ne $ExpectedDllSha256) {
        throw "wintun.dll ($Arch) SHA-256 mismatch: expected $ExpectedDllSha256, got $dllHash"
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $srcDll
    if ($sig.Status -ne "Valid" -or -not ($sig.SignerCertificate.Subject -like "*WireGuard LLC*")) {
        throw "wintun.dll Authenticode verification failed: status=$($sig.Status) subject=$($sig.SignerCertificate.Subject)"
    }
    Copy-Item -LiteralPath $srcDll -Destination (Join-Path $resolvedDest "wintun.dll") -Force
    Copy-Item -LiteralPath $srcLic -Destination (Join-Path $resolvedDest "LICENSE-WINTUN.txt") -Force
    Write-Output ("WINTUN_VERIFIED version={0} arch={1} sha256={2} dest={3}" -f $WintunVersion, $Arch, $dllHash, $resolvedDest)
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
