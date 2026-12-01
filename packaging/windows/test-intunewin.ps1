# Checks that a .intunewin carries the MSI's detection information, which
# Intune reads to fill in the install commands and the detection rule.
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path $Path).Path)
try {
    $entry = $zip.Entries | Where-Object FullName -eq 'IntuneWinPackage/Metadata/Detection.xml'
    if (-not $entry) { throw "$Path has no Detection.xml" }
    $reader = New-Object IO.StreamReader($entry.Open())
    [xml]$detection = $reader.ReadToEnd()
    $reader.Close()
} finally { $zip.Dispose() }
$msi = $detection.ApplicationInfo.MsiInfo
if (-not $msi -or $msi.MsiProductCode -notmatch '^\{[0-9A-F-]{36}\}$' -or -not $msi.MsiProductVersion) {
    throw "$Path has no MSI product code and version in its Detection.xml"
}
Write-Host "$Path wraps $($detection.ApplicationInfo.SetupFile), product $($msi.MsiProductCode) version $($msi.MsiProductVersion)"
