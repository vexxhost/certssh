# Builds the certssh MSI with WiX v5 (dotnet tool install --global wix
# --version 5.0.2; wix extension add --global WixToolset.Util.wixext/5.0.2).
param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$BinDir,
    [Parameter(Mandatory)][ValidateSet('x64', 'arm64')][string]$Arch,
    [Parameter(Mandatory)][string]$Out
)
$ErrorActionPreference = 'Stop'
# MSI versions are numeric: v1.2.3-rc.1 becomes 1.2.3.
$msiVersion = ($Version.TrimStart('v') -split '[-+]')[0]
$wxs = Join-Path $PSScriptRoot 'certssh.wxs'
wix build $wxs -arch $Arch -ext WixToolset.Util.wixext `
    -d "Version=$msiVersion" -d "BinDir=$((Resolve-Path $BinDir).Path)" -o $Out
if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }
