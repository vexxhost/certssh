# Wraps an MSI as a .intunewin with Microsoft's Win32 Content Prep Tool, for
# uploading to Intune as a Win32 app. Wrap the signed MSI: the .intunewin
# encrypts its contents, so nothing can be signed afterwards.
param(
    [Parameter(Mandatory)][string]$Msi,
    [Parameter(Mandatory)][string]$OutDir
)
$ErrorActionPreference = 'Stop'
$version = '1.8.7'
$sha256 = 'c1ba45b5cb939e84af064bb7ff4b38fb3dfe33c8dc1078fd9b157672eae671f6'

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$tool = Join-Path $temp "IntuneWinAppUtil-$version.exe"
if (-not (Test-Path $tool)) {
    Invoke-WebRequest -UseBasicParsing -OutFile $tool `
        "https://raw.githubusercontent.com/microsoft/Microsoft-Win32-Content-Prep-Tool/v$version/IntuneWinAppUtil.exe"
}
if ((Get-FileHash -Algorithm SHA256 $tool).Hash -ne $sha256) {
    Remove-Item $tool
    throw "IntuneWinAppUtil.exe $version does not match its pinned checksum"
}

# The tool packs the whole setup folder, so give each MSI a folder of its own.
$msiFile = Get-Item $Msi
$setup = Join-Path $temp ('intunewin-' + $msiFile.BaseName)
Remove-Item -Recurse -Force $setup -ErrorAction SilentlyContinue
New-Item -ItemType Directory $setup | Out-Null
Copy-Item $msiFile.FullName $setup
New-Item -ItemType Directory -Force $OutDir | Out-Null
& $tool -c $setup -s $msiFile.Name -o (Resolve-Path $OutDir).Path -q | Out-Host
if ($LASTEXITCODE -ne 0) { throw "IntuneWinAppUtil failed with exit code $LASTEXITCODE" }
$out = Join-Path $OutDir ($msiFile.BaseName + '.intunewin')
if (-not (Test-Path $out)) { throw "$out was not created" }
Remove-Item -Recurse -Force $setup
Get-Item $out
