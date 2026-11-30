# Intune remediation, detection script (run as SYSTEM, 64-bit): exits 1 when
# the certssh settings on this device differ from the settings below.
# ---- Settings: keep this block identical in detect.ps1 and remediate.ps1 ----
# The system configuration every user gets (see "System configuration" in
# the certssh README).
$CertsshConfig = @'
current: openbao.example.com
contexts:
  openbao.example.com:
    address: https://openbao.example.com
    login:
      human: {method: oidc, mount: entra}
agent:
  # Open the browser to log in when ssh needs a certificate, so nobody has
  # to run certssh login.
  login_on_demand: true
  # Keep the SSH key in the TPM, where it cannot be copied off the device
  # (tpm-preferred falls back to memory without a TPM 2.0; tpm refuses).
  key: tpm-preferred
'@
# The host CA, trusted for every user: the context name, host patterns and
# the key from `bao read -field=public_key ssh-host-signer/config/ca`.
# Leave $HostCAKey empty to skip.
$HostCAContext = 'openbao.example.com'
$HostCAPatterns = '*'
$HostCAKey = ''
# Git for Windows' own ssh cannot reach the agent's named pipe.
$SystemSsh = 'C:\Windows\System32\OpenSSH\ssh.exe'
# ---- End of settings ----

$DataDir = Join-Path $env:ProgramData 'certssh'
$ConfigPath = Join-Path $DataDir 'config.yaml'
$SshDir = Join-Path $env:ProgramData 'ssh'
$KnownHostsPath = Join-Path $SshDir 'ssh_known_hosts'
$HostCALine = ''
if ($HostCAKey) { $HostCALine = "@cert-authority $HostCAPatterns $HostCAKey certssh:$HostCAContext" }
$Utf8 = New-Object System.Text.UTF8Encoding($false)
function Get-Normalized([string]$Text) { ($Text -replace "`r`n", "`n").TrimEnd("`n") + "`n" }

$drift = @()
if (-not (Test-Path $ConfigPath) -or (Get-Normalized ([IO.File]::ReadAllText($ConfigPath))) -ne (Get-Normalized $CertsshConfig)) {
    $drift += 'config.yaml'
}
if ($HostCALine) {
    $present = (Test-Path $KnownHostsPath) -and ([IO.File]::ReadAllLines($KnownHostsPath) -contains $HostCALine)
    if (-not $present) { $drift += 'ssh_known_hosts' }
}
if ([Environment]::GetEnvironmentVariable('GIT_SSH', 'Machine') -ne $SystemSsh) {
    $drift += 'GIT_SSH'
}
if ($drift.Count -gt 0) {
    Write-Output "certssh settings differ: $($drift -join ', ')"
    exit 1
}
Write-Output 'certssh settings are current'
exit 0
