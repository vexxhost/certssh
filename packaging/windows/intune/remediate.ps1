# Intune remediation, remediation script (run as SYSTEM, 64-bit): writes the
# certssh system configuration and host CA and points Git at Windows OpenSSH.
$ErrorActionPreference = 'Stop'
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

# certssh only trusts files that SYSTEM and Administrators alone can change.
# The MSI creates %ProgramData%\certssh this way; do the same here in case
# this runs first, and for %ProgramData%\ssh if OpenSSH has not created it.
function Initialize-AdminOnlyFolder([string]$Path) {
    if (-not (Test-Path $Path)) {
        New-Item -ItemType Directory -Path $Path | Out-Null
        & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
        & icacls.exe $Path /setowner '*S-1-5-32-544' | Out-Null
    }
}

Initialize-AdminOnlyFolder $DataDir
[IO.File]::WriteAllText($ConfigPath, (Get-Normalized $CertsshConfig), $Utf8)

if ($HostCALine) {
    Initialize-AdminOnlyFolder $SshDir
    $pattern = '^@cert-authority .* certssh:' + [regex]::Escape($HostCAContext) + '$'
    $lines = @()
    if (Test-Path $KnownHostsPath) {
        $lines = @([IO.File]::ReadAllLines($KnownHostsPath) | Where-Object { $_ -notmatch $pattern })
    }
    $lines += $HostCALine
    [IO.File]::WriteAllText($KnownHostsPath, (($lines -join "`n") + "`n"), $Utf8)
}

[Environment]::SetEnvironmentVariable('GIT_SSH', $SystemSsh, 'Machine')
$git = Get-Command git.exe -ErrorAction SilentlyContinue
if ($git) { & $git.Source config --system core.sshCommand ($SystemSsh -replace '\\', '/') }

Write-Output 'certssh settings applied'
