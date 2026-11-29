# Installs the MSI, checks what it set up, and uninstalls it. Needs an
# elevated shell (GitHub's Windows runners are).
param([Parameter(Mandatory)][string]$Msi)
$ErrorActionPreference = 'Stop'
$msiPath = (Resolve-Path $Msi).Path
$log = Join-Path $env:RUNNER_TEMP 'msi.log'

function Invoke-Msiexec([string[]]$Arguments) {
    $p = Start-Process msiexec.exe -ArgumentList ($Arguments + @('/qn', '/l*v', $log)) -Wait -PassThru
    if ($p.ExitCode -ne 0) {
        Get-Content $log -Tail 60
        throw "msiexec $($Arguments -join ' ') failed with exit code $($p.ExitCode)"
    }
}

Invoke-Msiexec @('/i', $msiPath)

$svc = Get-CimInstance Win32_Service -Filter "Name='certssh'"
if (-not $svc) { throw 'the certssh service is not installed' }
if ($svc.State -ne 'Running' -or $svc.StartMode -ne 'Auto' -or $svc.StartName -ne 'LocalSystem') {
    throw "service state $($svc.State), start mode $($svc.StartMode), account $($svc.StartName)"
}
if ($svc.PathName -notlike '*\certssh\certsshw.exe" service run') { throw "service command line: $($svc.PathName)" }

$envKey = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
$sock = $envKey.GetValue('SSH_AUTH_SOCK', $null, 'DoNotExpandEnvironmentNames')
if ($envKey.GetValueKind('SSH_AUTH_SOCK') -ne 'ExpandString' -or $sock -ne '\\.\pipe\certssh-%USERNAME%') {
    throw "SSH_AUTH_SOCK is $($envKey.GetValueKind('SSH_AUTH_SOCK')) '$sock'"
}

$data = Join-Path $env:ProgramData 'certssh'
$acl = Get-Acl $data
foreach ($rule in $acl.Access) {
    $who = $rule.IdentityReference.Value
    $writes = [int]$rule.FileSystemRights -band [int]([System.Security.AccessControl.FileSystemRights]'Write, Delete, ChangePermissions, TakeOwnership')
    if ($writes -and $who -notmatch 'SYSTEM|Administrators') { throw "$who can change $data ($($rule.FileSystemRights))" }
}

# certssh trusts a system configuration in the folder the MSI created.
$cli = Join-Path $env:ProgramFiles 'certssh\certssh.exe'
Set-Content -Path (Join-Path $data 'config.yaml') -Value "current: corp`ncontexts:`n  corp: {address: 'https://openbao.example.com'}"
$contexts = & $cli contexts 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or $contexts -notmatch 'corp') { throw "certssh did not load the system configuration: $contexts" }
Remove-Item (Join-Path $data 'config.yaml')

Start-Sleep -Seconds 2
if (-not (Select-String -Path (Join-Path $data 'launcher.log') -Pattern 'launcher started' -Quiet)) { throw 'the launcher did not log its start' }

Invoke-Msiexec @('/x', $msiPath)
if (Get-Service certssh -ErrorAction SilentlyContinue) { throw 'the service is still installed after uninstalling' }
if ($null -ne (Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').GetValue('SSH_AUTH_SOCK')) {
    throw 'SSH_AUTH_SOCK is still set after uninstalling'
}
Write-Host 'MSI install, configuration and uninstall checks passed'
