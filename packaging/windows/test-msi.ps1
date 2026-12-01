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

# Each user's agent sets SSH_AUTH_SOCK for that user; a machine-wide value
# would expand %USERNAME% as SYSTEM.
$envKey = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
if ($null -ne $envKey.GetValue('SSH_AUTH_SOCK')) { throw 'the MSI set a machine-wide SSH_AUTH_SOCK' }
$systemSsh = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
if ($envKey.GetValue('GIT_SSH') -ne $systemSsh) { throw "GIT_SSH is '$($envKey.GetValue('GIT_SSH'))', want $systemSsh" }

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

# The ADMX templates' settings, as Intune or Group Policy write them, make a
# managed context that takes precedence over the system file.
$policy = 'HKLM:\Software\Policies\VEXXHOST\certssh'
New-Item -Force $policy | Out-Null
New-ItemProperty -Path $policy -Name Address -Value 'https://policy.example.com' | Out-Null
New-ItemProperty -Path $policy -Name Mount -Value 'entra' | Out-Null
New-ItemProperty -Path $policy -Name LoginOnDemand -PropertyType DWord -Value 1 | Out-Null
$status = & $cli status 2>&1 | Out-String
if ($status -notmatch 'policy\.example\.com \(current\) \(managed by HKLM\\Software\\Policies\\VEXXHOST\\certssh\)') {
    throw "certssh did not use the policy: $status"
}
Remove-Item -Recurse $policy

Start-Sleep -Seconds 2
if (-not (Select-String -Path (Join-Path $data 'launcher.log') -Pattern 'launcher started' -Quiet)) { throw 'the launcher did not log its start' }

Invoke-Msiexec @('/x', $msiPath)
if (Get-Service certssh -ErrorAction SilentlyContinue) { throw 'the service is still installed after uninstalling' }
if ($null -ne [Environment]::GetEnvironmentVariable('GIT_SSH', 'Machine')) { throw 'GIT_SSH is still set after uninstalling' }
Write-Host 'MSI install, configuration and uninstall checks passed'
