# Deploying certssh with Intune

This guide installs certssh on Windows 11 devices so that people sign in to
Windows and use plain `ssh`, Git and VS Code Remote-SSH with certificates
from your CA. Nobody installs or configures anything themselves.

Each part does one job:

- **The MSI** installs `certssh.exe` and `certsshw.exe` in
  `%ProgramFiles%\certssh` and adds that folder to `PATH`. It creates
  `%ProgramData%\certssh` with an admin-only ACL and registers the `certssh`
  service, which starts the agent in each signed-in user's session and
  restarts it if it exits. Each agent sets `SSH_AUTH_SOCK` to its pipe,
  `\\.\pipe\certssh-<user>`, for its user; terminals opened after that
  find it.
- **A remediation** writes the system configuration (your CA's address and
  login mount), trusts your host CA in the system known_hosts file, and
  points Git at Windows OpenSSH.
- **Conditional Access** on the OpenBao app makes sure only compliant devices
  can sign in, so only they get certificates.

## Requirements

- Windows 11 23H2 or later, or Windows Server 2025. These ship OpenSSH 9.5,
  which sends the `session-bind` request certssh needs. On older builds,
  deploy `Microsoft.OpenSSH.Preview` with winget first.
- Devices joined to Entra ID and enrolled in Intune.

## 1. Add the MSI as a Win32 app

1. Download `certssh_<version>_windows_x64.msi`, and the `arm64` one if you
   have ARM devices, from the
   [releases](https://github.com/vexxhost/certssh/releases). Check them
   against `msi_checksums.txt`.
2. Package each one with the
   [Microsoft Win32 Content Prep Tool](https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool):
   `IntuneWinAppUtil.exe -c <folder> -s certssh_<version>_windows_x64.msi -o out`.
3. In the Intune admin center, go to **Apps > Windows > Add > Windows app
   (Win32)** and upload the `.intunewin` file. Intune fills in the install
   command (`msiexec /i "certssh_<version>_windows_x64.msi" /qn`), the
   uninstall command and the detection rule (the MSI product code).
   - Install behavior: **System**.
   - Requirements: 64-bit, Windows 11 23H2. For the ARM64 package, set the
     architecture requirement to ARM64.
4. Assign the app as **Required** to the device group that needs SSH access.

For a new version, add it as a new app with **supersedence** on the previous
one, set to update. The MSI stops the service, which ends the running agents,
replaces the files and starts the service again, which starts new agents.
Users keep their session: the OpenBao token is stored on disk, and the agent
signs new certificates when it needs them.

An `IdentityAgent` setting in `~/.ssh/config` takes precedence over
`SSH_AUTH_SOCK` if you want ssh to use a different agent.

## 2. Add the configuration remediation

In [`packaging/windows/intune`](../packaging/windows/intune),
`detect.ps1` and `remediate.ps1` start with the same settings block. Edit it
in both:

- `$CertsshConfig`: the system configuration. Use the same format as
  `~/.config/certssh/config.yaml`; see "System configuration" in the
  [README](../README.md#system-configuration). With it, `certssh login`
  needs no arguments. The sample also turns on `agent.login_on_demand`, so
  the agent opens the browser itself when ssh needs a certificate and nobody
  runs `certssh login` at all. It also sets `agent.key: tpm-preferred`,
  which keeps the SSH key in the TPM where it cannot be copied off the
  device. Use `tpm` once every device has a TPM 2.0, so a device without one
  gets no certificates instead of an in-memory key.
- `$HostCAContext`, `$HostCAPatterns`, `$HostCAKey`: your host CA. Get the
  key with `bao read -field=public_key ssh-host-signer/config/ca`. This makes
  OpenSSH accept your hosts' certificates without prompting, and lets certssh
  recognise hosts before anyone has logged in.
- `$SystemSsh`: Windows OpenSSH, which Git is pointed at through `GIT_SSH`
  and `core.sshCommand`.

In the Intune admin center, go to **Devices > Scripts and remediations >
Create**. Upload `detect.ps1` as the detection script and `remediate.ps1` as
the remediation script. Set it to run as **System**, in **64-bit
PowerShell**, and schedule it daily for the same group.

certssh only trusts `%ProgramData%\certssh\config.yaml` and
`%ProgramData%\ssh\ssh_known_hosts` when SYSTEM and Administrators alone can
change them and their folders. Ordinary users can create files under
`%ProgramData%` by default, so this check stops one user from configuring
certssh for everyone. The MSI creates `%ProgramData%\certssh` this way, and
the remediation creates either folder the same way if it is missing.

## 3. Require compliant devices for OpenBao

In Entra ID, create a Conditional Access policy for the OpenBao enterprise
app (the one your `entra` OIDC mount uses):

- Grant: **require the device to be marked as compliant**.
- Session: a **sign-in frequency** that matches how long you want sessions
  to last (for example 12 hours).

`certssh login` opens the user's default browser, which signs in with their
Windows account, so compliant devices sign in without a prompt and others
are refused.

## 4. Sign in with Windows (optional)

With the `wam` login method, certssh gets an Entra access token from Windows
and never opens the browser while Conditional Access is satisfied. The
browser login stays as the fallback.

1. In the OpenBao app registration (the one the `entra` mount uses):
   - Under **Expose an API**, set the Application ID URI
     (`api://<OpenBao app ID>`) and add a scope named `certssh` that admins
     consent to.
   - In the manifest, set `requestedAccessTokenVersion` to `2`.
   - Under **Token configuration**, make sure the groups claim includes
     security groups. It applies to access tokens as well as ID tokens.
2. Register a new app, `certssh`:
   - Under **Authentication**, add a **Mobile and desktop applications**
     platform with the redirect URI
     `ms-appx-web://Microsoft.AAD.BrokerPlugin/<certssh app ID>`, and allow
     public client flows.
   - Under **API permissions**, add the OpenBao app's `certssh` scope and
     grant admin consent. Then add the certssh app as an authorized client
     application of that scope in the OpenBao app.
3. In OpenBao, add a JWT auth mount (for example `entra-wam`):
   - `oidc_discovery_url` and `bound_issuer`:
     `https://login.microsoftonline.com/<tenant ID>/v2.0`.
   - The role must check `bound_audiences` = the OpenBao app ID and
     `bound_claims` = `{"azp": ["<certssh app ID>"]}`, use
     `user_claim=preferred_username` and `groups_claim=groups`, and map
     groups to the same policies as the `entra` mount.
4. Switch the system configuration in the remediation to the `wam` method,
   with `fallback: {method: oidc, mount: entra}`.
5. Point the Conditional Access policy from step 3 at the OpenBao app as the
   resource, so it applies to tokens from Windows as well as browser
   sign-ins.

On a device, `certssh wam-check` shows whether Windows issues a token and
which audience, client, scopes and groups it carries, without logging in.

## Checking a device

- `certssh status` shows the agent on `\\.\pipe\certssh-<user>`, marks the
  context as managed, and lists the session and certificates.
- `Get-Service certssh` shows the launcher. It logs to
  `%ProgramData%\certssh\launcher.log`.
- Each user's agent logs to `%LOCALAPPDATA%\certssh\agent.log`.
- `ssh -V` must report OpenSSH 8.9 or later.
