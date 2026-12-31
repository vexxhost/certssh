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
  `\\.\pipe\certssh-<user SID>`, for its user; terminals opened after that
  find it. It also points Git at Windows OpenSSH.
- **An Administrative Templates profile**, from certssh's ADMX templates,
  sets your CA's address and login mount and how the agent behaves. The
  agent trusts your host CA in each user's known_hosts by itself.
- **Conditional Access** on the OpenBao app makes sure only compliant devices
  can sign in, so only they get certificates.

## Requirements

- Windows 11 23H2 or later, or Windows Server 2025. These ship OpenSSH 9.5,
  which sends the `session-bind` request certssh needs. On older builds,
  deploy `Microsoft.OpenSSH.Preview` with winget first.
- Devices joined to Entra ID and enrolled in Intune.

## 1. Add the MSI as a Win32 app

1. Download `certssh_<version>_windows_x64.intunewin`, and the `arm64` one
   if you have ARM devices, from the
   [releases](https://github.com/vexxhost/certssh/releases). Check them
   against `msi_checksums.txt`. Each wraps the release's MSI, already
   packaged with Microsoft's Win32 Content Prep Tool.
2. In the Intune admin center, go to **Apps > Windows > Add > Windows app
   (Win32)** and upload the `.intunewin` file. Intune fills in the install
   command (`msiexec /i "certssh_<version>_windows_x64.msi" /qn`), the
   uninstall command and the detection rule (the MSI product code).
   - Install behavior: **System**.
   - Requirements: 64-bit, Windows 11 23H2. For the ARM64 package, set the
     architecture requirement to ARM64.
3. Assign the app as **Required** to the device group that needs SSH access.

For a new version, add it as a new app with **supersedence** on the previous
one, set to update. The MSI stops the service, which ends the running agents,
replaces the files and starts the service again, which starts new agents.
Users keep their session: the OpenBao token is stored on disk, and the agent
signs new certificates when it needs them.

An `IdentityAgent` setting in `~/.ssh/config` takes precedence over
`SSH_AUTH_SOCK` if you want ssh to use a different agent.

## 2. Configure certssh with the administrative templates

certssh ships ADMX templates, so its settings appear in Intune as an
ordinary Administrative Templates profile. Intune writes them under
`HKLM\Software\Policies\VEXXHOST\certssh`, which only administrators can
change, and certssh reads them when the user signs in. No scripts run on the
devices.

1. Download `certssh_<version>_admx.zip` from the
   [releases](https://github.com/vexxhost/certssh/releases) and extract it.
2. In the Intune admin center, go to **Devices > Configuration > Import
   ADMX > Import**. Upload `certssh.admx` and `en-US/certssh.adml` (language
   en-US), and wait until the import shows **Available**.
3. Go to **Devices > Configuration > Create > New policy**, platform
   **Windows 10 and later**, profile type **Templates > Imported
   Administrative templates (Preview)**. Under **VEXXHOST > certssh**,
   enable:
   - **Certificate authority:** Address `https://openbao.example.com` and
     your OIDC login mount (for example `entra`). Every user gets it as a
     managed context, and the agent trusts the server's SSH host CA in each
     user's known_hosts, so ssh accepts your hosts without asking.
   - **Log in when a host needs a certificate:** Enabled, so the agent opens
     the browser itself and nobody runs `certssh login`.
   - **Where the SSH key is kept:** *TPM if available*. Switch to *TPM
     only* once every device has a TPM 2.0.
   - **Type of the SSH key:** leave unconfigured for ECDSA P-384. Allow it on
     the signing role first, with `"ec": [256, 384]` for TPMs without P-384
     (see [Key types](../README.md#key-types)).
   - **Use Ed25519 while a signing role refuses P-384:** leave unconfigured.
     Until certssh 1.0 this happens by default, with a warning, and puts the
     key in memory. *TPM only* never does it. To require P-384, disable this
     and choose *ECDSA P-384* as the type.
   - **Sign in with the Windows account:** after step 4 below.
   - **Personal SSH keys:** optional. Leave unconfigured unless you have
     prepared the backend and identities in step 5.
4. Assign the profile to the same group as the app.

The MSI also points Git at Windows OpenSSH (`GIT_SSH`), since Git for
Windows' own ssh cannot reach the agent's named pipe. Add `SET_GIT_SSH=0` to
the install command to leave Git alone.

Settings apply the next time each user signs in. When both are present, the
policy takes precedence over a system configuration file.

### Without the templates: a remediation

Where the templates are not an option, the scripts in
[`packaging/windows/intune`](../packaging/windows/intune) write a system
configuration file instead. Intune Remediations need a Windows Enterprise E3
or E5 (or Microsoft 365 E3/E5) license. `detect.ps1` and `remediate.ps1`
start with the same settings block; edit it in both:

- `$CertsshConfig`: the system configuration, in the format of
  `~/.config/certssh/config.yaml` (see "System configuration" in the
  [README](../README.md#system-configuration)).
- `$HostCAContext`, `$HostCAPatterns`, `$HostCAKey`: your host CA, from
  `bao read -field=public_key ssh-host-signer/config/ca`.
- `$SystemSsh`: Windows OpenSSH, for Git.

Go to **Devices > Scripts and remediations > Create**, upload `detect.ps1`
as the detection script and `remediate.ps1` as the remediation script, run
it as **System** in **64-bit PowerShell**, daily, for the same group.

certssh only trusts `%ProgramData%\certssh\config.yaml` and
`%ProgramData%\ssh\ssh_known_hosts` when SYSTEM and Administrators alone can
change them and their folders. The MSI creates `%ProgramData%\certssh` this
way, and the remediation creates either folder the same way if it is missing.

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

It takes a second app registration, `certssh`, next to the OpenBao one. The
OpenBao app itself could act as the client, but a separate public client is
the better route:

- The OpenBao app stays confidential: every login for it still needs the
  client secret OpenBao holds. The broker redirect below lets a login finish
  without a secret, and on the certssh app it can only produce tokens for the
  `certssh` scope.
- The JWT mount accepts a token only when its authorized party (`azp`) is
  the certssh app, which cleanly separates Windows tokens from the browser
  login's ID tokens.
- certssh appears on its own in the sign-in logs and can get its own
  Conditional Access rules; disabling it turns off Windows sign-in without
  touching browser logins.

In the [Entra admin center](https://entra.microsoft.com), under **Identity >
Applications > App registrations**:

1. **The OpenBao app** (the one the `entra` mount uses):
   - **Expose an API:** set the Application ID URI to the default
     `api://<OpenBao app ID>`, then add a scope named `certssh`. Who can
     consent: **Admins only**; state: **Enabled**.
   - **Manifest:** set `"requestedAccessTokenVersion": 2` inside `"api"` (in
     the older AAD Graph manifest, `"accessTokenAcceptedVersion": 2`).
   - **Token configuration:** the groups claim must give **Group ID** in the
     **Access** token, not only the ID token. Keep the group types you
     already use; with **Groups assigned to the application**, the groups
     that grant SSH access must be assigned to the OpenBao enterprise app.
2. **A new app registration, `certssh`** (single tenant, no redirect URI
   yet). Note its Application (client) ID.
   - **Authentication > Add a platform > Mobile and desktop applications:**
     custom redirect URI `ms-appx-web://Microsoft.AAD.BrokerPlugin/<certssh
     app ID>`. Leave **Allow public client flows** off: the Windows broker
     does not need it, and it keeps device-code sign-in unavailable.
   - **API permissions > Add a permission > APIs my organization uses:**
     the OpenBao app, delegated permission `certssh`. Then **Grant admin
     consent**.
3. **Back on the OpenBao app**, under **Expose an API > Authorized client
   applications**, add the certssh app ID for the `certssh` scope.
4. **In OpenBao**, add a JWT auth mount (for example `entra-wam`):
   - `oidc_discovery_url` and `bound_issuer`:
     `https://login.microsoftonline.com/<tenant ID>/v2.0`.
   - A default JWT role with `bound_audiences` = the OpenBao app ID,
     `bound_claims` = `{"azp": ["<certssh app ID>"], "tid": "<tenant ID>", "scp": "certssh"}`,
     `user_claim=oid` and `groups_claim=groups`. Map the same groups to the
     same certificate policies as the `entra` mount. For personal keys,
     also apply the claim mapping and mount-specific policy in step 5.
5. **Check on a device** joined to Entra ID, without logging in:

   ```powershell
   certssh wam-check -tenant <tenant ID> -client <certssh app ID> -scope api://<OpenBao app ID>/certssh
   ```

   It should report that Windows issued a token silently, with the OpenBao
   app as audience, the certssh app as client, scope `certssh`, token
   version `2.0` and your groups. An error names the missing piece: usually
   the scope, the admin consent or the token version.
6. **Enable Sign in with the Windows account** in the certssh profile, with
   the certssh app ID, the tenant ID, the scope and the JWT mount. The
   browser login from **Certificate authority** stays as the fallback. After
   the next sign-in, `certssh logout` followed by any `ssh` logs in through
   Windows with no browser, and `certssh status` shows a session from the
   JWT mount (for example `entra-wam-<object ID>`).
7. **Conditional Access:** point the policy from step 3 at the OpenBao app as
   the resource, so it applies to tokens from Windows as well as browser
   sign-ins.

## 5. Personal SSH keys (optional)

Use this for direct SSH connections to servers that accept ordinary public
keys. Each user gets their own keys through their human session in the
active context. The agent offers them after certificates and before upstream
keys, including to hosts without a profile. The agent won't use personal
keys to sign Git commits or through a forwarded agent. Git over SSH works
with Windows OpenSSH 8.9 or later.

This policy configures human access only. Upgrade clients and templates to
v0.8.0 or later before configuring claim ownership.

1. On the server in **Certificate authority**, [set up dedicated key mounts
   and human ACLs](key-ownership.md). Use separate entities for WAM and
   browser fallback. Pin both mounts to the same tenant and require `oid`
   in both access and ID tokens. On every role set `user_claim=oid` and
   `claim_mappings={"oid":"oid"}`. Use fresh auth mounts if existing roles
   use a different alias name.
2. Intune uses each mount's `default_role`. Bind the eligible group on both
   roles, keeping the WAM checks from step 4. Give each its own human policy
   rendered with that mount's accessor. Never grant `certssh-delegated`.
3. In the profile from step 2 enable **Personal SSH keys** and set these
   `REG_SZ` values under the existing policy key:

   | Setting | Registry value | Example |
   | --- | --- | --- |
   | Transit mount | `PersonalTransitMount` | `ssh-keys-v2` |
   | KV v2 index mount | `PersonalIndexMount` | `certssh-index-v2` |
   | Owner field (optional) | `PersonalOwnerField` | `oid` |

Use mount paths without leading or trailing slashes or `/data`. Enter the
field name, never a user's ID. Blank keeps the human `entity_id` default;
see [migration](personal-keys.md#migrate-from-entity-ids) before changing
existing deployments. **Where the SSH key is kept** affects certificate
keys only.

For deployments using the system file instead, set `personal_keys` inside
the context. A deployment without an SSH CA can disable host CA trust there:

```yaml
current: openbao.example.com
contexts:
  openbao.example.com:
    address: https://openbao.example.com
    login: {human: {mount: entra, role: keys}}
    ca: {host: '-'}
    personal_keys:
      transit_mount: ssh-keys-v2
      index_mount: certssh-index-v2
      owner: {source: token_metadata, field: oid}
```

### Pilot with two Windows users

Assign the app and profile to one test device. After policy sync, sign in
as Alice and open a new PowerShell window. Check `certssh status` for the
managed current context and Alice's pipe. Enroll a test key:

```powershell
certssh login
certssh keys owner
certssh keys generate pilot
certssh keys list
certssh keys public pilot
ssh-add -l
ssh-add -L
```

1. Match the fingerprint and public key in both listings. Authorize only
   that public key on a test account without other login methods. Verify and
   trust the server's host key in both users' profiles first, then connect
   with `ssh -o BatchMode=yes alice@test.example.com` and confirm success.
2. Switch users to Bob on the same device. Verify `certssh status` shows a
   different pipe. After `certssh login`, neither `certssh keys list` nor
   `ssh-add -l` should show Alice's key. Repeat the enrollment with the same
   name `pilot`: Bob must get a different fingerprint. The same SSH command
   must fail for Bob. Switch back and confirm Alice still sees only her own
   pilot key.
3. With WAM enabled, run `certssh logout` and verify Alice can reconnect
   directly when silent login is allowed. If interaction is required, run
   `certssh login` explicitly. Verify browser fallback returns the same
   `certssh keys owner` UUID and fingerprint. Personal keys alone never
   trigger a browser prompt on SSH.
4. Run `certssh keys remove pilot` and check `ssh-add -l` again. Removal
   hides the key from the index; **it is not revocation**. Run
   `certssh keys add pilot` to restore it. Remove the key from the test account
   to revoke its access there.

## Checking a device

- `certssh status` shows the agent on `\\.\pipe\certssh-<user SID>`, marks the
  context as managed, and lists the session and certificates.
- `Get-Service certssh` shows the launcher. It logs to
  `%ProgramData%\certssh\launcher.log`.
- Each user's agent logs to `%LOCALAPPDATA%\certssh\agent.log`.
- `ssh -V` must report OpenSSH 8.9 or later.
