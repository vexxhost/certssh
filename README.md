# certssh

[![CI](https://github.com/vexxhost/certssh/actions/workflows/ci.yml/badge.svg)](https://github.com/vexxhost/certssh/actions/workflows/ci.yml)

An SSH agent for SSH certificate authorities in [OpenBao](https://openbao.org)
or HashiCorp Vault. Log in once, and plain `ssh`, `scp`, `rsync`, `git` and
`ansible-playbook` get the right short-lived certificate for every host. No
wrapper commands, no flags, no `~/.ssh/config` changes.

```console
$ certssh login https://openbao.example.com
Logged in to openbao.example.com as oidc-alice@example.com (human, expires Oct 21 17:04)
Trusting host CA SHA256:ShjL... in ~/.ssh/known_hosts

$ ssh web-1.prod.example.com          # the agent signs a prod certificate on first use
$ ssh db-3.staging.example.com        # and a staging one here
$ ansible-playbook -i inventory site.yml   # reuses both
```

## How it works

OpenBao and Vault sign SSH certificates well, and OpenSSH accepts them well,
but the step in between is left to you: sign a key, save the certificate, pick
the right one for each host, renew it. It gets worse when policy allows one
principal per certificate, which is a common way to scope access by
environment: someone who reaches twenty environments needs twenty
certificates, and offering them all trips sshd's `MaxAuthTries`.

Since OpenSSH 8.9, `ssh` tells the agent which server it is connected to
(the `session-bind@openssh.com` extension) before it asks for keys. When the
server presents a host certificate, that includes the host's names. certssh
uses this to:

1. check that the host certificate was signed by your CA's host CA, so only
   what your CA vouches for counts;
2. read the principals the host accepts from its certificate, or else match
   the host's names against your profiles (`*.prod.example.com` →
   `env:prod`);
3. sign a certificate for that principal if it does not hold a valid one
   (one request, however many connections are waiting);
4. offer only that certificate, followed by your other keys.

Hosts without a host certificate are recognised by the names recorded for
their key in `~/.ssh/known_hosts`.

## Which principal a host needs

The simplest setup needs no client configuration at all: put the principals
a host accepts in its host certificate, in the
`certssh-principals@vexxhost.com` extension, in order of preference:

```sh
bao write ssh-host-signer/sign/host - <<EOF
{"public_key": "$(cat /etc/ssh/ssh_host_ed25519_key.pub)", "cert_type": "host",
 "valid_principals": "web-1.prod.example.com",
 "extensions": {"certssh-principals@vexxhost.com": "env:prod,agent:prod"}}
EOF
```

The host role must allow the extension (`allowed_extensions`). OpenSSH
ignores extensions it does not know, so these certificates work with any
client. Whatever signs your host keys (Ansible, cloud-init, a bootstrap
script) already knows each host's environment, so the list stays current
without anything to distribute. certssh tries the listed principals in order
and remembers which ones the CA refused; `principal_patterns` skips the ones
a persona can never get.

For hosts whose certificates do not carry the list, or that have no host
certificate, a profile file maps host names to principals (see
[Configuration](#configuration)). When a certificate carries a list, it wins.

By default, certssh generates the certificate's private key in memory at
login, as [ECDSA P-384](#key-types). Certificates live as long as the CA allows.
Logging in again replaces the key, and `certssh logout` revokes the token and
drops the session.

## Your own keys keep working

certssh is a complete agent. `ssh-add` stores keys in it, `ssh-add -l` lists
them next to the certificates, and `ssh` still reads the key files in
`~/.ssh`. Keys held by another agent (the OS agent, 1Password, Secretive, a
YubiKey agent) stay available through certssh's socket: it passes requests
for them upstream.

On a host it recognises, certssh offers the certificate first and your other
keys after it; set `agent.offer_upstream_on_match: false` to offer
certificates only. Hosts it does not recognise see your own keys first.

### Personal keys in OpenBao or Vault

For hosts that accept ordinary SSH public keys, generate a key in Transit
or import one from 1Password or a file. After an administrator [sets up
ownership](docs/key-ownership.md), [enable personal keys](docs/personal-keys.md)
in your current context. No SSH CA is required.

```sh
certssh login
certssh keys owner          # verify the same owner across login methods
certssh keys generate work
certssh keys public work    # register this public key with the host or service
ssh user@host.example.com
```

The agent offers these keys automatically for direct OpenSSH 8.9+ connections.
Transit signs each login; the private key stays there across logouts.
Existing human configurations still use the backend entity ID. See
[migration](docs/personal-keys.md#migrate-from-entity-ids) before switching
to an identity provider claim.

### Delegate your keys to another machine

With claim ownership, a separate OpenBao role lets you approve a login in
your browser. Request a lease for one login with `certssh login -as agent
-ttl 3h30m`, or omit `-ttl` for the role's default. With self-renewal enabled,
any token holder can renew up to the server's hard maximum, even after a
shorter request. Ordinary agent logins have no personal
key access by default. A delegated token can sign arbitrary data with **all
your keys** in those mounts, including hidden and newly created keys. It
can't manage them. See [Delegated keys](docs/delegated-keys.md) for the
standalone download, approval and revocation steps.

## Install

On macOS or Linux, install with Homebrew:

```sh
brew install --cask vexxhost/tap/certssh
```

Alternatively, download a release from
[GitHub](https://github.com/vexxhost/certssh/releases), or install with Go:

```sh
go install github.com/vexxhost/certssh/cmd/certssh@latest
```

Run the agent as a user service (launchd on macOS, systemd on Linux; see
[Windows](#windows) below) and point `SSH_AUTH_SOCK` at it:

```sh
certssh agent install
echo 'export SSH_AUTH_SOCK=~/.certssh/agent.sock' >> ~/.zshrc   # or ~/.bashrc
```

`certssh agent install` remembers the agent `SSH_AUTH_SOCK` pointed at before
(on Linux) so its keys stay available. On macOS the system agent is found
automatically. Homebrew upgrades restart an agent installed this way so it
immediately runs the new binary.

If you installed the managed agent, remove its user service before uninstalling
the Homebrew cask:

```sh
certssh agent uninstall
brew uninstall --cask certssh
```

### Windows

certssh works with the OpenSSH client built into Windows (OpenSSH 8.9 or
later, which Windows 11 23H2 and Windows Server 2025 include; install
`Microsoft.OpenSSH.Preview` with winget on older systems). Download the
Windows zip from the [releases](https://github.com/vexxhost/certssh/releases),
put `certssh.exe` and `certsshw.exe` in a directory on your `PATH`, and run:

```powershell
certssh agent install
```

This starts the agent now and at every logon (from your account's `Run`
registry key), without a console window, on the named pipe
`\\.\pipe\certssh-<your SID>`, which only your account can open, and sets
`SSH_AUTH_SOCK` to it for your account. Open a new terminal
afterwards. Keys in the Windows OpenSSH agent (or another agent on
`\\.\pipe\openssh-ssh-agent`, such as 1Password) stay available through
certssh. The agent logs to `%LOCALAPPDATA%\certssh\agent.log`, and session
tokens are encrypted for your account with DPAPI. If you set `IdentityAgent`
in `~/.ssh/config` instead, double its backslashes, because ssh reads `\\` as
one: `IdentityAgent \\\\.\pipe\certssh-S-1-12-1-…` (`certssh status` shows
the pipe).

Git for Windows ships its own ssh, which cannot reach a named pipe; point Git
at the system one:

```powershell
git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe
```

To roll certssh out to a fleet, use the MSI attached to each release
(`certssh_<version>_windows_x64.msi` and `_arm64.msi`). It installs certssh
for every user and registers a `certssh` service that starts the agent in
each signed-in user's session, so nobody runs `certssh agent install`.
[docs/intune.md](docs/intune.md) covers deploying it with Intune, including
the system configuration and host CA.

### Nix

The flake provides the package, an overlay and a home-manager module that
runs the agent as a user service, points `ssh` at it and keeps your previous
agent's keys available:

```nix
# flake.nix
inputs.certssh = {
  url = "github:vexxhost/certssh";
  inputs.nixpkgs.follows = "nixpkgs";
};

# home-manager
imports = [ inputs.certssh.homeManagerModules.default ];

programs.ssh.enable = true;
programs.certssh = {
  enable = true;
  agent.upstream = "~/.1password/agent.sock";   # the IdentityAgent you had before
  settings = {
    current = "openbao.example.com";
    contexts."openbao.example.com" = {
      address = "https://openbao.example.com";
      login.human.mount = "oidc";
    };
  };
};
```

The module sets `IdentityAgent` in the `Host *` block of `programs.ssh`; if
you set `IdentityAgent` yourself, move that socket to `agent.upstream`.
With `settings` declared, `~/.config/certssh/config.yaml` is managed by Nix
and `certssh login` logs in without changing it; leave `settings` empty to
let `certssh login <address>` create contexts instead. Then:

```sh
certssh login
```

## Logging in

```sh
certssh login https://openbao.example.com                 # OIDC in the browser
certssh login -mount entra https://openbao.example.com    # an OIDC mount not called "oidc"
certssh login -method token https://openbao.example.com   # BAO_TOKEN, VAULT_TOKEN or ~/.vault-token
certssh login -as agent                                   # an unattended agent, approved in a browser
```

The first login creates a *context* named after the server and saves the
flags you gave, so later logins need no arguments. `-context` names it
yourself; `certssh use` switches between several.

For people, the OIDC login uses a callback on `http://localhost:8250`, the
same one `bao login` uses. For automated agents (`-as agent`), certssh uses
OpenBao's `direct` or `device` callback modes: it prints a link for a person
to approve and waits up to ten minutes.

### Signing in with Windows

On Windows devices joined to Entra ID, certssh can log in with the account
the user signed in to Windows with, without a browser. Windows' web account
manager issues an Entra access token from that sign-in, which is protected
by the TPM. An OpenBao [JWT auth mount](https://openbao.org/docs/auth/jwt/)
exchanges the token for an OpenBao token:

```yaml
login:
  human:
    method: wam
    mount: entra-wam                     # a JWT auth mount for your tenant
    tenant_id: <tenant ID>
    client_id: <certssh public client ID>
    scope: api://<OpenBao app ID>/certssh
    fallback: {method: oidc, mount: entra}   # when Windows needs the user, and on other systems
```

Conditional Access is applied when Windows issues the token, so a
non-compliant device gets no token and falls back to the browser. When the
CA refuses a principal, certssh logs in again silently, at most every five
minutes, so groups activated since the last login (with Entra PIM, for
example) apply on the next connection. `certssh wam-check` shows the claims
of the token Windows issues, without logging in, to help set up the Entra
applications and the mount ([docs/intune.md](docs/intune.md#4-sign-in-with-windows-optional)).

`certssh status` shows the agent, sessions, certificates and principals the
CA refused. `certssh which <host>` connects to the host, reads its host key
and shows the context and principals the agent would use, from the host
certificate or a profile; `-offline` matches the name against profiles only.

## Configuration

`~/.config/certssh/config.yaml`; everything has a default.

```yaml
current: openbao.example.com
contexts:
  openbao.example.com:
    backend: openbao               # openbao, vault or local
    address: https://openbao.example.com
    login:
      human: {method: oidc, mount: entra}
      agent: {method: oidc, mount: agents, callback: direct}
    ca:
      user: ssh-client-signer      # SSH secrets engine signing user certificates
      host: ssh-host-signer        # and the one signing host certificates ("-" for none)
    roles:                         # signing role per persona (default: the persona's name)
      human: human
      agent: agent
    principals: one                # one certificate per principal, or "many" in one certificate
    principal_patterns:            # which listed principals each persona requests
      human: ["env:*"]
      agent: ["agent:*"]
    host_ca_patterns: ["*.example.com", "10.*"]   # where the host CA is trusted (default: profile hosts, or *)
    principals_extension: certssh-principals@vexxhost.com   # host-cert extension that lists the accepted principals (this is the default; override only if your CA signs a different name@domain)
    profiles:
      source: file                 # or inline (the default)
      path: ~/.config/certssh/example.yaml
agent:
  upstream: /run/user/1000/keyring/ssh   # another agent to pass through (default: SSH_AUTH_SOCK)
  unknown_host: recent             # what unrecognised hosts are offered: recent, all or none
  allow_forwarded: false           # sign for connections through a forwarded agent
  login_on_demand: false           # open the browser to log in when a host needs a certificate and there is no session
  key: memory                      # where the agent keeps its key: memory, or on Windows tpm or tpm-preferred
  # key_type: ed25519              # the type of that key: ecdsa-p384 (the default) or ed25519
  # key_type_fallback: false       # whether a role that refuses P-384 may get an Ed25519 key; see Key types
```

A context's own `key`, `key_type` and `key_type_fallback` override the ones under
`agent`.

A profile file maps host names to principals, for hosts whose certificates
do not list them:

```yaml
version: 1
profiles:
  - name: prod
    principal: env:prod
    agent_principal: agent:prod    # used by sessions logged in with -as agent
    hosts: ["*.prod.example.com", "10.10.0.0/16"]
  - name: staging
    principal: env:staging
    hosts: ["*.staging.example.com", "!bastion.staging.example.com"]
```

### System configuration

An administrator can configure certssh for every user of a machine with a
system file in the same format: `%ProgramData%\certssh\config.yaml` on
Windows, `/Library/Application Support/certssh/config.yaml` on macOS and
`/etc/certssh/config.yaml` elsewhere (`CERTSSH_SYSTEM_CONFIG` overrides the
path). With it, users only run `certssh login`:

```yaml
current: openbao.example.com
contexts:
  openbao.example.com:
    address: https://openbao.example.com
    login:
      human: {method: oidc, mount: entra}
```

On Windows, the same settings can come from certssh's ADMX templates
(`packaging/windows/admx`, attached to each release) through Intune or Group
Policy, which write them under `HKLM\Software\Policies\VEXXHOST\certssh`;
they take precedence over the system file. For managed contexts the agent
also trusts the CA's SSH host CA in the user's known_hosts by itself. See
[docs/intune.md](docs/intune.md).

certssh refuses a system file that someone other than root (on Windows,
SYSTEM, Administrators or TrustedInstaller) owns or can change, along with
its directory. Ordinary users may create files under `%ProgramData%`, so
create `%ProgramData%\certssh` as an administrator before handing out the
file (the MSI does). Contexts from the system file are managed: users cannot
redefine or change them, and `certssh status` marks them. Users can still add their own contexts
and pick their own current context. Every `agent` setting in the system file
is enforced; the rest stay the user's. The host CA can likewise be trusted for
everyone with its `@cert-authority ... certssh:<context>` line in the system
known_hosts file (`%ProgramData%\ssh\ssh_known_hosts` on Windows,
`/etc/ssh/ssh_known_hosts` elsewhere), which both OpenSSH and certssh read.

Hosts are `ssh_config`-style patterns (`*`, `?`, `!` to exclude) or CIDRs.
With `principals: many` every principal goes in one certificate and profiles
only bound what is requested.

## Ansible

Ansible runs `ssh`, which inherits `SSH_AUTH_SOCK`, so playbooks work with no
plugin or `ansible.cfg` change. With `forks: 100`, the first hundred
connections to an environment cause one signing request.

Because certssh trusts your host CA in `~/.ssh/known_hosts`, hosts with host
certificates no longer need `host_key_checking = False`.

## Setting up the CA

certssh needs an SSH secrets engine for user certificates, a role, and a
login. A host CA is optional but is what lets certssh recognise hosts by
name and removes host key prompts.

```sh
bao secrets enable -path=ssh-client-signer ssh
bao write ssh-client-signer/config/ca generate_signing_key=true key_type=ecdsa-sha2-nistp384
bao write ssh-client-signer/roles/human - <<'EOF'
{"key_type": "ca", "allow_user_certificates": true, "allowed_users": "env:prod,env:staging",
 "default_extensions": {"permit-pty": ""}, "allowed_extensions": "permit-pty",
 "ttl": "8h", "key_id_format": "{{token_display_name}}"}
EOF

bao secrets enable -path=ssh-host-signer ssh
bao write ssh-host-signer/config/ca generate_signing_key=true key_type=ecdsa-sha2-nistp384
bao write ssh-host-signer/roles/host key_type=ca allow_host_certificates=true \
  allowed_domains='*' allow_bare_domains=true allow_subdomains=true ttl=2160h \
  allowed_extensions=certssh-principals@vexxhost.com
```

Scope who may sign which principal with policies, for example:

```hcl
path "ssh-client-signer/sign/human" {
  capabilities        = ["create", "update"]
  required_parameters = ["valid_principals"]
  allowed_parameters  = { "valid_principals" = ["env:staging"], "*" = [] }
}
```

On hosts, trust the user CA, map principals to accounts, and install a host
certificate:

```
TrustedUserCAKeys /etc/ssh/user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/principals/%u
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
```

The `local` backend signs with a CA key you create yourself:
`ssh-keygen -t ecdsa -b 384 -f user_ca`.

To revoke certificates before they expire, see
[ssh-krl](https://github.com/vexxhost/ssh-krl).

### Key types

The agent creates an ECDSA P-384 key for its certificates. Set
`agent.key_type: ed25519`, or `key_type: ed25519` on one context, to use
Ed25519 instead. The type of the CA's own key does not matter: an Ed25519 CA
can sign P-384 keys, and certssh keeps accepting Ed25519 CAs and host
certificates. [Personal keys](docs/personal-keys.md) have their own type, chosen
when each one is generated.

NIST [deprecated](https://csrc.nist.gov/news/2026/accelerating-cryptographic-algorithm-transition)
elliptic curves smaller than 384 bits, including P-256 and Ed25519, on December
30, 2026. After December 31, 2027 it disallows them, except for verifying
signatures and recomputing keys for information that is already protected.
P-384 is a stopgap. It is not post-quantum, and NIST deprecates it too after
December 31, 2028.

A signing role without `allowed_user_key_lengths` accepts every type. **If your
role sets it, allow P-384**, with `"ec": 384`:

```json
"allowed_user_key_lengths": {"ec": 384, "ed25519": 0}
```

Writing a role resets the fields you leave out, so change it from a full copy:

```sh
bao read -format=json ssh-client-signer/roles/human | jq .data > role.json
# edit allowed_user_key_lengths in role.json
bao write ssh-client-signer/roles/human @role.json
```

Hosts whose sshd sets `PubkeyAcceptedAlgorithms` must include
`ecdsa-sha2-nistp384-cert-v01@openssh.com`. For a P-384 CA, a host that sets
`CASignatureAlgorithms` needs `ecdsa-sha2-nistp384` there. Both are on by default.

#### When a role refuses P-384

Until certssh 1.0, a role that allows Ed25519 but not P-384 still works by default.
When OpenBao or Vault answers that the role does not accept the key's type or size,
the agent asks once more with an Ed25519 key. No other failure does this: not a
network error, an expired session, or a refused policy, principal or role.
`certssh status` and the agent's log warn while a context uses the Ed25519 key, and
name the role to change.

The agent remembers the refusal for 15 minutes and uses the Ed25519 key without
asking for P-384. The first certificate it needs after that, it asks for P-384
again. So once the role allows P-384, the agent goes back to it by itself, when
the certificate it holds expires. Certificates for other principals that it still
holds stay in use until they expire too, with a warning. `certssh login` replaces
them all at once.

`key_type_fallback` controls this, under `agent` or on one context:

| `key_type` | `key_type_fallback` | When the role refuses P-384 |
| --- | --- | --- |
| not set | not set | Ed25519, with a warning |
| `ecdsa-p384` | not set | no certificate |
| not set or `ecdsa-p384` | `true` | Ed25519, with a warning |
| not set or `ecdsa-p384` | `false` | no certificate |

A context's `key_type_fallback` wins over the one under `agent`. Without either, a
`key_type` in either place turns the fallback off. When there is no certificate,
`certssh status` says how to fix the role; run `certssh login` after changing it.

#### Keys in a TPM

On Windows, a key in the TPM (`agent.key: tpm` or `tpm-preferred`) is P-384 when
the TPM supports it. Otherwise it is P-256, with a warning in `certssh status` and
the log, and the role must allow it: `"ec": [256, 384]`. TPMs cannot hold Ed25519
keys, which decides what happens in the other cases:

| | `tpm` | `tpm-preferred` |
| --- | --- | --- |
| The role refuses P-384 | no certificate, whatever `key_type_fallback` says | Ed25519 in memory, if the fallback is on |
| The role refuses P-256, from a TPM without P-384 | no certificate | no certificate; use `key: memory` for P-384 |
| `key_type: ed25519` | no certificate | Ed25519 in memory |

certssh 0.9 always used P-256 in the TPM. **A role that allows `"ec": 256` for those
devices needs `"ec": [256, 384]` before you upgrade them.**

### Moving from an Ed25519 CA

Trust the new CA next to the old one, switch, then remove the old one. OpenBao
can hold both in one mount, so clients need no change:

1. Create the new CA and append its public key to `TrustedUserCAKeys` on every
   host, which takes one key per line:

   ```sh
   bao read -field=default ssh-client-signer/config/issuers    # note the old issuer's ID
   bao write -field=public_key ssh-client-signer/issuers/import/p384 \
     generate_signing_key=true key_type=ecdsa-sha2-nistp384
   ```

2. Issue from it: `bao write ssh-client-signer/config/issuers default=p384`. A role
   with its own `issuer_ref` needs that changed instead.
3. Once the last certificate from the old CA has expired, remove the old key
   from the hosts and run `bao delete ssh-client-signer/issuer/<old ID>`.

Vault has one CA per mount. Enable a second mount with a P-384 CA and the same
roles and policies, trust both on the hosts, and set `ca.user` to the new mount.

For a host CA, clients are the ones that trust it. `certssh login` replaces the
host CA in the user's known_hosts with the mount's current one, so keep a
`@cert-authority ... certssh:<context>` line for each CA in the
[system known_hosts file](#system-configuration) until every host has a
certificate from the new one.

## Security

- The certificate's private key exists only in the agent's memory. On Windows,
  `agent.key: tpm` creates it in the TPM instead ([P-384 or P-256](#key-types)),
  where it can be used but not read or copied off the device. `tpm-preferred`
  uses memory on machines without a TPM 2.0, and for an Ed25519 key. A context's
  `key` setting overrides `agent.key`. The TPM key is deleted when you log in again, log out, or the
  agent stops.
- Session tokens are stored mode 0600 under `~/.config/certssh/sessions/`.
- A host's names and principal list are only trusted from a host
  certificate signed by the context's host CA (checked against the
  `@cert-authority` line), or from your own `known_hosts`. The `session-bind`
  signature proves the server holds that host key. Either way the CA's policy
  still decides what may be signed.
- Connections through a forwarded agent get no certificates and cannot add,
  remove or lock keys unless `allow_forwarded` is set.
- certssh requests exactly the principal a host needs and never sets
  `key_id` or critical options; what is allowed is up to the CA's policy.
- The agent logs signing requests it handles. Direct calls to Transit bypass
  the agent; use backend audit logs to track those requests.

## Development

```sh
go test ./...                                       # unit tests, plus OpenSSH tests if ssh is installed
BAO_BIN=$(command -v bao) go test ./...             # plus integration tests against an OpenBao dev server
BAO_BIN=$(command -v bao) ./test/e2e.sh             # OpenBao + real sshd + plain ssh through the agent
```

## License

Apache 2.0
