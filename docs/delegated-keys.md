# Delegate personal SSH keys

Approve a browser login to let a trusted machine use your [personal
keys](personal-keys.md) for a limited time. First have an administrator
[configure OpenBao](key-ownership.md), then enrol and test your keys on
your usual workstation. No SSH CA or private key transfer is required.

**Approval grants signing with all your keys in these mounts.** The machine
receives a bearer token, stored under `~/.config/certssh/sessions/` by
default on Unix. Anyone who can read it can call Transit directly to sign
arbitrary data with any of your existing or newly created keys, even keys
hidden from the index. There is no destination or per-key restriction.
With self-renewal enabled, anyone holding a valid token can extend its
lease up to the role's hard maximum from issuance, **even if you omit
`-ttl` or request less**. Browser approval covers the role; it does not
enforce the requested duration. Approve only a request you started on a
machine you trust.

## Run on the machine that needs access

Download certssh v0.9.0 or later from [GitHub
Releases](https://github.com/vexxhost/certssh/releases). On Linux or macOS,
choose the `.tar.gz` for your OS and CPU, verify its SHA-256 against
`checksums.txt`, extract it and put `certssh` on your `PATH`. Use OpenSSH
8.9 or newer. If you already [installed the agent](../README.md#install),
use its socket. Otherwise, leave this running in one terminal:

```sh
certssh agent -upstream none
```

In a second terminal under the same account, use the address, auth mount,
role, key mounts and owner **field name** supplied by your administrator:

```sh
export SSH_AUTH_SOCK="$HOME/.certssh/agent.sock"
certssh login -as agent -mount agents -callback direct -role keys \
  -delegated-keys ssh-keys-v2,certssh-index-v2 -key-owner-field oid \
  -no-browser https://openbao.example.com
```

Add `-host-ca -` before the URL if you have no SSH host CA. Check the
signing warning and open the printed link in your own browser. Sign in as
the key owner and approve the login.
The browser returns to OpenBao. certssh polls for up to ten minutes; the
machine needs no browser or inbound port. Don't copy a token between machines.

```sh
certssh keys owner
certssh keys list
certssh keys public work     # replace work with a name from the list
ssh-add -l
ssh user@host.example.com
```

Compare the owner UUID and fingerprints with your workstation. The host must
already trust the public key. For many keys, see [key selection](personal-keys.md#connect).
The socket signs only direct, session-bound SSH logins, including Git over
SSH. It refuses forwarded use and Git commit signing. The three read-only
`keys` commands above are the only ones available; manage keys on your
workstation with a human login.

Run `certssh logout` when finished. For another session after logout or
expiry, run `certssh login -as agent -no-browser` and approve a new link.
The agent won't silently log in as a human.

## Request a lease for one login

Add `-ttl` before the address on the first login, or use it with a saved
context. Choose one of these examples:

```sh
certssh login -as agent -no-browser                # role default (example: 30m)
certssh login -as agent -no-browser -ttl 45m
certssh login -as agent -no-browser -ttl 3h30m
certssh login -as agent -no-browser -ttl 24h
```

Use a whole number of seconds greater than 10 seconds. This flag is for
OpenBao agent OIDC logins only. It is never saved in your context. After
approval, certssh requests the duration once using `auth/token/renew-self`.
The server can grant less time, especially near the maximum. Check
`certssh status` for the actual expiry. A request above the role's explicit
maximum fails; log in again with a shorter duration. If the role lacks
self-renewal permission, omit `-ttl` to use its default.

The agent does not keep extending a timed login. SSH certificates have
their own lifetimes: a valid session can request fresh certificates, and
expiring or revoking the token does not invalidate certificates already
issued or close active SSH connections.

## Saved settings

The first successful login saves the context. The two key flags go together
and require `-as agent`. The equivalent configuration is independent of
`personal_keys`:

```yaml
login:
  agent: {method: oidc, mount: agents, role: keys, callback: direct}
delegated_keys:
  transit_mount: ssh-keys-v2
  index_mount: certssh-index-v2
  owner: {source: token_metadata, field: oid}
```

These settings grant no rights. For delegated keys, certssh requires
`token_metadata` ownership. It checks the live token for a valid owner,
the role-issued `certssh-delegated` policy and
`0 < ttl <= explicit_max_ttl` in seconds. The [backend policy](key-ownership.md)
enforces which keys the token can access even outside certssh.

## Revoke access

`certssh logout` requests token revocation and removes the local session.
If revocation fails or the machine is unavailable, have an administrator
revoke the token in OpenBao (`bao token revoke -accessor <accessor>`).
Stopping the agent or deleting the session file leaves the token usable.

To stop future approvals for one person, remove their eligibility for the
agent role and revoke outstanding tokens. Removing the shared role blocks
new logins for everyone; it doesn't revoke existing tokens. `keys remove`
only hides a name. Revocation stops new signatures; close existing SSH
sessions separately.
