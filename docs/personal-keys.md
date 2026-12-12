# Personal SSH keys

For a host or Git service that accepts ordinary public keys, keep the private
key in OpenBao or Vault Transit. Any machine where you log in as the same
person can use it. Each signature needs a live connection to the backend.

## Enable personal keys

After an administrator [sets up the mounts and policy](#backend-setup),
[install the agent](../README.md#install) and add `personal_keys` to your
current context in `~/.config/certssh/config.yaml`. It is off by default.
Here is a complete example without an SSH CA:

```yaml
current: example
contexts:
  example:
    backend: openbao                # or vault
    address: https://openbao.example.com
    login:
      human: {method: oidc, mount: oidc}
    ca: {host: "-"}                 # omit this line if you use a host CA
    personal_keys:
      transit_mount: ssh-keys
      index_mount: secret
```

Run `certssh login`. Only the current context's human session can manage or
use personal keys. `certssh use` switches contexts; `certssh login -as agent`
does not get personal keys.

## Generate or import a key

To start with a new key, generate it inside Transit:

```sh
certssh keys generate work
```

The default is Ed25519. For RSA, use `certssh keys generate work -type rsa-3072`
(`rsa-2048` and `rsa-4096` also work). Pick an unused name of 1–64 lowercase
letters or digits, with `-` and `_` allowed inside the name.

If you already have a key, skip generation and import it once on a trusted
machine. For 1Password, use your item's private key
[secret reference](https://www.1password.dev/cli/secret-reference-syntax#ssh-format-parameter)
and request OpenSSH format:

```sh
op read 'op://Private/Work SSH/private key?ssh-format=openssh' | certssh keys import work -
```

Or run `certssh keys import work ~/.ssh/id_ed25519` with a private key file.
The same key types apply. Supply up to 1 MiB via a file or stdin (`-`);
encrypted keys need a terminal for the passphrase prompt. certssh reads the
private key locally and wraps it for Transit. Import leaves the original
copy usable. Check the fingerprint against the original and test access
before retiring that copy or disabling the old agent.

## Connect

```sh
certssh keys list                 # refresh and show names, types and fingerprints
certssh keys public work          # print the OpenSSH public key
ssh-add -l                        # fingerprints visible through the agent (-L for public keys)
```

Put the public key in the remote account's `~/.ssh/authorized_keys` or
register it with the service. Then use plain `ssh` or Git over SSH. The
agent offers personal keys in index order after a matching certificate and
before upstream keys, skipping duplicates. There are no per-host mappings
for personal keys. `agent.offer_upstream_on_match: false` offers only the
certificate when one matches.

With many keys, the server may reach `MaxAuthTries` before seeing the right
one. Save just the **public** key with
`certssh keys public work > ~/.ssh/work.pub` and select it in `~/.ssh/config`:

```sshconfig
Host git.example.com
    IdentitiesOnly yes
    IdentityFile ~/.ssh/work.pub
```

OpenSSH matches the public key to the agent and asks it to sign. Use OpenSSH
8.9 or newer: certssh only signs SSH authentication requests bound to a
direct session. Forwarded agents (even with `allow_forwarded`), unbound
signing requests and Git commit signing cannot use personal keys.

The agent refreshes the list on use after 60 seconds. Run `certssh keys list`
to pick up changes from another machine immediately. If your session expires,
run `certssh login` again. On Windows, a direct connection can try a silent
WAM login.

## Hide or restore a key

```sh
certssh keys remove work          # hide from the index on all devices
certssh keys add work             # re-enrol the existing Transit key
```

**Removal is not revocation.** The key remains in Transit and its name stays
taken. If creation succeeded but saving the index failed, use `keys add`
after verifying the key's fingerprint with your administrator.

## Backend setup

Use a dedicated Transit mount and a KV v2 mount. For new mounts, run these
commands from the repository root (substitute `vault` for `bao` on Vault):

```sh
bao secrets enable -path=ssh-keys transit
bao secrets enable -path=secret kv-v2
bao policy write certssh-personal examples/personal.hcl
```

Adapt the mount names in the [example policy](../examples/personal.hcl) and
client configuration together. Attach the policy only to human auth roles.
Keep unattended roles separate and check that no other policies grant them
access to these paths. certssh reads `entity_id` from
`auth/token/lookup-self`; a token without an entity
cannot use personal keys. Link each person's WAM and OIDC aliases to the
same backend entity **before** enrolment. Matching email addresses alone
do not make two entities share keys.

- `secret/data/certssh/users/<entity_id>` holds one private KV v2 index,
  e.g. `{"version":1,"keys":["work","personal"]}`. It stores up to 64 names,
  never private key material. No `LIST` access is needed.
- `ssh-keys/keys/<entity_id>-<name>` holds the owner's Transit key. certssh
  rejects derived keys, exportable keys and keys that allow plaintext
  backups. There is no private key download in certssh.

The example limits access to each owner's prefix. Its trailing `*` allows
users to choose names but also matches nested paths such as `/rotate` and
`/import_version`, subject to the parameter rules. For tighter control, use
exact paths for each approved name, e.g. `ssh-keys/keys/{{identity.entity.id}}-work`
and `ssh-keys/sign/{{identity.entity.id}}-work`. Grant `update` on the key's
exact `/import` path and read access to `ssh-keys/wrapping_key` only if you
allow import. Keep the parameter restrictions and omit the wildcard grants.

The SSH restrictions apply to the local agent. A token with Transit sign
permission can call the API directly to sign arbitrary data, even for a
key removed from the index. Protect session tokens accordingly.

To **revoke** access, use OpenBao or Vault to deny signing, revoke affected
tokens and prevent fresh grants. Remove the public key from every server and
service that trusts it, especially if copies exist outside Transit. An
administrator can permanently destroy a key by setting `deletion_allowed`
on its Transit `/config` endpoint and deleting the key in OpenBao or Vault.
