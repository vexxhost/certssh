# Personal SSH keys

For a host or Git service that accepts ordinary public keys, keep the private
key in OpenBao or Vault Transit. Any machine where you log in as the same
person can use it. Each signature needs a live connection to the backend.

## Enable personal keys

After an administrator [sets up claim ownership](key-ownership.md),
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
      human: {method: oidc, mount: entra, role: keys}
    ca: {host: "-"}                 # omit this line if you use a host CA
    personal_keys:
      transit_mount: ssh-keys-v2
      index_mount: certssh-index-v2
      owner: {source: token_metadata, field: oid}
```

Run `certssh login` and complete sign-in in your local browser. Check
`certssh keys owner`: it prints `owner: <uuid>` from the live token.
`field` names the mapped metadata field; you never supply a user's ID.
Only the current context's human session can manage personal keys.
`certssh use` switches contexts. An agent login cannot use
`personal_keys`; [delegated keys](delegated-keys.md) require a separate
grant and `delegated_keys` configuration.

## Generate or import a key

To start with a new key, generate it inside Transit:

```sh
certssh keys generate work
```

The default is ECDSA P-384 (`ecdsa-p384`). For another type, add `-type ed25519`,
`rsa-2048`, `rsa-3072` or `rsa-4096`. Existing keys of every type keep working.
Pick an unused name of 1–64 lowercase letters or digits, with `-` and `_`
allowed inside the name; for a P-384 key, at most 60. Names cannot start with
`v2--`, which certssh uses in the [index](#backend-setup).

Policies installed for certssh v0.9 or earlier refuse P-384. Update them from the
[current examples](key-ownership.md#install-the-acls), which add `ecdsa-p384` to
`type` and `sha2-384` to `hash_algorithm`, including in the delegated policy.

You can move to P-384 one server at a time. The agent offers all your keys, so a
server that knows only your Ed25519 or RSA key still accepts it. Add the P-384
public key next to the old one, and remove the old one when every server has both.

certssh v0.9 cannot use P-384 keys. On machines that still run it, the agent keeps
offering your Ed25519 and RSA keys and leaves the P-384 ones out. Upgrade certssh
and restart the agent there to use them. A key of a type that is newer than your
certssh is skipped in the same way, with a warning in `certssh status` and
`certssh keys list`.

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

Use the [administrator guide](key-ownership.md) for the mounts and policies.
With its example paths:

- `certssh-index-v2/data/certssh/users/<uuid>` holds one private KV v2 index,
  e.g. `{"version":1,"keys":["work","personal"]}`. It stores up to 64 names,
  never private key material. No `LIST` access is needed. A P-384 key named
  `new` is listed as `v2--new`, because v0.9 offers no keys at all when it finds
  one it cannot read, and skips a name that has no Transit key. Its Transit key is
  still `<uuid>-new`. Write the prefix too if you edit an index by hand. If your
  policy lists exact key paths, v0.9 also needs `read` on `<uuid>-v2--new`.
- `ssh-keys-v2/keys/<uuid>-<name>` holds the owner's Transit key. certssh
  rejects derived keys, exportable keys and keys that allow plaintext
  backups. There is no private key download in certssh.

The SSH restrictions apply to the local agent. A token with Transit sign
permission can call the API directly to sign arbitrary data, even for a
key removed from the index. Protect session tokens accordingly.

To **revoke** access, use OpenBao or Vault to deny signing, revoke affected
tokens and prevent fresh grants. Remove the public key from every server and
service that trusts it, especially if copies exist outside Transit. An
administrator can permanently destroy a key by setting `deletion_allowed`
on its Transit `/config` endpoint and deleting the key in OpenBao or Vault.

## Migrate from entity IDs

Existing v0.7 human setups can keep their mounts and [entity policy](../examples/personal.hcl).
Omitting `owner` or setting `owner: {source: entity_id}` uses the token's
backend entity ID. In this mode human logins need the same entity to share
keys, and delegation is unavailable.

Switching owner source changes the key paths. It doesn't move keys or rename
the index. Never mix entity IDs and provider UUIDs in the same mounts.

1. Upgrade clients and running agents to v0.8.0 or later. Keep the old
   context available while setting up a new context with fresh mounts and
   [claim policies](key-ownership.md).
2. Log in as a human in the new context. Reimport from a trusted original
   if available. For a key generated in Transit without an external copy,
   generate a replacement and register its public key alongside the old one.
   Copying the KV index alone cannot transfer a private key.
3. Verify owner IDs, fingerprints and real SSH access with each login
   method. Retire superseded public keys, revoke old tokens and remove old
   permissions once all clients have switched.
