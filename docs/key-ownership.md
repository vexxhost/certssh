# Set up claim ownership

Use this setup for [human key management](personal-keys.md) across login
methods and optional [delegation](delegated-keys.md). One role per login
method serves all eligible users. Human OIDC, Windows WAM and agent OIDC
use **separate auth mounts and entities**. Don't merge their aliases.

For example, Entra issues the same object ID (`oid`) for one person in a
tenant. On each mount the backend verifies the token and uses that ID twice:

- `claim_mappings` copies it into token metadata. certssh reads `meta.oid`
  from `auth/token/lookup-self` to construct paths. Missing or invalid values
  fail closed; there is no fallback to `entity_id`.
- `user_claim` sets the alias **name**. The backend independently expands
  `{{identity.entity.aliases.ACCESSOR.name}}` in the ACL. Never use mutable
  alias metadata or let callers set aliases, token metadata or policies.

Require the same immutable, unique, nonzero lowercase UUID claim on **every
role on a mount**. A different `user_claim` could collide with an existing alias.
Variable-length names can overlap in the `<uuid>-*` prefix; don't use email,
usernames or arbitrary subjects. Another issuer can use a different UUID
claim; map it to an ASCII identifier (`[A-Za-z_][A-Za-z0-9_]*`) such as
`owner_id` and set `field` to that name on both clients. Use separate storage
mounts for each tenant and ownership scheme, even if the IDs look globally
unique.

## Configure the mounts

The following OpenBao example uses single-tenant Entra applications. For
human login on Vault use `vault` in place of `bao`. The agent example
requires OpenBao with `callback_mode=direct`. If only setting up human
access, skip the agent mount, policy and role.

Register these exact web redirects on the respective applications:

- `entra`: `http://localhost:8250/oidc/callback` (browser on the workstation).
- `agents`: `https://openbao.example.com:443/v1/auth/agents/oidc/callback`
  (browser reaches OpenBao; use its external hostname and explicit port).

Substitute your tenant ID, app IDs, paths to protected client secret files
and eligible group IDs throughout. Include `oid`, `tid` and group IDs in
ID tokens. Pin discovery and issuer to one tenant, and check audience,
tenant and membership on each role.

```sh
bao secrets enable -path=ssh-keys-v2 transit
bao secrets enable -path=certssh-index-v2 kv-v2
issuer=https://login.microsoftonline.com/TENANT_ID/v2.0
bao auth enable -path=entra oidc
bao write auth/entra/config oidc_discovery_url="$issuer" bound_issuer="$issuer" \
  oidc_client_id=HUMAN_APP_ID oidc_client_secret=@/path/to/human-secret
bao auth enable -path=agents oidc
bao write auth/agents/config oidc_discovery_url="$issuer" bound_issuer="$issuer" \
  oidc_client_id=AGENT_APP_ID oidc_client_secret=@/path/to/agent-secret
bao auth list
```

## Install the ACLs

From the source tree, replace `ACCESSOR` in the [human](../examples/personal-claims.hcl)
and [agent](../examples/delegated.hcl) policies with the **auth accessor**
from `bao auth list` for that login. For example, if `entra/` and `agents/`
have accessors `auth_oidc_ab12cd34` and `auth_oidc_ef56ab78` respectively:

```sh
sed 's/ACCESSOR/auth_oidc_ab12cd34/g' examples/personal-claims.hcl | bao policy write certssh-personal-entra -
sed 's/ACCESSOR/auth_oidc_ef56ab78/g' examples/delegated.hcl | bao policy write certssh-delegated -
```

For [WAM](intune.md#5-personal-ssh-keys-optional), install another copy of
the human policy with the JWT accessor, e.g. `auth_jwt_ab12cd34`, under a
distinct name. Match any custom storage mount names in every ACL and client.
The delegated policy has a fixed name; use separate policy namespaces or
servers for separate tenants.

Both policies allow token lookup and self-revocation, reading the owner's
KV index and public Transit metadata, and signing. Neither needs `list`.
Only humans can write the index, create or import keys. The human `keys/`
wildcard includes nested paths such as `/rotate` and `/import_version`;
parameter restrictions alone don't prevent rotation. Review inherited,
group and default policies too. Keep agent identities free of human,
certificate, token creation and unrelated grants.

## Configure roles

```sh
bao write auth/entra/role/keys - <<'EOF'
{
  "role_type": "oidc",
  "allowed_redirect_uris": ["http://localhost:8250/oidc/callback"],
  "bound_audiences": ["HUMAN_APP_ID"],
  "bound_claims": {"tid": "TENANT_ID", "groups": ["HUMAN_GROUP_ID"]},
  "oidc_scopes": ["profile"],
  "user_claim": "oid", "claim_mappings": {"oid": "oid"},
  "token_policies": ["certssh-personal-entra"]
}
EOF

bao write auth/agents/role/keys - <<'EOF'
{
  "role_type": "oidc", "callback_mode": "direct",
  "allowed_redirect_uris": ["https://openbao.example.com:443/v1/auth/agents/oidc/callback"],
  "bound_audiences": ["AGENT_APP_ID"],
  "bound_claims": {"tid": "TENANT_ID", "groups": ["DELEGATION_GROUP_ID"]},
  "oidc_scopes": ["profile"],
  "user_claim": "oid", "claim_mappings": {"oid": "oid"},
  "token_policies": ["certssh-delegated"], "token_no_default_policy": true,
  "token_ttl": "30m", "token_max_ttl": "24h", "token_explicit_max_ttl": "24h"
}
EOF
```

Issue `certssh-delegated` directly on this role only. A group policy won't
satisfy certssh's check. Require human approval at the provider; the client
cannot enforce how a bearer token was obtained. The explicit maximum caps
lifetime even across renewals. The raw token permits **arbitrary signatures
with all present and future keys under that owner prefix**, including keys
absent from the index. Use backend audit logs to track direct calls.

## Choose a delegation window

**Before raising the maximum above 30 minutes**, upgrade the CLI and restart
the running agent on every delegated machine with v0.9.0 or later. Older
clients reject delegated keys based on the explicit maximum, even when the
initial lease is short. Human-only workstations need no change.

The example starts with 30 minutes and allows [one-time requests](delegated-keys.md#request-a-lease-for-one-login)
up to 24 hours. Check `bao read sys/auth/agents/tune` for a lower mount cap.
Set both maxima to your trust window: **any holder** of a live token with
`auth/token/renew-self` can renew it until the explicit maximum from issuance.
To retain fixed 30-minute leases, use `30m` for all three fields and omit
`auth/token/renew-self` from the delegated ACL. Revoke outstanding tokens
by accessor when rolling back; a role change alone does not revoke them.

## Verify isolation

Enrol a test key as a human. Compare `certssh keys owner` and
`certssh keys list` across login methods and after agent approval: the UUID
and fingerprints must match even though entity IDs differ. A second user
must get a different UUID and cannot see the first user's keys.
Check backend permissions too: deny cross-owner reads and signing, deny
index and key changes to delegated tokens, and deny all key access to
ordinary agents. Test [revocation](delegated-keys.md#revoke-access) before
rolling out.
