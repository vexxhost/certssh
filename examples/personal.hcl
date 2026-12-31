# Attach only to human identities. Use a dedicated Transit mount at ssh-keys
# and KV v2 at secret. WAM and OIDC aliases must map to the same entity.
# Review all policies on the token: broader grants can undo these restrictions.
path "auth/token/lookup-self" {
  capabilities = ["read"]
}

# Only the user's own index. KV v2 ACLs cannot enforce its schema or contents.
path "secret/data/certssh/users/{{identity.entity.id}}" {
  capabilities = ["create", "read", "update"]
}

# Public key for wrapping imported material locally.
path "ssh-keys/wrapping_key" {
  capabilities = ["read"]
}

# This prefix covers arbitrary names AND nested paths, including /import,
# /rotate, /import_version and /config on the user's own keys. Parameter
# filters prevent enabling export, plaintext backup or deletion, but cannot
# prevent rotation or enforce defaults for omitted parameters. To prohibit
# other nested operations, replace this rule with exact paths per approved
# name (e.g. ...-work and ...-work/import) and omit /import if not needed.
path "ssh-keys/keys/{{identity.entity.id}}-*" {
  capabilities = ["read", "create", "update"]
  allowed_parameters = {
    "type"                   = ["ecdsa-p384", "ed25519", "rsa-2048", "rsa-3072", "rsa-4096"]
    "exportable"             = [false]
    "allow_plaintext_backup" = [false]
    "ciphertext"             = []
    "hash_function"          = ["SHA256"]
  }
}

# A token holder can sign arbitrary inputs directly. Session binding is an
# agent check; removing a name from the index does not revoke signing access.
path "ssh-keys/sign/{{identity.entity.id}}-*" {
  capabilities = ["update"]
  required_parameters = ["input", "key_version"]
  allowed_parameters = {
    "input"               = []
    "key_version"         = []
    "hash_algorithm"      = ["sha2-256", "sha2-384", "sha2-512"]
    "signature_algorithm" = ["pkcs1v15"]
  }
}
