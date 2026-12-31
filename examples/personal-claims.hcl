# Install one policy per human auth mount. Replace ACCESSOR with its mount
# accessor. Set user_claim and the mapped owner field to the same immutable
# UUID claim. Only trust a single tenant for this pair of storage mounts.
path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/revoke-self" {
  capabilities = ["update"]
}

path "certssh-index-v2/data/certssh/users/{{identity.entity.aliases.ACCESSOR.name}}" {
  capabilities = ["create", "read", "update"]
}

path "ssh-keys-v2/wrapping_key" {
  capabilities = ["read"]
}

# This prefix also permits the owner to rotate their keys. Do not grant LIST.
path "ssh-keys-v2/keys/{{identity.entity.aliases.ACCESSOR.name}}-*" {
  capabilities = ["read", "create", "update"]
  allowed_parameters = {
    "type"                   = ["ecdsa-p384", "ed25519", "rsa-2048", "rsa-3072", "rsa-4096"]
    "exportable"             = [false]
    "allow_plaintext_backup" = [false]
    "ciphertext"             = []
    "hash_function"          = ["SHA256"]
  }
}

path "ssh-keys-v2/sign/{{identity.entity.aliases.ACCESSOR.name}}-*" {
  capabilities = ["update"]
  required_parameters = ["input", "key_version"]
  allowed_parameters = {
    "input"               = []
    "key_version"         = []
    "hash_algorithm"      = ["sha2-256", "sha2-384", "sha2-512"]
    "signature_algorithm" = ["pkcs1v15"]
  }
}
