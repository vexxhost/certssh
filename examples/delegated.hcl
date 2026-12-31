# Name this policy certssh-delegated. Replace ACCESSOR with the auth mount
# accessor of the dedicated agent login. Its user_claim must be the same
# immutable UUID as the mapped metadata field, from one trusted tenant.
path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/revoke-self" {
  capabilities = ["update"]
}

# Allow login -ttl. Any holder can renew up to the role's explicit maximum.
path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "certssh-index-v2/data/certssh/users/{{identity.entity.aliases.ACCESSOR.name}}" {
  capabilities = ["read"]
}

path "ssh-keys-v2/keys/{{identity.entity.aliases.ACCESSOR.name}}-*" {
  capabilities = ["read"]
}

# The prefix covers all the owner's keys, not just those in the index.
# A client holding the token can sign arbitrary data directly through Transit.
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
