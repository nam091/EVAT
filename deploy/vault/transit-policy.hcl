# Vault policy for the SAC backend application token (AppRole).
# Only the backend service account receives this policy.
# PLATFORM_ADMIN operators MUST NOT be granted transit/decrypt/sac-tm-kek.
path "transit/encrypt/sac-tm-kek" {
  capabilities = ["update"]
}

path "transit/decrypt/sac-tm-kek" {
  capabilities = ["update"]
}

path "transit/keys/sac-tm-kek" {
  capabilities = ["read"]
}
