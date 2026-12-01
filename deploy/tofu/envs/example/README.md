# Example environment

A production-shaped OpenTofu environment for one sigillr instance, including one in a DMZ. Copy
this directory, set the variables (`terraform.tfvars.example`), choose a state backend, then:

```sh
tofu init
tofu apply -var image_tag=<release>
```

It calls `deploy/tofu/modules/sigillr`, which applies the plain manifests of `deploy/k8s`: the
namespace, the ConfigMap, the registry volume, the migration Job (which must complete first), then
the Deployment and the Service. Nothing has a default instance, domain or upstream: you name yours.

## What you provide

The environment creates nothing outside the cluster. Before the first apply:

| What | Settings it needs |
|---|---|
| DNS for both names (`dns_names` output) | both resolve to your load balancer or TLS-passthrough ingress in front of Service `sigillr` (port 443); the service ends its own TLS |
| A server certificate for each name | Secret `tls_secret_name` (`tls.crt`, `tls.key`, `client-ca.crt`) for `public_origin`; Secret `login_tls_secret_name` (`tls.crt`, `tls.key`) for `login_origin`; cert-manager can issue both |
| PostgreSQL 17 | `SIGILLR_INDEX_DATABASE_URL` and `SIGILLR_PRIVATE_DATABASE_URL` in Secret `database_url_secret` |
| The database's CA certificate | ConfigMap `database_ca_configmap` (default `sigillr-db-ca`; key `ca.crt`, shape: `deploy/k8s/secrets.example.yaml`): this example sets `database_tls = "verify-full"`, so Sigillr verifies PostgreSQL's server certificate against it. Leave `database_tls` at `"off"` only for a database on a network you alone control |
| The other secrets | `SIGILLR_CSRF_KEY` and `SIGILLR_SEAL_KEY` (32 random bytes each, base64: `openssl rand -base64 32`) and `registry-signing-key` (an unencrypted OpenSSH Ed25519 key) in the same Secret, each mounted as a file. Or let the module make them (second Secret `sigillr-generated`): `generate_secrets` for the form-token key, and `generate_seal_key` and `generate_registry_signing_key` for the other two, which need encrypted state (see A state backend). All off by default |
| A Transit engine (OpenBao or Vault) | two-factor, recovery codes and passkeys: `transit_addr` (`https://`), its token in Secret `transit_secret_name` (key `token`, default `sigillr-transit`) kept fresh, and its CA in ConfigMap `transit_ca_configmap` (key `ca.crt`) unless it chains to a public CA. Without it the plan warns and those pages answer "not available"; see the guide's running page, "The Transit engine" |
| The audit bucket | an S3-compatible bucket with object lock, or `audit_store = true` and Secret `sigillr-audit-store` (see the running page) |
| The registry pins | `registry_allowed_signers`: the registry signing key's public line, `sigillr namespaces="git,sigillr-op" ssh-ed25519 …`, taken out of band (for example from the registry's root `.sigillr/allowed_signers`). The migration Job fetches the public registry from your instance through Service `sigillr` and verifies it against these pins; keep a rotated key's old line while its commits are in the copy. `sync_ca_pem` only when your certificate is from a private CA (empty: system roots) |
| The migration Job's claim | `sigillr-migrate-copy`, its own volume for the verified copy (public data only, never the server's volume): `migrate_copy_size` (default `2Gi`) and `migrate_copy_storage_class` (empty: the cluster default) |
| A state backend | add a `backend` block to `main.tf`. The state holds no secret value unless a generation switch is on; then it holds the generated values (the form-token key; the sealing key and the signing key's private half). The two high-value keys are made only with state encryption: uncomment the `encryption` block in `main.tf` (`enforced = true` for state and plan), set `TF_VAR_state_passphrase` and `state_encryption_configured = true`. Keep the state private either way |

The Secrets' shape is `deploy/k8s/secrets.example.yaml`; never apply that file as is.

## Rolling back

`tofu apply -var image_tag=<previous release>`.
