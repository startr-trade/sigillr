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
| The other secrets | `SIGILLR_CSRF_KEY` and `SIGILLR_SEAL_KEY` (32 random bytes each, base64: `openssl rand -base64 32`) and `registry-signing-key` (an unencrypted OpenSSH Ed25519 key) in the same Secret, each mounted as a file |
| The audit bucket | an S3-compatible bucket for the audit sink, set up as its settings describe |
| A state backend | add a `backend` block to `main.tf`; state holds no secret values, but keep it private |

The Secrets' shape is `deploy/k8s/secrets.example.yaml`; never apply that file as is.

## Rolling back

`tofu apply -var image_tag=<previous release>`.
