# Sigstore

## What you get

A person signs an artefact with Sigstore by logging in to a Sigillr instance, the way they log in
anywhere else: with their registered certificate. Fulcio, Sigstore's certificate authority, issues
a short-lived signing certificate that names the person's user_id and the instance. Anyone can
then ask the instance which identity such a certificate names, and that identity's status.

Sigillr does not run Fulcio or Rekor. A Fulcio operator adds Sigillr as an OpenID Connect issuer;
this page is for that operator, and for the Sigillr operator who resolves certificates.

## Register the signing client in Sigillr

Fulcio's users sign with a public client: client id `sigstore`, token endpoint authentication
`none` (PKCE with `S256`), the code grant only, and a redirect URI on `127.0.0.1`, the loopback
port the signing tool listens on (any port is accepted). cosign asks for the scopes `openid
email`; Sigillr ignores `email` and issues only `iss` and `sub`. Register the client as an entry
in the operator's clients file (`SIGILLR_CLIENTS_FILE`, see [OpenID Connect](oidc.md)).

cosign's sign-in sends no DPoP proof, so the entry carries `dpop_exempt: true`: the client gets
its ID token without a proof, and its access token is unbound, so no resource server, userinfo
included, accepts it. Only the clients file can grant this, only to a public client without the
`refresh_token` grant.

```yaml
clients:
  - client_id: sigstore
    client_name: Sigstore
    client_type: public
    token_endpoint_auth_method: none
    redirect_uris: [http://127.0.0.1/auth/callback]
    grant_types: [authorization_code]
    dpop_exempt: true
```

## Add Sigillr to Fulcio

Add one entry to Fulcio's `oidc-issuers`. The [sample configuration](examples/fulcio-config.yaml)
is the entry for sigillr.provr.dev; for another instance, use its own origin:

```yaml
oidc-issuers:
  https://sigillr.provr.dev:
    issuer-url: https://sigillr.provr.dev
    client-id: sigstore
    type: username
    subject-domain: sigillr.provr.dev
```

`subject-domain` is the host of the issuer, without a port. Fulcio writes the identity into the
certificate as a `username` name of the form `<user_id>!<subject-domain>`, for example
`alice!sigillr.provr.dev`, and the issuer into its OIDC issuer extension. A Fulcio that does not
trust the instance's TLS certificate through the system roots also needs `ca-cert`, the PEM of
the CA that issued it.

## Public and private instances

**Public instance.** Signatures go through the public Sigstore service once it lists Sigillr as
an issuer; the operator of the public instance (Provr) makes that request. Signatures then verify
everywhere with no setup.

**Private instance.** A private Fulcio and Rekor, run by Provr or by the operator, trust the
instance. Verifiers install that Fulcio's trust root, and signing never reaches the public log.

## Sign and verify with cosign

cosign 3 takes the OIDC provider from a signing config, beside Fulcio, Rekor and the TSA; it
refuses `--oidc-issuer` next to `--signing-config`. Name Sigillr in the config once:

```sh
cosign signing-config create \
  --oidc-provider "url=https://sigillr.provr.dev,api-version=1,start-time=2026-12-01T00:00:00Z,operator=sigillr.provr.dev" \
  --fulcio "url=https://fulcio.example,api-version=1,start-time=2026-12-01T00:00:00Z,operator=example" \
  --rekor "url=https://rekor.example,api-version=2,start-time=2026-12-01T00:00:00Z,operator=example" \
  --rekor-config ANY \
  --tsa "url=https://tsa.example/api/v1/timestamp,api-version=1,start-time=2026-12-01T00:00:00Z,operator=example" \
  --tsa-config ANY --out signing_config.json
```

Then sign and verify:

```sh
cosign sign-blob --signing-config signing_config.json --oidc-client-id sigstore \
  --oidc-redirect-url http://127.0.0.1:0/auth/callback --bundle artifact.sigstore.json artifact
cosign verify-blob --bundle artifact.sigstore.json --use-signed-timestamps \
  --certificate-oidc-issuer https://sigillr.provr.dev \
  --certificate-identity 'alice!sigillr.provr.dev' artifact
```

The signing step opens a browser for the login. Verification checks the signature, the log entry
and the identity; it does not ask Sigillr anything.

A bundle over a git commit object also gives a trusted time for membership: `sigillr
verify-commit --org <org> --sigstore-bundle <file>`, with your Rekor key or TSA root (see
[Verifying git commits](verifying-git-commits.md#membership-of-an-organisation)).

## Resolve a certificate

`POST /v1/sigstore/resolve` takes the signing certificate and answers the identity it names:

```sh
curl -s https://sigillr.provr.dev/v1/sigstore/resolve -H 'Content-Type: application/json' \
  -d "{\"certificate\": $(jq -Rs . < signing-cert.pem)}"
```

```json
{"user_id": "alice", "status": "active", "proofing": "self_asserted",
 "issuer": "https://sigillr.provr.dev", "not_before": "2026-06-01T10:00:00Z",
 "not_after": "2026-06-01T10:10:00Z", "registry_commit": "…"}
```

The certificate must chain to a root in `SIGILLR_SIGSTORE_ROOTS` at the moment it was issued, be a
code-signing certificate, name this instance as its issuer, and carry exactly one `username` name
for this host. A disabled identity answers `200` with `status: disabled`. Errors are problem
documents: `400 invalid_request`, `413 request_too_large`, `422 certificate_not_accepted` with a
`reason` (`not_code_signing`, `untrusted_chain`, `wrong_issuer` or `no_identity_in_san`),
`404 identity_not_found`, and `501 sigstore_not_configured` while no roots are set. Answers are
never cached. The gRPC method `ResolveSigstore` answers the same.

The roots are the one input that must be right: for the public instance, the public Fulcio root
and intermediates from Sigstore's trust root; for a private one, that Fulcio's. The start-up log
names each root and its SHA-256, so compare them with the published ones.

## Troubleshooting

- The issuer URL in Fulcio must equal Sigillr's issuer, `SIGILLR_PUBLIC_ORIGIN`, byte for byte:
  no trailing slash, the same port.
- Keep the clocks of Fulcio, Sigillr and the signer within a minute of each other.
- An `invalid_redirect_uri` at login means the signing tool's redirect URI is not the registered
  one: it must be on `127.0.0.1` with the registered path.
- An `invalid_dpop_proof` from the token endpoint means the client entry lacks
  `dpop_exempt: true`.
