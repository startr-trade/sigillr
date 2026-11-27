# OpenID Connect

sigillr is an OpenID Connect provider. Its ID tokens say only who issued them (`iss`, the
instance) and who logged in (`sub`, the user_id); there is no profile, email or phone claim.
Login is by the certificate the person registered. This page covers what a client needs to
find the provider and how an operator registers clients. The login and token flows arrive in a
later release.

## Discovery

A client finds every endpoint in the discovery document on the public host:

```text
https://<public host>/.well-known/openid-configuration
```

For the public instance this is `https://sigillr.provr.dev/.well-known/openid-configuration`.
It advertises:

- the authorisation code flow only (`response_types_supported: ["code"]`), with PKCE `S256`;
- the `authorization_code` and `refresh_token` grants, and the `openid` and `offline_access`
  scopes;
- ES256 and RS256 signatures (never `none` or a shared-secret `HS*` algorithm);
- client authentication by `none` (public clients), `private_key_jwt`, `tls_client_auth` or
  `self_signed_tls_client_auth`. Shared client secrets are not offered.

The authorisation endpoint and the mTLS endpoint aliases live on the certificate host
(`SIGILLR_CERT_ORIGIN`), since that is where a person's certificate is asked for. Every URL in
the document follows `SIGILLR_PUBLIC_ORIGIN` and `SIGILLR_CERT_ORIGIN`.

The token-signing keys are published at `https://<public host>/oauth2/jwks.json`. Both
documents may be cached for an hour, and any origin may read them.

## Registering a client

A client is **confidential** when it authenticates at the token endpoint (`private_key_jwt`,
`tls_client_auth` or `self_signed_tls_client_auth`) and **public** when it does not (`none`:
browser and native apps, which use PKCE). The rules for every client:

- `client_name` is required, at most 64 characters, and may not contain an email address or a
  phone number: the consent screen shows it.
- Redirect URIs match exactly. They are `https`, or `http` only on the loopback address
  `127.0.0.1`, where any port is accepted (RFC 8252). No wildcard, no fragment.
- `private_key_jwt` and `self_signed_tls_client_auth` need `jwks`, with EC P-256 or RSA keys
  of at least 2048 bits. `tls_client_auth` needs `tls_client_auth_subject_dn`.
- `grant_types` is a subset of `authorization_code` and `refresh_token`, and `response_types`
  is `["code"]`. `id_token_signed_response_alg` is `ES256` (the default) or `RS256`.
- Members sigillr does not know are dropped.

### By file

The operator lists clients in a YAML file and points `SIGILLR_CLIENTS_FILE` at it (on
Kubernetes, a ConfigMap). The file is read at start; a change takes effect at the next start. An
invalid entry stops the start, naming the entry and the member.

```yaml
clients:
  - client_id: koshr
    client_name: Koshr
    client_type: confidential
    token_endpoint_auth_method: self_signed_tls_client_auth
    redirect_uris: [https://koshr.provr.dev/oidc/callback]
    jwks: {keys: [{kty: EC, crv: P-256, x: "…", y: "…"}]}
    id_token_signed_response_alg: ES256
    grant_types: [authorization_code, refresh_token]
    allowed_resources: [https://koshr.provr.dev]
```

`client_type` may be left out; if given, it must agree with the authentication method.
`allowed_resources`, the audiences the client may ask access tokens for, is read only from this
file.

### By Dynamic Client Registration

A client can register itself (RFC 7591) with an initial access token from the operator:

```sh
sigillr oidc new-initial-token
```

prints a token (`sgr_iat_…`) and its SHA-256. The operator adds the hash to
`SIGILLR_DCR_INITIAL_TOKEN_HASHES` (comma-separated, from a Kubernetes Secret) and gives the
token to the client's operator. Only the hash is stored. The client then sends its metadata:

```sh
curl -X POST https://sigillr.provr.dev/oauth2/register \
  -H 'Authorization: Bearer sgr_iat_…' -H 'Content-Type: application/json' \
  -d '{"client_name": "My app", "token_endpoint_auth_method": "none",
       "redirect_uris": ["https://app.example/callback"]}'
```

The answer is `201` with a new `client_id` (`dcr_…`), `client_id_issued_at` and the metadata as
stored. No secret is ever issued. Refused metadata answers `400` with `invalid_client_metadata`
or `invalid_redirect_uri`; a missing or unknown token answers `401`. A registered client cannot
be changed through the API; the operator disables one by setting `disabled_at` on its row.

## Signing keys

The provider signs with one ES256 (P-256) and one RS256 (RSA, `SIGILLR_OIDC_RSA_BITS`, 2048 by
default) key. Their private halves are sealed at rest with `SIGILLR_SEAL_KEY` and never leave
the private store unsealed.

They rotate on a fixed schedule (ADR-0003), checked hourly:

- each key signs for `SIGILLR_OIDC_KEY_LIFETIME` (90 days);
- the next key is published in the JWKS `SIGILLR_OIDC_KEY_PREPUBLISH` (7 days) before it signs,
  so verifiers that cache the JWKS already have it;
- an old key stays in the JWKS for `SIGILLR_OIDC_KEY_OVERLAP` (14 days) after it stops signing,
  then its private half is erased.

At the very first start there is no lead time: the first keys sign at once.

```sh
sigillr oidc keys list
```

prints each key's kid, algorithm, when it is published, signs from, signs until and retires, and
its state (`next`, `signing`, `overlap`, `retired` or `compromised`).

```sh
sigillr oidc keys compromise <kid>
```

drops the key from the JWKS at once, makes a replacement sign from now, and revokes every
authorisation that obtained tokens while the key was signing. It prints how many it revoked.
Both commands read the same configuration as `sigillr serve`.
