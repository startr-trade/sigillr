# OpenID Connect

sigillr is an OpenID Connect provider. Its ID tokens say only who issued them (`iss`, the
instance) and who logged in (`sub`, the user_id); there is no profile, email or phone claim.
Login is by the certificate the person registered. This page covers what a client needs to
find the provider, how an operator registers clients, and how an application logs people in.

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
- `post_logout_redirect_uris`, where the end-session endpoint may send the person back, match
  exactly (no port relaxation). They are `https`, or `http` on `127.0.0.1` only for a
  confidential client. No wildcard, no fragment.
- `require_pushed_authorization_requests: true` makes the authorisation endpoint refuse this
  client's requests that were not pushed (default `false`).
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

`dpop_exempt: true`, also read only from this file, lets a public client that cannot send DPoP
proofs (cosign, see [Sigstore](sigstore.md)) exchange its code without one. It gets its ID token
and an access token with no `cnf`, of `token_type` `Bearer`, which every resource server refuses;
a proof it does send still binds the token. The member is refused on a confidential client and
beside the `refresh_token` grant, and Dynamic Client Registration drops it.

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

## Logging in with Sigillr from your application

sigillr offers one flow: the authorisation code flow with PKCE (`S256` only). There is no
implicit or hybrid flow, no shared client secret, and no bearer token: every access token is
bound to the client that obtained it.

### 1. Read the discovery document

Take every URL from `/.well-known/openid-configuration` on the public host, never from a
hard-coded list. The authorisation endpoint is on the certificate host, because that is where
the person's browser presents its certificate. Confidential clients use the endpoints in
`mtls_endpoint_aliases`.

### 2. Send the person to the authorisation endpoint

```text
GET https://login.sigillr.provr.dev/oauth2/authorize
    ?response_type=code
    &client_id=<your client id>
    &redirect_uri=<exactly one of your registered redirect URIs>
    &scope=openid
    &state=<random>
    &nonce=<random>
    &code_challenge=<base64url(SHA-256(code_verifier))>
    &code_challenge_method=S256
```

- `scope` must include `openid`, optionally with `offline_access`. Other values, such as
  `profile`, `email`, `phone` or `address`, are ignored (OpenID Connect Core §3.1.2.1): sigillr
  holds no such data, grants only `openid` and `offline_access`, and adds no claim.
- The redirect URI must match a registered one exactly.
- The person's browser logs in with their registered certificate. They see a screen naming your
  application and what it asks for, and approve or deny. A person who approved your application
  within the last 7 days is sent straight back.
- The answer is a `303` to your redirect URI with `code`, `state` and `iss`. Check that `iss` is
  the issuer (RFC 9207) and that `state` is yours.
- `prompt=none` never shows a screen: when one would be needed you get `login_required`,
  `consent_required` or `interaction_required` instead.

The code is single use and lives 60 seconds. Exchanging it twice revokes everything issued from
it.

### 3. Exchange the code

**Browser and native apps (public clients)** call `token_endpoint` on the public host with a
DPoP proof (RFC 9449) made with a key the app keeps:

```text
POST /oauth2/token
DPoP: <proof: typ dpop+jwt, htm POST, htu the token endpoint, iat, jti, your public jwk>
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=…&redirect_uri=…&client_id=…&code_verifier=…
```

The access token comes back with `token_type` `DPoP` and is bound to that key: every call with it
needs a fresh proof from the same key, with `ath` set to the token's hash.

**Servers (confidential clients)** call `mtls_endpoint_aliases.token_endpoint` on the certificate
host over mutual TLS, authenticating with `self_signed_tls_client_auth`, `tls_client_auth`, or
`private_key_jwt` together with a TLS client certificate. The access token comes back with
`token_type` `Bearer` and is bound to that certificate (RFC 8705): it is accepted only on the
mTLS aliases, over a connection with the same certificate.

### 4. The claims you get

Validate the ID token as OpenID Connect Core §3.1.3.7 says: its signature against `jwks_uri`, then
`iss`, `aud`, `exp` and `nonce`. It carries exactly:

| Claim | Value |
|---|---|
| `iss` | the issuer |
| `sub` | the person's user_id |
| `aud` | your client id |
| `exp`, `iat` | the token lives 5 minutes |
| `auth_time` | when the person logged in with their certificate |
| `nonce` | the value you sent |
| `acr` | `urn:sigillr:acr:self-asserted` or `urn:sigillr:acr:verified` |
| `amr` | `["mtls"]`, or `["mtls", "otp"]` when a second factor was entered |

The identity claims are only `iss` and `sub`. `userinfo_endpoint` answers `{"sub": "<user_id>"}`
and nothing else; call it with the bound access token (a DPoP proof, or the same TLS
certificate on the alias). The access token lives 10 minutes.

### 5. Asking for a proofing level or a second factor

- `acr_values=urn:sigillr:acr:verified` admits only identities whose proofing level is verified;
  anyone else is answered `access_denied`. With no `acr_values`, any level is accepted, and
  `acr` tells you which one the person has.
- To require a second factor, send
  `claims={"id_token":{"amr":{"essential":true,"values":["otp"]}}}`. The screen then asks for the
  6-digit code from the person's authenticator app, and `amr` is `["mtls", "otp"]`. A person
  who has no second factor set up is told that your application requires one and pointed to
  set one up; nothing is issued until they have, and with `prompt=none` you get
  `interaction_required`.

### 6. Staying signed in

To keep a person signed in while they are away, register your client with
`grant_types: [authorization_code, refresh_token]` and ask for `scope=openid offline_access`.
The person sees "stay signed in when you are away" on the screen, and the code exchange then
also returns a `refresh_token` (it starts with `srt_`).

Refresh at the same token endpoint, with the same client authentication as the exchange (a
public client sends a DPoP proof from **the same key** it logged in with):

```text
POST /oauth2/token
DPoP: <proof from the key the code was exchanged with>
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=srt_…&client_id=…
```

You may add `scope=…` to ask for fewer of the scopes granted. The answer carries a new access
token and a **new** refresh token, and no ID token:

```json
{"access_token":"…","token_type":"DPoP","expires_in":600,"refresh_token":"srt_…","scope":"openid offline_access"}
```

- **Keep only the newest refresh token.** Each one works once. Presenting one that was already
  used ends the whole authorisation, for you and for whoever else holds a copy, and the person
  must log in again. If two parts of your application share a session, let one of them refresh.
- **When it ends.** An authorisation ends after 7 days without a refresh, 30 days after login,
  or when the certificate the person logged in with expires, whichever comes first. It also ends
  when the login key is revoked or expires in the registry, when the certificate's CA revokes
  it, or when the identity is disabled: every refresh checks these again. You then get `400 invalid_grant`
  ("the authorisation has ended; log in again"); send the person through the authorisation
  endpoint again.
- **While the certificate's CA has it on hold**, a refresh answers `400 invalid_grant` ("the
  login key's certificate is on hold"), but the authorisation is **not** ended and no logout
  notice is sent. Keep the refresh token: once the CA lifts the hold, the same token refreshes
  again with no new consent. Access tokens already issued run out within 10 minutes. If the CA
  makes the hold a final revocation, the authorisation ends as above.
- **`503 temporarily_unavailable`** with `Retry-After` means sigillr could not get a fresh answer
  from the certificate's CA, or a backing service is down. Nothing was used up: retry after the
  given seconds with **the same** refresh token.
- `invalid_grant` also answers a refresh token of another client, or a proof from another DPoP
  key; `invalid_scope` a `scope` that was not granted.
- **One authorisation per person and application.** A new login of the same person to your
  client replaces the earlier one, so signing in on a second device ends the first device's
  refresh token. Log in again on the first device when it is refused.

### 7. Pushing the request first (PAR)

Instead of putting the request in the browser's address, your application may push it first
(Pushed Authorization Requests, RFC 9126), and send the browser only a reference:

```text
POST https://sigillr.provr.dev/oauth2/par
DPoP: <proof, optional>
Content-Type: application/x-www-form-urlencoded

client_id=…&response_type=code&redirect_uri=…&scope=openid&state=…&nonce=…
&code_challenge=…&code_challenge_method=S256
```

```json
{"request_uri":"urn:ietf:params:oauth:request_uri:…","expires_in":60}
```

Then send the browser to the authorisation endpoint with only `client_id` and `request_uri`:

```text
GET https://login.sigillr.provr.dev/oauth2/authorize?client_id=…&request_uri=urn:ietf:params:oauth:request_uri:…
```

- **Hosts.** Public clients push to `pushed_authorization_request_endpoint` on the public host.
  Confidential clients push to `mtls_endpoint_aliases.pushed_authorization_request_endpoint` on
  the certificate host, authenticated exactly as at the token endpoint; on the public host they
  get `invalid_request`. A `private_key_jwt` assertion may name the issuer, a token endpoint URL
  or a PAR endpoint URL as its `aud`.
- **DPoP, both ways.** A public client may bind the code to its DPoP key with a `DPoP` header on
  the push, with `dpop_jkt` in the body, or both (they must then agree). Exchange the code with
  a proof from that key. A confidential client's tokens are bound to its certificate: it sends
  neither.
- **The request is checked when pushed,** as the authorisation endpoint would, and again when
  the browser brings the reference. An error is a `400` with the usual code.
- **Lifetime and single use.** The reference expires after `expires_in` seconds
  (`SIGILLR_PAR_LIFETIME`, 60 s) and works once, only for the client that pushed it. It is used
  up when the browser arrives, before the login and the screen: after `login_required` or
  `consent_required`, push again. An unknown, expired or used reference shows the person an
  error page ("This sign-in link has expired or was already used"), never a redirect.
- **Only the pushed parameters count.** Anything else in the browser's address besides
  `client_id` and `request_uri` is ignored.
- **Requiring it.** A client registered with `require_pushed_authorization_requests: true`, or
  every client when the operator sets `SIGILLR_REQUIRE_PAR=true` (discovery then says
  `require_pushed_authorization_requests: true`), gets `invalid_request` for a request that was
  not pushed.
- A client may hold at most 1000 unused references; beyond that the push answers
  `429 slow_down` with `Retry-After`.

### 8. Ending the authorisation (logout)

Sigillr keeps no sign-in session of its own: the person logs in with their certificate on every
visit. What lasts between your application and the person is the **authorisation** (its refresh
tokens). To end it from your application, send the browser to `end_session_endpoint` on the
certificate host (RP-Initiated Logout 1.0):

```text
GET https://login.sigillr.provr.dev/oauth2/logout
    ?id_token_hint=<an ID token sigillr issued to you for this person>
    &post_logout_redirect_uri=<exactly one of your registered post_logout_redirect_uris>
    &state=<random>
```

- **What is ended.** Only your application's authorisation for that person: its refresh tokens
  stop working at once. Access tokens already issued live out their 10 minutes. The person's
  authorisations of other applications are untouched.
- **The confirmation.** The person logs in with their certificate, which must belong to the
  identity the hint names, and is asked whether to end the authorisation. They may keep it. You
  are not told which they chose.
- **The hint** is required, and is accepted after its `exp`. If you send `client_id`, it must be
  the hint's `aud`.
- **Coming back.** With a registered `post_logout_redirect_uri`, the browser comes back to it
  with your `state` and nothing else, whatever the person chose. On any error the person sees a
  page and is not sent back.
- **No back-channel notice** goes to your application: it asked, so it already knows.

### 9. Revoking and introspecting tokens

Two more endpoints, both `POST` with `application/x-www-form-urlencoded` bodies, both
authenticated exactly as the token endpoint is: a public client on the public host with its
`client_id` and a DPoP proof (`htu` is the endpoint's URL), a confidential client on the
certificate host's alias from `mtls_endpoint_aliases` over mTLS. Neither answer is ever cached.

**Revocation** (RFC 7009), at `revocation_endpoint`:

```text
POST https://sigillr.provr.dev/oauth2/revoke
DPoP: <proof>
Content-Type: application/x-www-form-urlencoded

token=srt_...&token_type_hint=refresh_token&client_id=spa
```

- A **refresh token** ends the whole authorisation: every refresh token of it stops working at
  once, its access tokens read inactive, and the person is asked for consent again at the next
  login. No back-channel notice is sent to you.
- An **access token** is revoked on its own; userinfo and introspection refuse it from then on,
  and the refresh token still works.
- The answer is always `200` with an empty body: for a token that is unknown, expired, already
  revoked or another client's, nothing changes and you cannot tell the difference.
- `token_type_hint` (`access_token` or `refresh_token`) only says which kind to look for first;
  any other value is ignored.

**Introspection** (RFC 7662), at `introspection_endpoint`, for confidential clients only (a
public client gets `401 invalid_client`). A client may introspect its own tokens, and access
tokens whose audience is its client id (a resource server registered as a client):

```text
POST https://login.sigillr.provr.dev/oauth2/introspect
Content-Type: application/x-www-form-urlencoded

token=eyJ...&client_id=server
```

```json
{"active":true,"sub":"alice","client_id":"server","scope":"openid offline_access","exp":1800000000}
```

- An active token is answered with exactly these five members; `sub` is the user_id and nothing
  else about the person is ever given.
- Anything else is exactly `{"active":false}`: an unknown, expired or revoked token, one whose
  authorisation has ended or been idle for 7 days, a used refresh token, another client's token,
  and a token whose login key Sigillr cannot vouch for right now (revoked, expired, on hold by
  its CA, or no fresh answer). Introspection fails closed and never ends the authorisation
  itself.
- For a refresh token, `exp` is the earlier of the authorisation's end and its idle limit.

Tokens longer than `SIGILLR_INTROSPECTION_MAX_TOKEN_BYTES` (8192) are treated as unknown. Each
client may make `SIGILLR_OIDC_CLIENT_RPS` (50) requests a second to the two endpoints on each
replica; above that the answer is `429` with `Retry-After`. If the private store cannot be
reached the answer is `503` with `Retry-After: 5`.
