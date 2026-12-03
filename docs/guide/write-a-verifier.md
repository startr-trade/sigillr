# Write a verifier in any language

Most integrations need no Sigillr library: "log in with Sigillr" works with any OpenID Connect library, and git and Sigstore are used as they are. A program that checks a key or an identity against Sigillr makes two HTTP calls that return JSON. Making the calls is easy; the judgement around them is where a re-implementation goes wrong. This page gives both: the calls and every field of their answers, then the nine rules a verifier must follow, each with its reason, and the conformance vectors that check them.

The Rust crate `sigillr-client` ([The client library](client-library.md)) follows every rule here and is checked against the same vectors in its own tests. In another language, write the rules yourself, or start from a generated transport client (below) and add them.

## The two calls

```text
GET /v1/keys/{fingerprint}
GET /v1/identities/{user_id}
Accept: application/json
```

Send them to the instance's origin, for example `https://sigillr.provr.dev`. Follow no redirect: a 3xx is an error (rule R7). The machine-readable contract of these two calls, of the [instance document](instance-document.md) (`GET /.well-known/sigillr-instance.json`, where the pins come from), and of the [Sigstore](sigstore.md) resolver (`POST /v1/sigstore/resolve`), is `crates/sigillr-api/openapi-verifier.json` in the source; `sigillr openapi-verifier` prints it. The contract also holds the interoperability routes, such as the [did:web document](interoperability.md) and the NIP-05 name route (`GET /.well-known/nostr.json`), which a verifier does not need. [Looking up keys](looking-up-keys.md) shows the calls with `curl`.

### The key answer

A 200 to `GET /v1/keys/{fingerprint}` is a `KeyLookup`:

| Field | Type | Meaning |
|---|---|---|
| `fingerprint` | string | `sha256:<64 hex>` (X.509), `ssh:<hex>` or `gpg:<hex>`. |
| `key_type` | string | `x509`, `ssh` or `openpgp`. |
| `algorithm` | string | The key algorithm, e.g. `ssh-ed25519` or `ecdsa-sha2-nistp256`. |
| `usage` | string | `login` or `signing`. |
| `status` | string | The status at `checked_at`: `active`, `not_yet_valid`, `expired`, `revoked`, `suspended`, `lapsed` or `provisional`. Recompute it for the time you use it (R5). Any value you do not know is not valid. |
| `binding_until` | RFC 3339 time, absent | The binding's end; the key is `lapsed` from then on. |
| `not_before` | RFC 3339 time | Start of validity. |
| `not_after` | RFC 3339 time or null | End of validity; null when the key does not expire. |
| `revoked` | object or null | The revocation: `at` (when), `by` (`user`, `ca` or `service`) and `reason`. |
| `issuer` | string or object | `"self-signed"`, or `{"dn": "<issuer distinguished name>"}` for a key a CA issued. |
| `matched_via` | string | Whether the query matched the key itself (`primary`) or one of its subkeys (`subkey`, OpenPGP). |
| `ca_status` | string, absent | CA-issued keys only: `good`, `revoked`, `held` or `unknown`, the issuing CA's answer at the last check. Absent for self-signed keys. Any value but `good` is not valid (R6). |
| `ca_checked_at` | RFC 3339 time, absent | When the CA's `good` answer was checked. |
| `public_key` | string | The public key: for SSH `<algorithm> <base64>` with no comment, for X.509 the PEM `SubjectPublicKeyInfo`. |
| `user_id` | string | The user_id the key is bound to. |
| `identity` | object | The identity the key is bound to (below). |
| `registry_commit` | string | The registry commit the answer was read at: 40 or 64 lower-case hex digits, also in the `Sigillr-Registry-Commit` header. |
| `checked_at` | RFC 3339 time | When the status was computed. |
| `cache_max_age` | integer | How many seconds the answer may be cached (R2). |
| `instance` | string | The origin of the instance that answered, the same value as its OpenID Connect issuer (R1). |
| `mirror` | object, absent | Only from a mirror: `upstream` (the registry address it syncs from), `synced_at` (RFC 3339), `stale` (true once that sync is older than `stale_after_seconds`) and `stale_after_seconds`. |
| `memberships` | array | The active organisations whose member list names the identity: `org_user_id`, `org_pseudonym`, `since` (RFC 3339) and `admin`. Empty when there are none. |
| `forge_attestation` | boolean | The owning organisation designated this SSH key for its forge. False when absent. |

The `identity` object has `user_id`, `kind` (`person` or `organisation`), `pseudonym` (null once blanked by a retire or disable), `proofing` (`self-asserted` or `verified`), `status` (`active`, `disabling`, `disabled`, `retired`, `parked` or `provisional`), `parked_since` (absent unless parked), `pending_recovery` (null, or the recovery waiting for its deadline), `pending_disable` (null, or the disable waiting for its deadline) and `profile_state` (`active` or `retired`, with `retired_at`).

### The identity answer

A 200 to `GET /v1/identities/{user_id}` is an `IdentityLookup`:

| Field | Type | Meaning |
|---|---|---|
| `identity` | object | The identity, as in the key answer. |
| `keys` | array | Its keys, sorted by fingerprint, revoked and expired ones included. Each has `fingerprint`, `key_type`, `usage`, `status`, `not_before`, `not_after`, `revoked`, `issuer`, `public_key`, and for CA-issued keys `ca_status` and `ca_checked_at`, with the meanings above. |
| `registry_commit` | string | The registry commit the answer was read at. |
| `checked_at` | RFC 3339 time | When the statuses were computed. |
| `cache_max_age` | integer | How many seconds the answer may be cached. |
| `instance` | string | The origin of the instance that answered. |
| `mirror` | object, absent | As in the key answer. |
| `memberships` | array | As in the key answer. |

Apply the rules R5 and R6 to each key of an identity answer, with the identity's `status`.

### Members and memberships

`GET /v1/orgs/{org}/members?after=&limit=` lists an organisation's `members` (`user_id`, `since`, `admin`) by user_id, with `next` (pass it as `after`) and `registry_commit`. `limit` defaults to 50 and is read as 100 above that; 0 or a value that is not a number is `400 bad_limit`. A user_id that is not an active organisation is `404 not_an_organisation`. `GET /v1/identities/{user_id}/memberships` answers the `memberships` alone. A mirror answers `409 not_served_by_a_mirror` to both.

For a membership at a past time, read `GET /v1/orgs/{org}/members/{user_id}/spans` and judge
only at a time you verified (an RFC 3161 token, a Rekor entry or the organisation's forge
statement, never a signature's own date): a member when one span covers the whole interval
before its `vouched_until`. See [Verifying git commits](verifying-git-commits.md#membership-of-an-organisation).

### Directory

`GET /v1/directory/tags?limit=` lists the most used `tags` (`tag`, `count`). `GET /v1/directory/tags/{tag}` and `GET /v1/directory/search?q=` list active identities as `items` (`user_id`, `pseudonym`, `kind`, `tags`, `proofing`, `icon`), with `next` and `registry_commit`; both take `kind`, `after` and `limit`, and the tag route takes `also` (repeat it up to twice) to list the identities that carry every tag; a combination with too few identities lists none and answers `suppressed: true`. `GET /v1/directory/tags/{tag}/facets?also=` lists the `facets` (`tag`, `count`) that would narrow the selection, with its `total` and `too_broad`, and `GET /v1/directory/countries` lists the `countries` (`code`, `count`) with at least 10 listed identities; the tags route leaves out a tag carried by fewer than 3 identities (10 for a `lang:` or `geo:` tag). Errors are `400` (`invalid_tag`, `too_many_tags`, `query_too_short`, `query_too_long`, `bad_cursor`, `bad_kind`, `bad_limit`), `409` on a mirror and `429 rate_limited` with `Retry-After`. A new identity is verifiable at once by key or user_id, but it is listed and counted here only after a probation period (7 days by default) from its publication.

### Problems and headers

Every other answer is `application/problem+json` ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)): `type` (always `about:blank`), `title`, `status`, `detail` and a stable `code`: `invalid_fingerprint` or `invalid_user_id` (400), `key_not_found` or `identity_not_found` (404, with `registry_commit` and `cache_max_age`), `index_behind`, `index_unavailable` or `registry_not_verified` (503).

Every 200 and 404 carries `Cache-Control: public, max-age=<cache_max_age>` and the `Sigillr-Registry-Commit` header; a 503 carries `Cache-Control: no-store` and may carry `Retry-After`. A stale mirror answer carries `Warning: 110 - "Response is stale"` and is cached at most 60 seconds.

## The rules

Each rule names the vector files in `conformance/lookup/v1/` that fix it.

### R1 instance

Refuse an answer whose `instance`, with one trailing `/` ignored, is not the origin you pinned: that is the error `wrong_instance`.

Why: a lookup answers for one registry. An answer from another instance, a misconfigured proxy or a copied response describes another registry's bindings, and would pass every other check. Vectors: `R1-instance-mismatch`, `R1-instance-trailing-slash`.

### R2 lifetime

An answer's lifetime is the smaller of its `cache_max_age` and your own cap (at most 60 seconds). A lifetime of 0 is never cached. A 404's lifetime is the problem's `cache_max_age` (0 when absent), capped the same way.

Why: the lifetime bounds how long a revocation can go unseen. The server cuts `cache_max_age` to the next moment a key's status changes from time alone; your cap can only shorten it, never lengthen it. Vectors: `R2-lifetime-capped-by-caller`, `R2-lifetime-zero-not-cached`, `R2-not-found-lifetime`.

### R3 cache hit

Inside its lifetime an answer comes from your cache with no request; once its age reaches the lifetime, ask again. The cache key is the lower-cased query, except an OpenSSH `SHA256:` fingerprint, whose base64 is case-sensitive.

Why: user_ids and hex fingerprints are case-insensitive, so `Alice` and `alice` are one answer and must not double the load or keep two lifetimes; a base64 fingerprint is not. Vectors: `R3-hit-inside-lifetime`, `R3-miss-after-lifetime`, `R3-identity-case-insensitive-key`.

### R4 stale

When the registry cannot answer (a connection failure, a timeout or a 503) and the cached answer is past its lifetime, the result is the error `stale`, never the old answer. With nothing cached it is `unreachable` (no answer) or `unavailable` (a 503).

Why: an attacker who can block the registry must not be able to keep a revoked key valid by making you fall back to an old "active" answer. Failing closed is the point of a bounded lifetime. Vectors: `R4-stale-on-connection-failure`, `R4-stale-on-503`, `R4-unreachable-nothing-cached`.

### R5 status recompute

Recompute a key's status for the time you use it, from `not_before`, `not_after`, `binding_until` and `revoked`: revoked from `revoked.at` on, then expired from `not_after` on, then lapsed from `binding_until` on, then not yet valid before `not_before`, else active. `suspended`, `unknown`, `provisional` and values you do not know are kept as they are.

Why: an answer served from the cache was computed at `checked_at`; a key can expire, or reach its revocation time, while the answer is cached. Vectors: `R5-expired-while-cached`, `R5-lapsed-while-cached`, `R5-revoked`, `R5-not-yet-valid`, `R5-suspended-unchanged`, `R5-unknown-status`.

### R6 validity

A key is valid only when its `key_type` is one you know (`x509`, `ssh` or `openpgp`), its recomputed status is `active`, its identity's status is `active` or `disabling`, and its `ca_status` is absent or `good`. `held`, `unknown`, `revoked` and any CA status you do not know are not valid; so is any key status you do not know, and so is a key of a type you do not know, whatever its status: decode it, and fail closed.

Why: a CA's `held` or `unknown` means the CA cannot vouch for the certificate now, and a disabled identity has given up all its keys. A disabling identity is still in its cancellation window, so its keys stay valid until it ends. Treating unknown values as not valid keeps an old verifier safe when the server adds a status or a key type it cannot judge. Vectors: `R6-active-valid`, `R6-unknown-key-type`, `R6-ca-absent`, `R6-ca-good`, `R6-ca-held`, `R6-ca-unknown`, `R6-ca-revoked`, `R6-identity-disabling`, `R6-identity-disabled`, `R6-key-lapsed`, `R6-identity-parked`, `R6-identity-provisional`.

### R7 errors

- A 400 is `invalid_query`, with the problem's `code`.
- A 404 needs a `key_not_found` or `identity_not_found` problem; any other 404 is `protocol`.
- A 503 needs a problem body, else it is `protocol`. One `index_behind` with a `Retry-After` of at most 2 seconds is retried once; any other 503 is `unavailable` (or `stale`, R4).
- Any other status, a redirect included, is `protocol`, and no redirect is followed.
- A `registry_commit` that is not 40 or 64 lower-case hex digits is `protocol`.
- A body over 1 MiB is `unreachable`: stop reading it.

Why: a verifier that guesses at an answer it does not understand can be steered into accepting one. A followed redirect would take the lookup to another host. `index_behind` is a short wait while the index catches up with the registry, worth one retry. Vectors: `R7-400-invalid-query`, `R7-404-wrong-body`, `R7-redirect`, `R7-bad-commit-id`, `R7-index-behind-retried-once`, `R7-oversized-body`.

### R8 query pre-check

Before any request, trim the query and refuse it as `invalid_query` (`invalid_fingerprint` or `invalid_user_id`) when it is empty, longer than 200 bytes, not printable ASCII, or contains `/`, `?`, `#` or `%`.

Why: such a query cannot name a key or an identity, and a `/`, `?`, `#` or `%` would change the path you request rather than the value you look up. Vectors: `R8-query-precheck`.

### R9 pin

When you pin the server's TLS key, a server whose key is not one of the pins fails every lookup with `server_key_not_pinned`, and there is no fallback to an unpinned connection.

Why: pinning is the defence against a mis-issued certificate for the instance's name; a fallback would undo it. Vectors: `R9-pin-mismatch`.

## The vectors

The conformance vectors are in `conformance/lookup/v1/`, one scenario per file, named `<rule>-<case>.json`, and published with every release as `sigillr-conformance-vectors.tar.gz`. A vector holds:

- `format`: `1`; `id`: the file name without `.json`; `rule`: one of `R1-instance`, `R2-lifetime`, `R3-cache-hit`, `R4-stale`, `R5-status-recompute`, `R6-validity`, `R7-errors`, `R8-query-precheck`, `R9-pin`; `title`: one line.
- `client`: the caller's settings, `instance` (the origin you pin) and `max_lifetime_s` (your cap; 60 when absent).
- `start`: the RFC 3339 wall-clock time of the first step.
- `steps`: in order. Each has `at_s` (seconds after `start`, never decreasing), `call` (`op`: `key` or `identity`, and `query`: the text the caller passes), `network` and `expect`.
- `network`: what the server does if your client sends a request. `{"status": …, "headers": {…}, "body": …}` is a response (header names lower-case; a JSON body is sent serialised, a string body as its bytes); `{"error": "connect"}`, `{"error": "timeout"}` and `{"error": "tls_pin"}` are a failed connection, a timeout and a server key that is not pinned; `{"none": true}` means your client must send no request. A list is consumed in order, one entry per request (the 503 retry).
- `expect`: `outcome` (`found`, `not_found` or `error`); for an error, `error` (`invalid_query`, `unreachable`, `unavailable`, `stale`, `wrong_instance`, `server_key_not_pinned` or `protocol`) and, for `invalid_query` and `unavailable`, `code` when the vector checks it; `from_cache`; `requests_total` (the requests your client has made since the start, attempts that failed included); `lifetime_s` (for an answer); and for a found key, `valid_at_at_s` (your verdict at the step's time, rule R6) and `status_at_at_s` (`active`, `not_yet_valid`, `expired`, `revoked`, `suspended`, `unknown` or `other` for a value you do not know, rule R5).

To run them in your language, give your verifier a fake network that answers from `network` and a clock you set to `at_s`, play each step, and compare every `expect` field. `conformance/runner/run.py` is a worked example in about 200 lines of Python with the standard library only:

```sh
python3 conformance/runner/run.py conformance/lookup/v1
```

When the Rust client and a vector disagree, the client's tests fail; a changed rule brings new vectors and a note on this page.

## Delegation

A [delegation](delegation.md) statement is checked in this order; the first failure decides, and
every check before step 7 needs no lookup.

1. The statement is at most 4096 bytes, its signature at most 8192, and it parses strictly: `v`
   is 1, no unknown or repeated member, `delegator.key` is `ssh:` and 64 lower-case hex,
   `delegate.key` is a key type the registry binds, and `not_after` is later than `not_before`.
2. `not_after - not_before` is at most the cap, 24 hours by default.
3. `audience` equals the verifier's own, byte for byte.
4. The verifier's own time is at or after `not_before` and before `not_after`.
5. The work's SSH signature is in the expected namespace (never `sigillr-delegation`,
   `sigillr-op` or `sigillr`), not `ssh-rsa` SHA-1, embeds `delegate.key` and verifies.
6. The statement's signature is in `sigillr-delegation`, not SHA-1, and verifies by the key it
   embeds, whose registry fingerprint equals `delegator.key`.
7. Look up `delegator.key`: found, `key_type` `ssh`, `usage` `signing`, its status recomputed
   at the verifier's time (R5) `active`, its identity `active` or `disabling`.
8. If the key's user_id is `delegator.user_id` and a person, accept. If it is an organisation,
   go to 9. Otherwise its `memberships` must name `delegator.user_id` with `admin: true`, and
   that user_id must look up as an active or disabling organisation.
9. Look up the delegate key's registry fingerprint: found, valid as in 7, and its `memberships`
   name the organisation. Accept.

A failed lookup is no verdict: fail closed, and record the check as not made rather than refused.

## Generated clients

Each release carries transport clients for Go, TypeScript and Python, generated by OpenAPI Generator from `openapi-verifier.json`: `sigillr-client-go.tar.gz`, `sigillr-client-typescript.tar.gz` and `sigillr-client-python.tar.gz`. They are transport only: they make the two calls, fetch the instance document, post a Sigstore certificate to the resolver, fetch the interoperability routes, and decode the answers. They do not follow any of the rules R1 to R9, and their README says so. Do not ship one as a verifier by itself: wrap it with the rules and check the wrapper against the vectors. Clients for other languages are generated on request.

## Pinning

Pin the instance's origin (R1), and pin its server key (R9) where a mis-issued certificate is in your threat model. `Client::pin_server_keys` in [The client library](client-library.md) is the reference for the pin form (`sha256//` and the base64 of the SHA-256 of the certificate's SubjectPublicKeyInfo) and for having two pins during a certificate renewal. The [instance document](instance-document.md), `GET /.well-known/sigillr-instance.json`, publishes an instance's origin and its current and next server keys in one place; take the pins from it and from a second channel the operator names, and compare the two before you trust them.
