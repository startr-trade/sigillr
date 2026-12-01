# Looking up keys

Anyone can ask a sigillr instance which identity a key is bound to, or which keys an identity holds. Lookups are public and read-only: they need no client certificate, no login and no cookie, and any web page may call them (CORS answers `Access-Control-Allow-Origin: *`, without credentials). The machine-readable contract is `crates/sigillr-api/openapi.json`; an instance serves it, with a browsable page, at `/docs`, and `sigillr openapi` prints it.

<figure class="diagram">
{{#include diagrams/lookup.svg}}
<figcaption>How a lookup is answered, and how to keep your own checked copy.</figcaption>
</figure>

## In a browser

A person needs no program: the public host's home page (`/`) has a lookup box that takes a user_id or a key fingerprint in any of the forms below. An identity's page is `/id/<user_id>` and a key's is `/key/<fingerprint>`. Each shows the same facts as the JSON answer, in words: the identity's pseudonym, proofing level and status, and every key with its status (a revoked, expired, not yet valid or held key is listed like any other), validity and issuer. It names the registry commit it was read at, links to the JSON answer, and is cached exactly as long as that answer. A logged-in person's account page links to their own public page ("How others see you"). Nothing about who looked up whom is logged.


## By key

```sh
curl -s https://sigillr.example/v1/keys/sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0
```

The fingerprint is `sha256:<64 hex>` for an X.509 certificate's key, `ssh:<hex>` or `gpg:<hex>` for the other key types. For an X.509 key the `sha256-<64 hex>` form and the bare 64 hex digits are accepted too, in either case, and give the same answer.

```json
{
  "fingerprint": "sha256:0f1e…e1f0",
  "key_type": "x509",
  "usage": "login",
  "status": "active",
  "not_before": "2026-11-01T09:00:00Z",
  "not_after": "2027-11-01T09:00:00Z",
  "revoked": null,
  "issuer": "self-signed",
  "user_id": "alice",
  "identity": {
    "user_id": "alice",
    "kind": "person",
    "pseudonym": "Alice",
    "proofing": "self-asserted",
    "status": "active",
    "pending_recovery": null,
    "pending_disable": null,
    "profile_state": {"state": "active", "retired_at": null}
  },
  "registry_commit": "3f786850e387550fdab836ed7e6dc881de23001b",
  "checked_at": "2026-11-28T10:15:00Z",
  "cache_max_age": 60,
  "instance": "https://sigillr.example"
}
```

The answer carries no public key.

## By identity

```sh
curl -s https://sigillr.example/v1/identities/alice
```

The user_id is folded to lower case, so `ALICE` finds `alice`. The answer holds the identity (as above), `keys` sorted by fingerprint with each key's `fingerprint`, `key_type`, `usage`, `status`, `not_before`, `not_after`, `revoked`, `issuer` and `public_key`, and the same `registry_commit`, `checked_at`, `cache_max_age` and `instance` as a key answer. Revoked and expired keys are listed, with their status, so you can tell a key that was never bound from one that no longer counts.

## What the fields mean

| Field | Meaning |
|---|---|
| `status` (key) | `active`, `not_yet_valid`, `expired`, `revoked`, `lapsed` or `provisional`, computed at `checked_at`. Revoked wins over expired, which wins over lapsed, then not yet valid. Treat any value you do not know as not valid. |
| `binding_until` | The binding's end: the key is `lapsed` from then until its owner confirms it by logging in. Absent when the key has none. |
| `revoked` | Null, or `{at, by, reason}`; `by` is `user`, `ca` or `service`. |
| `issuer` | `"self-signed"`, or `{"dn": "<issuer distinguished name>"}` for a key a CA issued. |
| `ca_status`, `ca_checked_at` | Only for CA-issued keys: `good`, `revoked` or `unknown`, as the issuing CA last answered (CRL or OCSP), and when a `good` answer was checked. `good` holds only while that answer is at most one hour old. Treat anything but `good` as not valid. Absent for self-signed keys. |
| `public_key` | The key itself: for SSH `<algorithm> <base64>` with no comment, for X.509 the PEM `SubjectPublicKeyInfo`. |
| `identity.kind` | `person` or `organisation`. |
| `identity.proofing` | `self-asserted` or `verified`. |
| `identity.status` | `active`, `disabling`, `disabled`, `retired`, `parked` or `provisional`. A disabled, parked or provisional identity has no valid keys. A parked identity's keys answer with their last status, and `identity.parked_since` says when it was parked. |
| `identity.pending_recovery` | Null, or the recovery waiting for its deadline: `recovery_id`, `new_key`, `authorised_by` (`totp` or `recovery_code`), `requested_at` and `effective_after`. |
| `identity.pending_disable` | Null, or the disable waiting for its deadline: `requested_at` and `effective_at`. Until `effective_at` the identity stays `disabling` and its keys stay valid. |
| `identity.profile_state` | `state` (`active` or `retired`) and `retired_at` (null unless retired). A retired profile has no pseudonym or tags, and stays retired. The identity's `status` is not changed by it. |
| `registry_commit` | The commit of the registry the answer was read at (40 hex), also in the `Sigillr-Registry-Commit` header. You can check it against the git history, as in [Verifying the registry](verifying-the-registry.md). |
| `checked_at` | When the statuses were computed. |
| `cache_max_age` | How many seconds the answer may be cached. |
| `instance` | The instance's origin, the same value as its OpenID Connect issuer. |

## Errors

Errors are `application/problem+json` ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)), with a stable `code`:

| Status | `code` | When |
|---|---|---|
| 400 | `invalid_fingerprint`, `invalid_user_id` | The input is not one the registry can hold. |
| 404 | `key_not_found`, `identity_not_found` | Nothing is bound. The body carries `registry_commit` and `cache_max_age`, and no `instance`. |
| 503 | `index_behind`, `index_unavailable` | The instance cannot answer now; retry after the `Retry-After` seconds. Never cache it (`Cache-Control: no-store`). |

## Caching

Every 200 and 404 answer carries `Cache-Control: public, max-age=<cache_max_age>`. Honour it and never keep an answer longer: a revocation reaches you no later than that many seconds after it was made. By default `cache_max_age` is 60 seconds (the instance's `SIGILLR_LOOKUP_CACHE_MAX_AGE`, see [Configuration](configuration.md)), and it is cut to the time left until the earliest `not_before` or `not_after` of the keys in the answer, so a key is never cached past the moment its status changes from time alone. A value of 0 means ask again every time.

## gRPC

The same two lookups are the gRPC service `sigillr.lookup.v1.Lookup`, with the methods `GetKey` and `GetIdentity`, on the same port. Its messages mirror the JSON field for field. Errors are the gRPC codes `INVALID_ARGUMENT`, `NOT_FOUND` and `UNAVAILABLE`, with the problem's `code` in the `sigillr-code` metadata key.
