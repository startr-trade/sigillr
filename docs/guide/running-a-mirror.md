# Running a mirror

A mirror answers the two lookups, `GET /v1/keys/{fingerprint}` and `GET /v1/identities/{user_id}`, from a verified local copy of an instance's registry. It works with no connection to that instance, and other mirrors can sync from it. It never writes, never logs anyone in and holds no secret: register, log in and change anything at the instance itself.

## Start one

First make the copy with `sigillr sync` (see [Verifying the registry](verifying-the-registry.md)), then serve it:

```sh
export SIGILLR_SYNC_UPSTREAM=https://sigillr.example/registry.git
export SIGILLR_SYNC_INSTANCE=https://sigillr.example
export SIGILLR_SYNC_TRUSTED_SIGNERS=trusted_signers
export SIGILLR_SYNC_CLONE=/var/lib/sigillr/copy.git
export SIGILLR_TLS_CERT_FILE=tls.crt SIGILLR_TLS_KEY_FILE=tls.key
sigillr sync
sigillr serve --mirror
```

`SIGILLR_MODE=mirror` is the same as `--mirror`. A mirror reads none of the service's other required settings, and it asks no client for a certificate.

- **The trust anchor is yours.** The pinned signers and the pinned instance are always given by you; a mirror has no default upstream and trusts nothing it fetched until the signed chain verifies against your pins. At start it checks the whole copy again and refuses to start (exit 6) when the copy or its state file is missing or fails the check.
- **Keeping current.** Every `SIGILLR_MIRROR_SYNC_INTERVAL` (default `15m`; `0s` turns it off) the mirror syncs itself with the same checks `sigillr sync` makes; a failed sync is logged, counted in `sigillr_mirror_sync_failures_total`, and the mirror keeps serving its last good head. A `sigillr sync` run by cron on the same copy is picked up within seconds.
- **Staleness.** Every answer carries a `mirror` block: the upstream, when it last synced, and `stale`, true once that sync is older than `SIGILLR_MIRROR_STALE_AFTER` (default `24h`). A stale answer is still served, with `Warning: 110` and a cache lifetime of at most 60 seconds.
- **First sync size.** One sync reads at most `SIGILLR_SYNC_MAX_BYTES` (default `512MiB`) and adds at most `SIGILLR_SYNC_MAX_OBJECTS` (default 5,000,000) objects. A first sync needs about 16 to 21 KB per identity, so the byte limit is reached at about 30,000 identities. Set it to about twice the size of the upstream's `/registry.git`.
- **A restore needs a restart.** If the copy follows a deliberate restore of its upstream, its head no longer descends from the one the mirror verified: lookups answer `503 registry_not_verified` and `/readyz` is not ready until you restart the mirror, which checks the copy again.

## What a mirror answers

A mirror serves the two lookups over REST and gRPC, `/openapi.json`, `/docs`, `/healthz`, `/readyz` and its copy at `/registry.git`, so mirrors chain: a hosted mirror syncs from the instance, and offline mirrors sync from it with their own pins. Every other path answers `409` with the code `not_served_by_a_mirror`, naming the instance: the site, logins, OpenID Connect and the instance document.

A key issued by a certificate authority answers `ca_status: unknown` on a mirror, because the CA's revocation status is not in the registry. Clients treat it as not valid. Self-signed and SSH keys are unaffected.

## Verifying its answers

An answer from a mirror names the instance whose registry it serves in `instance`. Pin the instance you trust and accept an answer only when `instance` equals it, as [Write a verifier](write-a-verifier.md) describes; the client library does this with `mirror(url)` (see [The client library](client-library.md)).
