# Interoperability

Sigillr answers in formats other ecosystems' tools already read, so they can resolve a Sigillr identity without a Sigillr client. Each is a public, read-only route like the [lookups](looking-up-keys.md): no login, any origin.

## did:web

Each identity has a DID document under the did:web method. The DID of `alice` on the public instance is `did:web:sigillr.provr.dev:u:alice`; DID tooling resolves it by fetching:

```sh
curl https://sigillr.provr.dev/u/alice/did.json
```

An instance on another host uses its own host name; a port is written `%3A` in the DID, as in `did:web:localhost%3A8443:u:alice`.

The document lists the identity's valid keys as `JsonWebKey2020` verification methods, each with its public key as a JWK and the key's fingerprint as the fragment of its id. X.509 login keys appear under `authentication` and `assertionMethod`; SSH signing keys only under `assertionMethod`. A key is listed only while it is active: revoked and expired keys, and keys whose validity has not begun, are left out, and so is a CA-issued key whose CA has revoked it, put it on hold, or not answered. The document carries nothing the lookups do not: no profile, no service entries.

| Status | When |
|---|---|
| 200 | The document, as `application/did+ld+json`, with `ETag` and `Cache-Control` |
| 304 | `If-None-Match` names the current `ETag` |
| 400 | The user_id is not one the registry can hold (`invalid_user_id`) |
| 404 | No such identity (`identity_not_found`) |
| 410 | The identity is disabled for good (`identity_disabled`) |
| 503 | The index cannot answer now; retry after `Retry-After` |

The 200, 304, 404 and 410 answers carry the registry commit they were read at in `Sigillr-Registry-Commit`.

## Your Nostr name

You can use your user_id as a NIP-05 name for Nostr clients: `alice@sigillr.provr.dev` for `alice` on the public instance. It is off until you turn it on. On your account page, open **Nostr name**, paste your Nostr public key (64 hexadecimal characters or an `npub`), acknowledge the notice and turn the name on. Turning it off removes the key from your current record.

![The Nostr name page with the name turned on](images/screens/nostr-name-1280.png)

Clients find the key by fetching:

```sh
curl 'https://sigillr.provr.dev/.well-known/nostr.json?name=alice'
```

The answer is `{"names":{"alice":"<key in hex>"}}` while the name is on, and `{"names":{}}` for every other name: one that is off, unknown, or disabled. A 503 means the index cannot answer now; retry after `Retry-After`. The route never redirects.

The name is identification, not verification: it shows only that this Sigillr user pointed it at that key. Sigillr does not check that you hold the key's private part. The key is published in the public registry, and earlier versions stay in its history after you turn the name off.
