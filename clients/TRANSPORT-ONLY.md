# Transport only

This client was generated from Sigillr's verifier contract (`openapi-verifier.json`) by
OpenAPI Generator. It makes the two lookups, `GET /v1/keys/{fingerprint}` and
`GET /v1/identities/{user_id}`, fetches the instance document,
`GET /.well-known/sigillr-instance.json`, posts a Sigstore signing certificate to
`POST /v1/sigstore/resolve`, the interoperability routes (the did:web document,
`GET /u/{user_id}/did.json`; the NIP-05 names, `GET /.well-known/nostr.json?name={user_id}`), lists an organisation's members and an identity's memberships
(`GET /v1/orgs/{org}/members`, `GET /v1/identities/{user_id}/memberships`), and decodes the
answers. Nothing more.

It does **not** implement the rules a verifier needs:

- refuse an answer from another instance than the one you pinned;
- cache an answer only for its lifetime (the smaller of `cache_max_age` and your own cap), and
  never serve it after that, even when the registry cannot be reached (that is an error, not the
  old answer);
- recompute a key's status for the time you use it (revocation, expiry, not yet valid);
- treat a key as valid only when it is active, its identity is active or disabling, and its CA
  status is absent or `good` (`held`, `unknown`, `revoked` and unknown values are not valid);
- map the error statuses as the guide says, follow no redirect, and refuse a malformed commit id;
- pin the server's TLS key.

Do not ship this client as a verifier by itself. Read the guide page "Write a verifier in any
language" in the Sigillr user guide, and check your verifier against the conformance vectors
published with the same release (`sigillr-conformance-vectors.tar.gz`); the Python reference
runner in it is a worked example of the rules.
