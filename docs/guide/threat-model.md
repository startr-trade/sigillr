# Threat model: what an answer proves

Sigillr is a pseudonymous, self-asserted identity registry. An answer from it says that a key is bound to a `user_id`, and in what state. It does not say who the person is.

This page says what a verifier may conclude, what it may not, and which threats the design covers. The released version (see the [roadmap](roadmap.md)) only claims the name, so nothing below is a running feature yet. Every mitigation is listed as planned, with its milestone.

## What a verifier may conclude

- Whoever holds the bound certificate controlled that key when it was registered, and has since logged in with it.
- The binding's status: active, revoked or expired.
- The history of the binding, which is a public git history.
- Every identity is self-asserted. A proofing level is planned (see [Planned](#planned)).

## What a verifier may not conclude

- Who the person is. A `user_id` is a pseudonym.
- That a pseudonym belongs to one human. One person may register several.
- That the subject of a certificate issued by a certificate authority matches anything Sigillr publishes.

## Assets

- The registry repository of YAML records and public keys. It is public and permanent.
- The relational index. It is disposable and rebuilt from the registry.
- The private store: authorisations, tokens, TOTP secrets and recovery-code hashes. It is never in git.
- The service signing key, which signs the registry commits.
- The OpenID Connect signing keys.

## Actors

- A verifier, who looks up a key or certificate.
- A registrant, who binds a key to a `user_id`.
- A relying party, which is an OpenID Connect client.
- An operator, who runs an instance.
- An issuing certificate authority.
- An attacker with a stolen certificate.
- An attacker registering many identities.
- A registrant who publishes something they later regret.

## In scope

The design covers these threats. Each is planned: the Status column gives the milestone. The guide pages named here describe the design.

| Threat | Mitigation | Described in | Status |
|---|---|---|---|
| Login without holding the key | The login is mutual TLS, so it proves possession of the key | [Verifying the registry](verifying-the-registry.md) | Planned, MS-002 |
| A revoked certificate is still trusted | OCSP is checked first, then the CRL, at every login and every token refresh. With no fresh answer the login is refused (fail closed) | [OpenID Connect](oidc.md) | Planned, MS-002 |
| Stale revocation | Worst-case exposure: about 10 minutes after a key or grant revocation, and about 70 minutes after a CA revocation. A relying party that needs it at once uses introspection | [OpenID Connect](oidc.md) | Planned, MS-002 and MS-003 |
| Token theft or replay | Tokens are short-lived and sender-constrained. Refresh tokens rotate, and reuse of an old one revokes the grant | [OpenID Connect](oidc.md) | Planned, MS-002 |
| Tampering with the registry | Only the service writes to it, and its commits are signed with the service key | [Verifying the registry](verifying-the-registry.md) | Planned, MS-002 |
| An email-like `user_id` | It is refused | [Choosing a user_id and pseudonym](choosing-a-user-id.md) | Planned, MS-002 |
| Leak of personal data | None is held. Private data is deleted when an identity becomes irrevocably disabled | [Introduction](introduction.md) | Planned, MS-002 and MS-005 |

## Planned

| Milestone | What it adds to the model |
|---|---|
| MS-002 | The registry, login with the certificate, revocation checks, and the OpenID Connect provider |
| MS-003 | Users revoke their own authorisations and keys, and relying parties get logout, token revocation and introspection |
| MS-004 | A second factor and recovery |
| MS-005 | Voluntary irrevocable disable, and the permanence notice shown before anything is published |
| MS-006 | SSH and GPG signing keys, did:web documents and Sigstore identities |
| MS-007 | Organisations and abuse handling |

A proofing level (self-asserted or verified) is planned. Until it ships, every identity is self-asserted. The [roadmap](roadmap.md) lists each milestone by name.

## Out of scope

- Issuing certificates. Sigillr is not a certificate authority.
- Storing private keys.
- Holding personal data.
- Proving a legal identity.
- The permanence of published values. History is never rewritten, and users acknowledge this before anything is published.
- Compromise of the operator's host.
- Availability against denial of service.
- Abuse such as mass registration and impersonation, until its milestone ships. The questions of accepted issuers, proofing and mass registration are open.

## Reporting a problem

Report a vulnerability privately, as [SECURITY.md](../../SECURITY.md) describes. Never use an issue or a pull request.
