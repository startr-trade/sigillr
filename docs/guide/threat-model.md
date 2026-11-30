# Threat model: what an answer proves

Sigillr is a pseudonymous, self-asserted identity registry. An answer from it says that a key is bound to a `user_id`, and in what state. It does not say who the person is.

This page says what a verifier may conclude, what it may not, and which threats the design covers. Most of the defences below run in this release, and the Status column says which. A defence that is still to come is marked planned, with its milestone on the [roadmap](roadmap.md).

## What a verifier may conclude

<figure class="diagram">
{{#include diagrams/answer-proves.svg}}
<figcaption>What an answer tells you and what it does not.</figcaption>
</figure>


- Whoever holds the bound certificate controlled that key when it was registered, and has since logged in with it.
- The binding's status: active, revoked or expired.
- The history of the binding, which is a public git history.
- Every identity is self-asserted. A proofing level is planned (see [Planned](#planned)).

## What a verifier may not conclude

- Who the person is. A `user_id` is a pseudonym.
- That a pseudonym belongs to one human. One person may register several.
- That the subject of a certificate issued by a certificate authority matches anything Sigillr publishes.

## Assets

<figure class="diagram">
{{#include diagrams/public-private.svg}}
<figcaption>Where each kind of data lives: public and permanent, rebuildable, private, and never stored.</figcaption>
</figure>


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

The design covers these threats. The Status column says whether the defence runs in this release or is planned, with its milestone. The guide page named in each row describes the defence as built.

| Threat | Mitigation | Described in | Status |
|---|---|---|---|
| Login without holding the key | The login is mutual TLS, so it proves possession of the key | [Registering and logging in](registering.md) | In this release |
| A revoked certificate is still trusted | OCSP is checked first, then the CRL, at every login and every token refresh. With no fresh answer the login is refused (fail closed) | [Registering and logging in](registering.md) and [OpenID Connect](oidc.md) | In this release |
| Stale revocation | Worst-case exposure: about 10 minutes after a key or grant revocation, and about 70 minutes after a CA revocation. A relying party that needs it at once uses introspection | [OpenID Connect](oidc.md) | v0.2.1 (MS-002, MS-003) |
| Token theft or replay | Tokens are short-lived and sender-constrained. Refresh tokens rotate, and reuse of an old one revokes the grant | [OpenID Connect](oidc.md) | In this release |
| Tampering with the registry | Only the service writes to it, and its commits are signed with the service key | [Verifying the registry](verifying-the-registry.md) | In this release |
| An email-like `user_id` | It is refused | [Choosing a user_id and pseudonym](choosing-a-user-id.md) | In this release |
| Leak of personal data | None is held. Private data is deleted when an identity becomes irrevocably disabled | [Introduction](introduction.md) | In this release: none is held. Planned, MS-005: deletion when a voluntary disable becomes irrevocable |

## Planned

| Milestone | What it adds to the model |
|---|---|
| MS-002 (v0.2.0 released, v0.2.1 planned) | The registry, login with the certificate, revocation checks, and the OpenID Connect provider |
| MS-003 (v0.2.1 planned) | Users revoke their own authorisations and keys, and relying parties get logout, token revocation and introspection |
| MS-004 | A second factor and recovery |
| MS-005 | Voluntary irrevocable disable, and the permanence notice shown before anything is published |
| MS-006 | SSH signing keys (v0.2.1), did:web documents and Sigstore identities. GPG keys are not planned |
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
