# How Sigillr compares

## What Sigillr is, in one paragraph

Sigillr is a public identity registry. People and organisations register the public keys of their certificates under a pseudonymous `user_id`, log in with the certificate they belong to (mutual TLS), and let anyone verify which identity a key or certificate is bound to. It is also an OpenID Connect provider whose ID tokens carry only its issuer and the `user_id`. It holds no personal data.

The released version does this for people; organisations as identities of their own are still to come. You can register a key by logging in with its certificate, look up a key or a `user_id` and get its status, and sign in to other sites with OpenID Connect. Every binding is a signed commit in a git repository that you can read and verify yourself. Some parts are still to come, and the [roadmap](roadmap.md) lists them.

## At a glance

Each row below about another tool was checked against that tool's own public documentation. The link is the page checked, and the date is the day it was checked. A dash means the pages checked do not say. Nothing was filled in from memory or from a third party.

| Tool | Checked against | Date checked | Who vouches for the binding | Lookup keyed by | Personal data in the directory | Public, mirrorable history | Login proves possession of the key | OpenID Connect provider | Code-signing identity | Run as a service you can self-host |
|---|---|---|---|---|---|---|---|---|---|---|
| keys.openpgp.org (Hagrid) | <https://keys.openpgp.org/about> | 2026-11-28 | The key owner verifies an email address: "the key can be found via search by address" | Email address | Identity information "is only distributed with consent" | — | — | — | — | Runs on the Hagrid keyserver software, which the page links; self-hosting is not described |
| Keybase | <https://book.keybase.io/docs> and <https://book.keybase.io/docs/server> | 2026-11-28 | Identity proofs on linked accounts, which the client checks itself | Username | — | "Every account on Keybase has a public history" | — | — | Git is covered ("Keybase Git"); GPG is used for the cryptography | — |
| Keyoxide | <https://docs.keyoxide.org/> and <https://docs.keyoxide.org/getting-started/creating-profile/> | 2026-11-28 | The owner posts a proof on each account they claim; keyoxide.org does the verification | Profile URI, for example `aspe:keyoxide.org:…` | Profile information is uploaded to the server "so that others may see your profile" | — | — | — | — | A "Self-hosting Keyoxide" guide is linked; its content is not described |
| Sigstore (Fulcio and Rekor, gitsign) | <https://docs.sigstore.dev/about/overview/>, <https://docs.sigstore.dev/certificate_authority/overview/> and <https://github.com/sigstore/gitsign> | 2026-11-28 | Fulcio, a certificate authority, checks an OpenID Connect token and issues a short-lived certificate "based on an OpenID Connect email address" | — | The gitsign page warns that certificate data such as emails may be sensitive in the public log | Rekor is an append-only log that "can be publicly audited" | — | No: Fulcio checks tokens that others issue | gitsign signs Git commits and tags | "Fulcio can also be deployed as a self-hosted service" |
| Bluesky `did:plc` | <https://github.com/did-method-plc/did-method-plc> | 2026-11-28 | The DID's own rotation keys sign operations; a central directory server collects and validates them | The DID | — | The directory "maintains a transparent log of operations for each DID"; public access is not stated | — | — | — | The directory server source is published under MIT and Apache 2.0; deployment is not described |
| Nostr NIP-05 | <https://github.com/nostr-protocol/nips/blob/master/05.md> | 2026-11-28 | The domain's server maps names to keys; the page says it is "not intended to verify a user, but only to identify them" | The name part of `name@domain` | The identifier is "email-like" | — | — | — | — | The domain serves its own `/.well-known/nostr.json` |
| GitHub keys | <https://docs.github.com/en/rest/users/keys>, <https://docs.github.com/en/rest/users/gpg-keys> and <https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification> | 2026-11-28 | — | Username | — | — | — | — | Commits can be signed with GPG, SSH or S/MIME keys; GitHub marks them "Verified"; a user's public SSH and GPG keys are listed by API, "accessible by anyone" | — |
| Gravatar | <https://docs.gravatar.com/> | 2026-11-28 | — | Email address | Profile data is "attached to their email address" and can hold display names, location, biography, job title and contact information | — | — | — | — | — |
| Sigillr (this guide) | <https://sigillr.startr.trade/> (this guide) | 2026-11-30 | The key holder logs in with the certificate whose key is registered; the service signs each record | Key fingerprint or user_id | None held; email-like names refused | A public git repository of signed records, never rewritten | Yes: login is by the registered certificate | Yes: ID tokens carry only the issuer and the user_id | — | Yes: container image and Kubernetes manifests |

## Verifiable-credential identity platforms

These products belong to a different market. They issue and verify credentials between issuers, holders and verifiers. Sigillr issues no credentials, so this table is for context. The same rule applies to every cell: checked against the product's own page, with the link and the date, or a dash.

| Product | Checked against | Date checked | What it issues or verifies | Identifier scheme | Personal data about the holder | Public service or software you run | OpenID Connect provider or verifier | Key-to-identity lookup without a credential exchange |
|---|---|---|---|---|---|---|---|---|
| Sovrin (Hyperledger Indy network) | <https://sovrin.org/> | 2026-11-28 | — | — | — | Described as "a public service utility enabling self-sovereign identity on the internet" | — | — |
| Trinsic | <https://docs.trinsic.id/> | 2026-11-28 | Identity verification of users with digital ID wallets and government-backed identity providers, through one API | — | Each profile sets "how long we will hold on to your users' PII data" | A hosted service reached through an API | — | — |
| Spruce | <https://github.com/spruceid> | 2026-11-28 | Libraries for "credential issuance, holding, presentation, and verification", and for mobile driver's licences | — | — | Open source libraries; the ones named on the page are Apache-2.0 | A repository described as "OpenID Connect for Verifiable Presentations" | — |
| walt.id | <https://docs.walt.id/> and <https://docs.walt.id/community-stack/home> | 2026-11-28 | Issuer, verifier and wallet services | — | — | An open source "Community Stack", tagged "Self-Managed" | The current services "implement the finalized" OID4VCI 1.0 and OID4VP 1.0 | — |
| Microsoft Entra Verified ID | <https://learn.microsoft.com/en-us/entra/verified-id/decentralized-identifier-overview> | 2026-11-28 | An issuance and verification service for W3C Verifiable Credentials | `did:web` ("Microsoft currently supports the `did:web` trust system") | — | "An issuance and verification service in Azure and a REST API" | Verifiers use open standards including Self-Issued OpenID Provider (SIOP) | — |
| EU Digital Identity Wallet (eIDAS 2) | <https://eudi.dev/latest/> | 2026-11-28 | — | — | — | The page presents a technical reference framework; it says the regulation "requires every Member State to offer a Wallet" | — | — |

## Where Sigillr is different

The released version has each of these properties. The other guide pages show how.

- You log in with the very certificate whose key you register, so login itself proves you hold the key.
- Every binding and rotation is a commit in a git repository that anyone can read and mirror. History is never rewritten.
- It holds no personal data, and refuses a `user_id` that looks like an email address.
- It is an OpenID Connect provider whose ID tokens carry only the issuer and the `user_id`.
- It issues no certificates and never stores private keys.

A directory with user-chosen tags, organisations and use in a git server are planned; SSH signing keys come with v0.2.1; GPG keys are not planned (FTR-018). See the [roadmap](roadmap.md).

## Which should I use

- To see what an answer from Sigillr does and does not prove, read the [threat model](threat-model.md).
- To run an instance, read [Running an instance](running.md).
- To take part in building it, read [Taking part](contributing.md).
