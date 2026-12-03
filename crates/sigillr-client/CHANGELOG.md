# Changelog

All notable changes to `sigillr-client` are documented in this file. The crate has its own version
line, apart from the `sigillr` server's.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `KeyLookup` and `KeyEntry` read the server's `ca_status` and `ca_checked_at` (the new
  `CaStatus` enum), `KeyStatus` has `Suspended` (a key whose CA has put its certificate on hold),
  and `KeyEntry::is_valid(identity)` applies the same rule as `KeyLookup::is_valid`.
- `Identity` reads the server's `profile_state` (`active` or `retired`, with `retired_at`). A
  retired profile has no pseudonym or tags; its keys are judged as before.
- `Identity` reads the server's `pending_disable` (when a disabling identity's disable takes
  effect); an answer without it reads as `None`.
- `KeyStatus` has `Lapsed` (a key whose binding was not confirmed in time) and `Provisional` (a
  key of a registration not published yet); `IdentityStatus` has `Parked` and `Provisional`.
  None of them is valid. `KeyLookup` and `KeyEntry` read `binding_until`, and `Identity` reads
  `parked_since`; an answer without them still parses.
- The optional feature `delegation`: `Client::verify_delegation` checks work signed by a
  delegate on behalf of a registered identity or organisation, under a signed and expiring
  statement (`Statement`, `Envelope` with commit trailers, `Policy`, `Accepted`, `OnBehalf`,
  `DelegationError`). Off by default; the default dependency tree is unchanged.
- Membership over time (FTR-036, version 0.2.0): `Client::membership_spans` reads
  `GET /v1/orgs/{org}/members/{user_id}/spans` (`MembershipSpans`, `Span`, `CurrentMembership`,
  `RemovalReason`, `EndedHow`), cached and checked like the lookups;
  `Client::member_now` answers whether an identity is listed in an organisation now
  (`MemberNow`); `MemberAtVerdict` says whether it was a member at a trusted time, and if not
  why. `KeyLookup` reads `forge_attestation` (false from a server without it).
- The optional feature `trusted-time` (FTR-036): `TrustedTime`, made only by verifying an
  RFC 3161 token (`TrustedTime::from_rfc3161`), a Sigstore bundle
  (`TrustedTime::from_sigstore_bundle`) or an organisation's forge statement
  (`Client::trusted_time_from_forge`) against the verifier's own anchors (`TimeAnchors`);
  `Client::member_at` and `member_at_spans` judge membership at that time (`MemberAt`,
  `TimeSource`, `TimeError`). Off by default; the default dependency tree is unchanged.

### Changed

- `is_valid` is false when the lookup reports the key's CA status as `held`, `unknown`,
  `revoked` or a value the client does not know. An answer without `ca_status` is judged as
  before. `status_at` returns `Suspended` unchanged.
- `status_at` reports `Lapsed` from `binding_until` on (after revoked and expired), and returns
  `Provisional` unchanged.

## [0.1.0] - 2026-11-28

The first release, ahead of the `sigillr` server's 0.2.0, so verifiers can depend on it now.

### Added

- `Client` looks up a key fingerprint (`key`) or a user_id (`identity`) in one Sigillr instance you
  pin, and returns the bound identity, its status, and the registry commit the answer came from.
  `status_at` and `is_valid` tell whether a key is valid at a given time; a status the client does
  not know counts as not valid.
- Answers are cached in memory, bounded by size and by a lifetime you can shorten. The client never
  returns an answer past its lifetime, and never a stale answer when a lookup fails.
- `ClientBuilder` sets the online service or a mirror, the cache bounds, timeouts, extra root
  certificates, and pins on the server's public keys. When a mirror is set, the client never falls
  back to the online service.
- The `testing` feature exports `FakeTransport` and `FakeClock` for your own tests; it adds no
  dependency.

### Notes

- The wire types carry a `public_key` field, but a Sigillr server does not send it yet: it reads as
  `None` until a server release adds it.
- The client supports reading from a mirror, but no public mirror exists yet.
- `ureq` is held to its 3.5 minor (`~3.5.2`): key pinning uses `ureq::unversioned`, which ureq may
  change in a minor release. The versions of `ureq` and `rustls` are not part of the public API.
- Pure Rust, no C: TLS is rustls with the graviola provider.
