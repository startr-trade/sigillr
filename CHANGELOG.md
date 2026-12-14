# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.3] - 2026-12-12

### Changed

- The operator's name is a reserved user_id of its own instance, taken from `SIGILLR_OPERATOR_NAME`, not from the built-in list; no tracked source outside the documentation names the public instance's host or operator (MNT-017).
- The OpenTofu module takes `operator_name` (written as `SIGILLR_OPERATOR_NAME`) and `extra_settings`, a map of further plain `SIGILLR_` settings; it refuses a name the module already sets and any secret setting (DEF-062).
- The release workflow starts no publishing step (the crates, the attestations, the GitHub release, the dashboards, the image) until every check job of the run has passed, the image's checks included; an architecture test holds the order and refuses a job-level condition on any job the publish waits for (DEF-069).
- The architecture tests find the workspace manifest, lock file and toolchain file whether sigillr is its own workspace root or a folder inside a larger workspace (MNT-018).

### Fixed

- The lock file resolves ecdsa 0.17.1 under p521 0.14.1, free of the versions RUSTSEC-2026-0662 names, so the supply-chain check passes again (DEF-060).
- Every image in the deployment manifests, the OpenTofu module's manifests and the quickstart's Compose file names its registry host (`docker.io/...`), so the reference deployment starts on a container runtime that refuses short names; an architecture test refuses any short name under `deploy/` (DEF-063).
- The README, the guide's landing page and the roadmap name v0.2.3 as the released version (DOC-016).
- CI installs its tools with `taiki-e/install-action` v2.91.0, which unpacks with 7z on Windows runners that lack unzip; an architecture test refuses older pins (DEF-066).
- The Windows CI job installs actionlint without unzip, by extracting its zip with Windows' own tar; an architecture test keeps the fallback (DEF-067).
- `scripts/quickstart-test.sh` and `tools/screenshots/capture.sh` read the digest-pinned images of their Compose files as written, with or without a registry host, so the release's quickstart checks run again; two architecture tests hold each script to its file (DEF-068).

### Security

- CVE-2026-136270 (glibc, HIGH) in the runtime base image is a recorded image-scan exception until 2027-01-11: it needs a setuid or setgid program, which the distroless nonroot image does not contain, and no base image with the fixed glibc is published yet (DEF-064).

## [0.2.2] - 2026-12-09

### Added

- The bench set: `deploy/measure/bench-set.txt` names every benchmark of the workspace with its budget (kept whole by tests in `sigillr-archtest`), `scripts/bench-x86.sh` runs it on a developer machine, and `scripts/measure-cluster.sh bench-set <class>` runs it on the arm64 cluster node; the figures measured on 2026-12-03 replace the placeholder budgets' figures in the architecture pages and the sizing page (MNT-012).
- A removal records why: an admin chooses `removed` (the default), `left`, `ended` or `for_cause` on the removal and batch removal pages or with `reason` on `DELETE /v1/me/orgs/{org}/members/{member}`, and for cause may give the UTC date or date and time (`effective_from`) from which the organisation stopped vouching, not before the member's membership began and not after the removal; both are public and permanent, and an earlier removal reads as `removed`. The removed member's notice on the account page names the reason and the time (FTR-036, ADR-0046).
- `GET /v1/orgs/{org}/members/{user_id}/spans` and the gRPC `MembershipSpans`: one identity's current and ended memberships in one organisation with each ending's reason and the time the organisation vouched until, for a verifier that asks whether a signer was a member at a time that cannot be backdated (FTR-036).
- An organisation designates up to four of its SSH signing keys for its forge with a `forge-key-set` operation, on `/o/{org}/admin/forge-keys` or with `PUT /v1/me/orgs/{org}/forge-keys/{fingerprint}`; key lookups report `forge_attestation` (FTR-036).
- `sigillr verify-commit --org <user_id>` checks that the signer is a member of the organisation, now by default, or at the trusted time given by `--timestamp` (an RFC 3161 token), `--sigstore-bundle` or `--forge-attestation` with `--forge-signature`, with the verifier's own anchors in `--tsa-roots` and `--rekor-key` or the git configuration `sigillr.tsaRoots` and `sigillr.rekorKeys`; the commit's own date is never used for membership (FTR-036).
- Migration `0851_membership_time.sql`: `membership_history.reason` and `.vouched_until`, the index `membership_history_pair` and `keys.forge_attestation` (FTR-036).
- A member can leave an organisation with their own key: on `/me/orgs` and `/me/orgs/{org}/leave`, or with `DELETE /v1/me/orgs/{org}/membership`, behind the permanence notice. One `member-leave` operation ends the membership, and an organisation with no valid login key of its own that has one admin refuses that admin's leave, removal or loss of the role with `last_admin` (409). A batch removal is refused when it would remove every admin whose own identity is listed (FTR-034).
- An administrator can remove up to 500 members with one CSV file (a file chooser or pasted text, previewed first) at `/o/{org}/admin/members/batch`: one `member-remove-batch` operation names them all, which alone may be 20,480 bytes where every other operation keeps 4,096; a bad line or a name that is not a member refuses the whole batch; 20 previews and confirmations a day per organisation (`SIGILLR_ORG_BATCH_PER_ORG_PER_DAY`) (FTR-034, ADR-0045).
- An organisation's former members are public: `GET /v1/orgs/{org}/former-members` and the gRPC `ListFormerMembers` (user_id, begin, end, and how it ended: `left`, `removed` or `ended`), and on `/o/{org}` a Former members section with a chart of the years, a drill-down by year, month and person (`/o/{org}/former`), a member search (`/o/{org}/find`), admins first with the date added, a `?joined=30d|1y` filter and a 24-month chart of joins and endings; a person's own page shows their memberships over time. All times are UTC and a count under 3 reads "fewer than 3" (FTR-034).
- A member is told on their account page for 30 days (`SIGILLR_ORG_END_NOTICE_DAYS`, 0 turns it off) when an organisation they were listed in was parked, retired or disabled, or when it removed them (FTR-034).
- Migration `0850_member_lifecycle.sql`: `identities.ended_at`, `membership_history` and `parked_memberships` (FTR-034).
- An organisation can be verified by proving control of a domain: its admin places a challenge value in a DNS TXT record at `_sigillr.<domain>` or in `/.well-known/sigillr-verify.txt` and checks it, and the identity then reads `verified` with a `proof` block (basis `domain`, the domain, the dates it was made and ends) in lookups over REST and gRPC (`Identity.proof`), on the organisation's admin page and through `PUT`, `GET`, `DELETE /v1/me/orgs/{org}/domain` and `POST /v1/me/orgs/{org}/domain/check`. The job `domain-proof-recheck` re-checks every 24 hours, renews a proof for 90 days and lapses it after 7 days of failed checks, which admins see as a warning on their account page; four settings (`SIGILLR_DOMAIN_PROOF_RECHECK`, `_GRACE`, `_LIFE` and `_ALLOW_PRIVATE_ADDRESSES`), the counter `sigillr_domain_proof_checks_total`, permanence notice version 3 and the guide page Verify an organisation come with it. People stay self-asserted (FTR-030).
- The directory helps a person find one identity: a tag cloud on `/directory` (up to 20 interests, 15 languages and 15 countries), a box on every directory page to go to a User ID (`/go`), tag pages that combine up to three tags with the narrowing tags and their counts (`GET /v1/directory/tags/{tag}?also=`, `GET /v1/directory/tags/{tag}/facets`, gRPC `ListFacets`) and a country map at `/directory/map` (`GET /v1/directory/countries`, gRPC `ListCountries`). A count under 3 identities (10 for a language or country tag) is not shown and a combination under that size lists nobody; the setting `SIGILLR_DIRECTORY_FACET_SCAN_MAX` (50,000) bounds the counting of combinations (FTR-035).
- A second sign-up limit counts attempts from one IPv6 /48 (50 an hour by default), after the per-client limit has allowed them, so a person who holds a whole /48 cannot multiply the limit by its /64s; it applies to IPv6 clients only, refusals are counted under the new `class` value `signup_wide` of `sigillr_ratelimit_refused_total`, and a new setting `SIGILLR_LIMIT_SIGNUP_WIDE` sets it (FTR-033).
- New identities are verifiable at once but left out of the directory's listings and tag counts until 7 days after publication; a new setting `SIGILLR_DIRECTORY_PROBATION` sets the period (`0s` turns it off) and the holder's profile page shows the date the identity is listed from (FTR-031).
- Caps on every permanent record: tags, members, admins, key records per identity, subkeys, field and file sizes, and operations per ledger are checked when the registry is written and refused with the field, the cap and the amount found (a person sees the message when a key ticket or a key renewal hits one); reads never refuse a record, and a mirror logs a warning for each over-cap record it reads. `SIGILLR_MAX_KEYS_PER_IDENTITY` above 100 and `SIGILLR_ORG_MAX_MEMBERS` above 2000 are refused at start (FTR-032).
- A gauge `sigillr_reports_oldest_open_age_seconds`, the age of the oldest impersonation report not yet decided, set every minute by the moderation audit job; the alert `ReportsLeftOpen` fires when it passes 3 days for an hour, and the Service health dashboard gains a Moderation row with the open-report count and that age. The guide's reporting page says what to do when it fires (FTR-029).
- A Getting help page at `/help` on the public host, linked from the footer of every page (the certificate host redirects its `/help` there), a guide page of the same name, and issue forms for sign-in problems and bugs that warn against pasting secrets (DOC-009).
- A key binding lasts until its certificate ends or 13 months after it was last bound, renewed or confirmed: a login in the last 60 days before that end confirms it, `POST /v1/me/confirm` confirms it from a script, and the account page shows each key's end and a warning when one is due or lapsed. Keys bound before the lifecycle policy existed take one first end from `.sigillr/lifecycle.yaml`. Lookups report a key past its end as `lapsed` with `binding_until`. New settings `SIGILLR_BINDING_LIFE`, `SIGILLR_BINDING_CONFIRM_WINDOW` (FTR-022).
- An identity with no valid key for a year is parked: it leaves the current registry tree for a tombstone, its user_id is never reused, lookups answer its keys with their last status and the identity `parked` with `parked_since`, and its owner restores it with a valid key or by recovery. New settings `SIGILLR_PARK_AFTER`, `SIGILLR_PARK_EVERY`, `SIGILLR_PARK_BATCH`; metrics `sigillr_lifecycle_parked_total` and `sigillr_lifecycle_park_backlog` (FTR-022).
- A sign-up is held as a provisional registration in the private store until a login a day later or a second key publishes it; one not published within 7 days is deleted, and its name is freed unless it was used. A provisional identity answers lookups as `provisional` and may sign in to relying parties. New settings `SIGILLR_PROVISIONAL_CONFIRM_AFTER`, `SIGILLR_PROVISIONAL_LIFETIME`, `SIGILLR_PROVISIONAL_MAX`, `SIGILLR_RESERVED_NAMES_MAX`; metrics `sigillr_provisional_held` and `sigillr_provisional_reserved_names`; alert `ReservedNamesNearLimit` (FTR-022).
- A person can disable their identity for good from the account page. The disable is published with its deadline 48 hours later, shown at every login and in lookups as `pending_disable`, and any bound key, the TOTP code or a recovery code cancels it until then; at the deadline every key is revoked, the identity becomes `disabled`, its user_id is never reused, services get a back-channel logout and all private data of the person is deleted. New settings `SIGILLR_DISABLE_FINALISER_INTERVAL`, `SIGILLR_DISABLE_LOGOUT_WAIT` and `SIGILLR_DISABLE_COOLDOWN` (FEAT-036).
- A person can edit their pseudonym and tags on the account page and retire their profile for good: tags are interests, languages and countries from closed lists, an interest that names a place is kept only after a warning, and the lookup answer reports `profile_state` (FEAT-039).
- A logged-in person can revoke one of their keys as no longer used or as compromised, on the account page or with `POST /v1/me/keys/{fingerprint}/revoke`, and later mark a key revoked as no longer used as compromised; lookups report the revocation and its reason at once, and every authorisation made with the key ends. `GET /v1/me/keys` lists the person's keys with their status (FEAT-030).
- Sigstore signatures made with a sigillr login resolve to the identity that made them: `POST /v1/sigstore/resolve` (and gRPC `ResolveSigstore`) takes a Fulcio signing certificate, checks its chain to the roots in `SIGILLR_SIGSTORE_ROOTS` at its issue time, its issuer and its `username` name, and answers the identity and its status; a guide page shows a Fulcio operator how to add sigillr as an issuer (FEAT-043).
- Registry packs carry git offset deltas, planned in the process and installed through a staging folder, so the registry takes a fraction of the space (22.5 % of the bytes without deltas at 2,000 identities on a development machine); a counter `sigillr_registry_pack_objects_total` counts objects stored as deltas or in full (FTR-025).
- A did:web DID document per identity at `/u/{user_id}/did.json`, listing its valid keys as `JsonWebKey2020` verification methods, and the guide page Interoperability (FEAT-042).
- Lookup answers from a mirror carry a `mirror` block (upstream, sync time, staleness) over REST and gRPC; a stale one carries `Warning: 110` and is cached at most 60 seconds (FTR-002).
- `sigillr serve --mirror` (or `SIGILLR_MODE=mirror`) serves the lookups read-only from a copy `sigillr sync` keeps, syncs it every `SIGILLR_MIRROR_SYNC_INTERVAL`, marks answers stale after `SIGILLR_MIRROR_STALE_AFTER`, asks for no client certificate and answers `409 not_served_by_a_mirror` to every other path (FTR-002).
- The guide page Running a mirror; the client library guide describes `mirror(url)` as usable (FTR-002).
- A certificates page, `/certificates`, that needs no certificate: how to make a certificate on Linux, macOS and Windows, import it into a browser, check that it works and keep the private key, the authenticator secret and the recovery codes safe; it is linked from the sign-up page, the no-certificate refusal and the screens that show a secret once, and it is the guide page Making a certificate (FEAT-038).
- Key answers carry the key's `public_key` (SSH `<algorithm> <base64>`, X.509 the PEM `SubjectPublicKeyInfo`), in the key lookup and in each key of an identity lookup, over REST and gRPC, online and from a mirror (FTR-005).
- `sigillr allowed-signers` writes git's allowed-signers file, and a revocation file listing compromised keys, for the user_ids a project names, so plain `git verify-commit` checks SSH-signed commits against the registry; `sigillr verify-commit` prints the identity, status and registry commit behind one commit's SSH signature, judged now or at the commit date; both read online or from a mirror; the guide page Verifying git commits (FTR-005).
- Organisations: an organisation registers with an invite code from an active identity; its admins (its own login, or members with the admin role) invite people, who join by accepting with their own key; members can be removed; lookups list the organisations a key's identity belongs to, and `GET /v1/orgs/{org}/members` and `GET /v1/identities/{user_id}/memberships` (REST and gRPC) list members and memberships (FEAT-046).
- A public directory: `/directory` lists the most used tags, `/tags/{tag}` the active identities carrying a tag and `/search` those whose pseudonym has words starting with the ones searched; `GET /v1/directory/tags`, `/v1/directory/tags/{tag}` and `/v1/directory/search` (and the rpcs `ListTags`, `ListByTag`, `Search`) answer the same, behind the directory's rate limit; every identity has an icon generated from its user_id at `/icons/v1/{user_id}.svg` (FEAT-047).
- An optional NIP-05 name per identity: a user may point `user_id@<host>` at their Nostr public key on the new account page `/me/nostr`, and `/.well-known/nostr.json?name=<user_id>` answers the key while the name is on (FEAT-044).
- The guide page Register in five minutes: the steps with commands to copy, a screenshot of each step and a lookup of the new identity (DOC-005).

### Changed

- The former-members answers (`GET /v1/orgs/{org}/former-members`, gRPC `ListFormerMembers`) and the organisation's pages carry each ending's `reason` and `vouched_until`; the membership timeline of an identity and the public pages show the reason (FTR-036).
- A member whose own identity is disabled, retired or parked is no longer listed in an organisation's members or in their own lookup's `memberships`; a member whose identity is disabling still is. The mirror applies the same rule (FTR-034).
- The organisation pages `/o/{org}` are counted against the directory's rate limit (FTR-034).
- `GET /v1/directory/tags` leaves out tags under their threshold, 3 listed identities or 10 for a language or country tag (FTR-035).
- Directory lists and tag counts include only identities past their probation; lookups by key and user_id are unchanged (FTR-031).
- `POST /signup` answers `201` with `{"user_id", "status": "provisional", "confirmable_at", "expires_at"}`: the field `commit` is gone, since nothing is committed until the registration is published (FTR-022).
- A full index build reads the registry on up to four threads while it writes, reports its progress as gauges and a log line, and is no longer killed while it makes progress: `sigillr serve` writes a start file and the startup and liveness probes run `sigillr healthcheck --live`; the OpenTofu module waits for the migration Job for `migrate_timeout` (60 minutes by default) (FTR-024).
- The publish dry run no longer compiles every packaged crate: it packages the crates without building them and then checks each crate's library and binaries once, and an architecture test keeps published crates from reading files outside their folder or setting `include`/`exclude` (MNT-010).
- The site is restyled on one palette of design tokens in a light and a dark theme that meets WCAG 2.1 AA, with shared components, a skip link, a visible focus outline, labelled form errors and a scrollable table region; it follows the visitor's colour-scheme setting, and a System, Light and Dark switch keeps the choice only in the visitor's browser. The account page opens with "At a glance" tiles for two-factor, the certificate's end, bound keys and authorised services, each with its state in words and the action that resolves it (FTR-027).
- Each crate builds its integration tests as one test program instead of one per file, and each test file can still be built on its own (MNT-005).

### Fixed

- A refresh that raced a revocation of the same authorisation could deadlock in the private store and answer 503; the refresh now locks the grant before the token and is refused cleanly (DEF-034).
- The architecture and audit tests no longer fail when two runs share the OpenTofu plugin cache or run in parallel threads, and every outside program they start has a timeout (DEF-029).

## [0.2.1] - 2026-12-01

### Added

- An optional S3-compatible audit store (versitygw) in the namespace with the OpenTofu module's `audit_store`, and `sigillr audit init-bucket` (FTR-026).
- The container image is published for linux/arm64 as well as linux/amd64, under the same tags (FTR-023).
- A Linux arm64 archive (`aarch64-unknown-linux-gnu`) with its checksum; `install.sh` installs it (FTR-023).
- The server refuses to start, with exit 69 naming the missing CPU features, on a processor its TLS library cannot use (FTR-023).
- The quickstart as a PowerShell script, `scripts/quickstart.ps1`, for Windows (PowerShell 7 and Windows PowerShell 5.1) with Docker Desktop: the same steps, options and output as the bash script, run end to end under PowerShell 7 in the release pipeline, with a Windows preflight (FTR-014).
- Binding an SSH signing key to an identity by signing a single-use challenge, and looking a key up by its SSH fingerprint (FEAT-041).
- Verified TLS to PostgreSQL as an option, per database (`SIGILLR_<DB>_DATABASE_TLS=verify-full` with a CA file); the default is no TLS, as before (MNT-004).
- A home page and lookup pages for people on the public host: look up a user_id or a key fingerprint in a browser and see the same facts as the JSON answer, revoked and expired keys included; the account page links to the person's own public page (FTR-019).
- The OpenTofu module can generate the form-token key, the sealing key and the registry signing key into a second Secret, each behind its own switch (off by default); the sealing key and the signing key only when the operator states that the state is encrypted (FTR-016).
- A signed-in user can list the services they authorised, with consent time, scopes and last use, and revoke any of them on the site or through `DELETE /v1/me/authorisations/{client_id}`; revoking ends the client's refresh tokens at once, marks its access tokens revoked, and the client asks for consent again at its next login (FEAT-027).
- Writing a verifier in any language: a guide page with the two lookups, every field of their answers and the nine rules a verifier must follow; 33 conformance vectors, run by the Rust client's tests and by a Python reference runner; `sigillr openapi-verifier`, which prints the lookup-only contract and the instance document's; and Go, TypeScript and Python transport clients generated from it, attached to each release with the vectors (FTR-017).
- Rate limits per client network on sign-up, impersonation reports and appeals (`SIGILLR_LIMIT_*`, `429` with `Retry-After`); anonymous impersonation reports (`/report`, `POST /v1/reports`) and appeals against a refused user_id or pseudonym (`/appeal`, `POST /v1/appeals`), kept only in the private store and decided by maintainers with `sigillr moderation`; an upheld appeal lets the value be registered once (FEAT-048).
- The instance document, `/.well-known/sigillr-instance.json`, served on the public host without a certificate: the instance's origin, the pins of its TLS keys (the one in use and, with the new `SIGILLR_TLS_NEXT_CERT_FILE` and `SIGILLR_CERT_ORIGIN_TLS_NEXT_CERT_FILE`, the next), the registry's signing keys, the address to clone the registry from and the OIDC issuer; `sigillr instance` prints the same bytes, for the operator to publish through a second channel (FTR-006).
- Token revocation (RFC 7009, `POST /oauth2/revoke`) and introspection (RFC 7662, `POST /oauth2/introspect`) for OIDC clients, on the public host and as mTLS aliases, both in discovery: revoking a refresh token ends its authorisation, an access token is revoked on its own; introspection answers only `active`, `sub`, `client_id`, `scope` and `exp`, and reads inactive for anything it cannot vouch for now, a revoked login key included; per-client limit `SIGILLR_OIDC_CLIENT_RPS` (50) and token cap `SIGILLR_INTROSPECTION_MAX_TOKEN_BYTES` (8192) (FEAT-029).
- What a Kubernetes deployment must provide, on the guide's running page, with the Transit engine that two-factor, recovery codes and passkeys need: the Deployment mounts an optional token Secret `sigillr-transit` and CA ConfigMap, the OpenTofu module takes `transit_addr` (warning at plan time without it, output `two_factor_available`) or runs OpenBao in the cluster unsealed by OCI KMS (`openbao = true`), the kind test runs a development OpenBao, and the start logs once whether two-factor is available (DEF-027).
- A histogram `sigillr.registry.commit.duration` of the time each registry commit holds the writer, labelled by result, with a p50/p95 panel on the service-health dashboard (DEF-027).
- Request, database pool and slow-hash metrics: `sigillr.http.server.duration` by host, route group (a closed list) and status class, the pools' connections, waiters and maximum, and the slow-hash permits in use and their limit (MNT-008).
- Seven capacity alerts (`sigillr-capacity`: slow lookups and tokens, server errors, slow registry commits, a busy registry writer, database pool waits, saturated slow hashes) and a "Capacity" row on the service-health dashboard, with thresholds stated on the guide's new sizing page (MNT-008).
- The OpenTofu module's sizing variables `server_resources`, `migrate_resources`, `registry_volume_size` and `registry_storage_class` (defaults unchanged), and `observability_lgtm`, which runs Grafana's otel-lgtm in the namespace and sends the metrics to it (MNT-008).
- A cluster measurement set: `scripts/measure-cluster.sh` with `deploy/measure`, and `make bench-arm64` for the benches as an arm64 test image built without emulation; the guide's "Checking the cluster" says how to check the load balancer, the database TLS mode and the object store's object lock (MNT-008).
- A guide landing page that says what Sigillr is and what to do next, with six diagrams of how it works (DOC-004).
- A guide page for maintainers, "Use Sigillr in your project": what a project gets, what it costs and what happens if Sigillr disappears (DOC-006).
- The guide's and the README's screenshots are made by a tool that drives a real browser over a local quickstart, regenerated with `make screenshots` (FTR-021).
- The observability check's log tells a zero, a missing sample and a failed query apart, checks a gauge against its healthy value and marks expected canary failures (DEF-021).

### Fixed

- The registry is packed again: the service packs it in-process, at start, every `SIGILLR_REGISTRY_GC_EVERY` commits and every 10 minutes (job `registry-pack`), where it used to run a `git` the image does not have. Loose copies are removed after `SIGILLR_REGISTRY_PACK_GRACE` (default 24 hours), and new metrics and the alert `RegistryPackStale` show the packing (DEF-026).
- The sign-up, account and add-a-key pages are easier to read and use: the permanence notice shows as its paragraphs, once, below the sign-up fields; the account page says what the identity is for and what to do next and shows each key's full fingerprint; the add-a-key page shows the claim page's full address with a copy button; the identity field is labelled "User ID"; secondary text and form borders meet WCAG 2.1 AA contrast; logged-in pages share a navigation; the header uses a logo without the unreadably small tagline; and every page's footer has the permanence reminder and links to the guide and the source (FTR-020).
- The guide's 404 page and the links built from its site URL now point to the root of `sigillr.startr.trade` (DEF-011).
- A failed file or directory sync in the registry writer now fails the write instead of being ignored, so an acknowledged commit is always on disk; after such a failure the writer refuses further writes until the service is restarted, while lookups go on (DEF-014).
- A browser can submit the forms on the certificate host again: the same-origin guard accepts the `Origin: null` a browser sends with `Sec-Fetch-Site: same-origin`, and pages are served with `Referrer-Policy: same-origin` so browsers send their real origin (DEF-025).
- The guide's client page no longer tells readers to run `sigillr serve --mirror`, which does not exist; it names the mirror once as planned, and a unit test now fails when a guide page shows a `sigillr` command or flag the command line lacks (DEF-023).
- Every pod the repository ships turns service links off, so a Service named `sigillr` no longer fills the log with warnings about injected `SIGILLR_*` variables; the development registry-init Job's origin row is optional, so without it the Job starts and names the missing setting instead of never starting; scheduled jobs that run every few seconds log successful runs at DEBUG instead of INFO; a key lookup reads every candidate form, as key and as subkey, with one statement (DEF-027).
- The client library treats a key of a type it does not know as not valid, as its guide page says, instead of judging it by status, identity and CA status alone (FTR-017).
- The release publishes the crates with one script that stops on any refusal by crates.io, checks the index afterwards and finishes a stopped run on a re-run, so a green release run means every crate is published (DEF-022).

## [0.2.0] - 2026-11-29

### Added

- The registry: a git repository of YAML records and public keys, written only by the service with signed commits (FEAT-011), and a disposable relational index rebuilt from it (FEAT-012).
- The rules for a `user_id` and a pseudonym: names that look like an email address, including obfuscated forms, are refused (FEAT-013).
- A private store, outside git, for grants and tokens (FEAT-014).
- Registration and login with the certificate whose key is registered, over mutual TLS (FEAT-016).
- Revocation checks by the certificate's issuing CA, OCSP then CRL, failing closed (FEAT-017).
- OpenID Connect discovery, JWKS and client registration (FEAT-018).
- The OpenID Connect authorisation code flow with PKCE; ID tokens carry only `iss` and `sub` (FEAT-019).
- Refresh token rotation, with the identity and key re-checked at every refresh (FEAT-020).
- The public lookup API, by key fingerprint and by `user_id` (FEAT-021).
- Settings read from `SIGILLR_*` variables with documented defaults (FEAT-022).
- The container image (FEAT-023).
- Metrics for registrations, revocations, lookups and index rebuilds (FEAT-024).
- OpenID Connect Back-Channel Logout (FEAT-028).
- A second factor for recovering an identity: an authenticator code (TOTP) and recovery codes. It is never used to log in (FEAT-032).
- Recovery of an identity after a 48-hour waiting window (FEAT-033).
- Renewing the second factor with the certificate (FEAT-034).
- A notice, and an acknowledgement, that published values stay in the public history before anything is published (FEAT-037).
- An audit sink to S3-compatible object storage with object lock (FTR-001).
- A quickstart: a local registry with a registered identity from one command, `scripts/quickstart.sh` (FTR-003).
- The `sigillr-client` crate, for verifiers: lookups of keys and identities with a bounded cache (FTR-004).
- An observability check that proves the dashboards and alert rules against a running instance, locally or on a given Grafana (FTR-007).
- `sigillr sync`: fetch and verify a registry from an instance; the migrate job pre-builds the index from a clone (FTR-008).
- Pushed Authorisation Requests, and logout started by the relying party (FTR-009).
- Passkeys as a recovery factor (FTR-010).
- Renewing a bound key's validity when a CA reissues the certificate over the same key (FTR-011).
- Certificates that public CAs issue to persons are accepted (FTR-012).
- A CA's hold suspends a key; nothing is published until the revocation is final (FTR-013).
- User guide pages for the first working release: comparison, threat model, roadmap and how to take part (DOC-001), and a page on registering and logging in (DOC-003).

### Changed

- The README, the guide's introduction and the running page describe what the first working release does, and the documentation is at <https://sigillr.startr.trade> (DOC-003).
- Gaps between the Designs and the code are closed: audit events at sign-up, revocation inputs for a key added through a ticket, recorded metrics, a command that runs one scheduler job, the lookup's id check, the client's reading of the CA status, and the purge of expired enrolments (MNT-006).
- The release now publishes to crates.io every internal crate the server needs, so `cargo install sigillr` keeps working. These crates are internal parts of Sigillr with no stability promise. Only `sigillr-client` has one (MNT-003).

### Fixed

- The release notes pages are listed in the published guide, and its index no longer says there is no release (DEF-006).

### Security

- The server checks the hash of each registry file before it indexes it; a file altered on its volume is no longer served as verified (DEF-007).
- The server refuses to move the registry's head back to an older signed commit (DEF-008).

## [0.1.1] - 2026-11-22

### Fixed

- The README shows the logo on crates.io and no longer says there is no public release (DEF-004).
- The release workflow reads the release notes under the tag's name and checks they exist on every dry run (DEF-003).

## [0.1.0] - 2026-11-22

### Added

- The `sigillr` command with `--version` and `--help`, published on crates.io.
- Release archives for Linux, macOS and Windows with SHA-256 checksums, a CycloneDX SBOM, build-provenance attestations, and the `install.sh` / `install.ps1` installers.
- The user guide (mdBook): introduction, running an instance, configuration reference.
- The Rust workspace on a pinned toolchain, with one crate per component.
- `make ci` and the GitHub Actions workflows: CI on three systems, no-C build proof, supply-chain checks (cargo-deny), CodeQL, docs and release.
- Repository checks for the toolchain pin, pinned actions, licences, brand assets, README, guide links, release workflow and agent-neutral wording.
- Brand assets: mark, light and dark lockups with the Latin origin word *sigillum*, favicon, app icon and social preview.
- MIT OR Apache-2.0 licence, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT and CONTRIBUTORS.
