# Configuration

sigillr reads its configuration from the environment, once, at start. A change means a restart.
Every variable is `SIGILLR_<NAME>`. A secret (marked *secret* below) may instead be given as
`SIGILLR_<NAME>_FILE`, the path of a file holding it, such as a mounted Kubernetes Secret; the
file's trailing newline is stripped. Setting both forms is an error. An empty value counts as not
set.

The one-off commands read their database addresses the same way: `sigillr migrate` takes
`SIGILLR_PRIVATE_DATABASE_URL` or `SIGILLR_PRIVATE_DATABASE_URL_FILE`, and `sigillr index prepare`
and `sigillr index status` take `SIGILLR_INDEX_DATABASE_URL` or `SIGILLR_INDEX_DATABASE_URL_FILE`,
with the same rules. The Kubernetes migration Job mounts the two addresses as files, so no
database password is in its environment.

The service refuses to start, exit code 78, when a required setting is missing or any value is
invalid. It names every problem, one per line, so they can all be fixed in one pass. A `SIGILLR_*`
variable that names no setting is logged as a warning (it is likely a typo) and otherwise ignored.

`sigillr config show` prints each setting's effective value and where it came from (default, env
or file). Secrets are printed as `(set)`, never their value.

| Setting | Variable | Default | Status |
|---|---|---|---|
| registry repository location | `SIGILLR_REGISTRY_PATH` | required | read |
| registry signing key | `SIGILLR_REGISTRY_SIGNING_KEY_FILE` | required | read |
| extra trusted registry signers | `SIGILLR_REGISTRY_EXTRA_SIGNERS_FILE` | unset | read |
| commits between registry packing passes | `SIGILLR_REGISTRY_GC_EVERY` | `1000` | read |
| registry pack grace | `SIGILLR_REGISTRY_PACK_GRACE` | `24h` | read |
| index database (*secret*) | `SIGILLR_INDEX_DATABASE_URL` | required | read |
| index connections | `SIGILLR_INDEX_MAX_CONNECTIONS` | `10` | read |
| index follow interval | `SIGILLR_INDEX_FOLLOW_INTERVAL` | `5s` | read |
| index catch-up timeout | `SIGILLR_INDEX_CATCHUP_TIMEOUT` | `2s` | read |
| index database TLS | `SIGILLR_INDEX_DATABASE_TLS` | `off` | read |
| index database CA certificates | `SIGILLR_INDEX_DATABASE_CA_FILE` | unset | read |
| registry clone address | `SIGILLR_SYNC_UPSTREAM` | unset | read |
| pinned registry instance | `SIGILLR_SYNC_INSTANCE` | unset | read |
| pinned registry signers | `SIGILLR_SYNC_TRUSTED_SIGNERS` | unset | read |
| registry copy directory | `SIGILLR_SYNC_CLONE` | unset | read |
| registry clone connection host | `SIGILLR_SYNC_CONNECT_TO` | unset | read |
| registry clone CA certificates | `SIGILLR_SYNC_CA_FILE` | unset | read |
| registry clone time limit | `SIGILLR_SYNC_TIMEOUT` | `120s` | read |
| registry clone connect timeout | `SIGILLR_SYNC_CONNECT_TIMEOUT` | `5s` | read |
| registry clone size limit | `SIGILLR_SYNC_MAX_BYTES` | `512MiB` | read |
| registry clone object limit | `SIGILLR_SYNC_MAX_OBJECTS` | `5000000` | read |
| registry copy full check interval | `SIGILLR_SYNC_FULL_CHECK_EVERY` | `24h` | read |
| serving mode | `SIGILLR_MODE` | `service` | read |
| mirror sync interval | `SIGILLR_MIRROR_SYNC_INTERVAL` | `15m` | read |
| mirror staleness limit | `SIGILLR_MIRROR_STALE_AFTER` | `24h` | read |
| private store database (*secret*) | `SIGILLR_PRIVATE_DATABASE_URL` | required | read |
| private store connections | `SIGILLR_PRIVATE_MAX_CONNECTIONS` | `5` | read |
| ended authorisations kept | `SIGILLR_PRIVATE_KEEP_ENDED_GRANTS` | `30d` | read |
| private store database TLS | `SIGILLR_PRIVATE_DATABASE_TLS` | `off` | read |
| private store database CA certificates | `SIGILLR_PRIVATE_DATABASE_CA_FILE` | unset | read |
| public origin (OIDC issuer) | `SIGILLR_PUBLIC_ORIGIN` | required | read |
| listen address | `SIGILLR_LISTEN` | `0.0.0.0:8443` | read |
| certificate host origin | `SIGILLR_CERT_ORIGIN` | unset | read |
| public host TLS certificate | `SIGILLR_TLS_CERT_FILE` | required | read |
| public host TLS key | `SIGILLR_TLS_KEY_FILE` | required | read |
| certificate host TLS certificate | `SIGILLR_CERT_ORIGIN_TLS_CERT_FILE` | unset | read |
| certificate host TLS key | `SIGILLR_CERT_ORIGIN_TLS_KEY_FILE` | unset | read |
| public host next TLS certificate | `SIGILLR_TLS_NEXT_CERT_FILE` | unset | read |
| certificate host next TLS certificate | `SIGILLR_CERT_ORIGIN_TLS_NEXT_CERT_FILE` | unset | read |
| form token key (*secret*) | `SIGILLR_CSRF_KEY` | required | read |
| key ticket lifetime | `SIGILLR_KEY_TICKET_TTL` | `10m` | read |
| signing-key challenge lifetime | `SIGILLR_KEY_CHALLENGE_TTL` | `10m` | read |
| signing-key challenges per hour | `SIGILLR_KEY_CHALLENGES_PER_HOUR` | `10` | read |
| keys per identity | `SIGILLR_MAX_KEYS_PER_IDENTITY` | `20` | read |
| smallest RSA signing key (bits) | `SIGILLR_KEY_MIN_RSA_BITS` | `3072` | read |
| largest signing key (bytes) | `SIGILLR_KEY_MAX_BYTES` | `65536` | read |
| largest key signature (bytes) | `SIGILLR_SIG_MAX_BYTES` | `8192` | read |
| shutdown grace | `SIGILLR_SHUTDOWN_GRACE` | `25s` | read |
| log filter | `SIGILLR_LOG` | `info` | read |
| log format | `SIGILLR_LOG_FORMAT` | json when stdout is not a terminal, else text | read |
| lookup cache lifetime | `SIGILLR_LOOKUP_CACHE_MAX_AGE` | `60s` | read |
| waiting window for recovery and disable | `SIGILLR_WAITING_WINDOW` | `48h` | read |
| authorisation code lifetime | `SIGILLR_AUTH_CODE_LIFETIME` | `60s` | read |
| ID token lifetime | `SIGILLR_ID_TOKEN_LIFETIME` | `5m` | read |
| access token lifetime | `SIGILLR_ACCESS_TOKEN_LIFETIME` | `10m` | read |
| authorisation screen lifetime | `SIGILLR_AUTHORIZE_TXN_TTL` | `10m` | read |
| oldest DPoP proof accepted | `SIGILLR_DPOP_MAX_AGE` | `60s` | read |
| DPoP clock skew | `SIGILLR_DPOP_SKEW` | `5s` | read |
| client assertion lifetime, at most | `SIGILLR_CLIENT_ASSERTION_MAX_LIFETIME` | `5m` | read |
| pushed request lifetime | `SIGILLR_PAR_LIFETIME` | `60s` | read |
| every client must push its requests | `SIGILLR_REQUIRE_PAR` | `false` | read |
| longest token introspected or revoked (bytes) | `SIGILLR_INTROSPECTION_MAX_TOKEN_BYTES` | `8192` | read |
| revocation and introspection requests per client per second | `SIGILLR_OIDC_CLIENT_RPS` | `50` | read |
| refresh idle limit | `SIGILLR_REFRESH_IDLE` | `7d` | read |
| refresh absolute limit | `SIGILLR_REFRESH_ABSOLUTE` | `30d` | read |
| cached OCSP/CRL answer reuse, at most | `SIGILLR_REVOCATION_CACHE_MAX` | `1h` | read |
| OCSP/CRL clock skew allowed | `SIGILLR_REVOCATION_SKEW` | `5m` | read |
| OCSP/CRL request timeout | `SIGILLR_REVOCATION_FETCH_TIMEOUT` | `3s` | read |
| revocation check timeout | `SIGILLR_REVOCATION_TOTAL_TIMEOUT` | `6s` | read |
| CA revocation sweep interval | `SIGILLR_REVOCATION_SWEEP_INTERVAL` | `1h` | read |
| CRL cache size | `SIGILLR_REVOCATION_CRL_CACHE_BYTES` | `64MiB` | read |
| revocation fetches to private addresses | `SIGILLR_REVOCATION_ALLOW_PRIVATE_ADDRESSES` | `false` | read |
| accepted certificate issuers | `SIGILLR_ACCEPTED_ISSUERS` | unset | read |
| accept public certificate authorities | `SIGILLR_PUBLIC_ROOTS` | `true` | read |
| public root bundle, replacing the built-in one | `SIGILLR_PUBLIC_ROOTS_FILE` | unset | read |
| OIDC operator clients file | `SIGILLR_CLIENTS_FILE` | unset | read |
| client registration initial token hashes (*secret*) | `SIGILLR_DCR_INITIAL_TOKEN_HASHES` | unset | read |
| sealer | `SIGILLR_SEALER` | `local` | read |
| sealing key (*secret*) | `SIGILLR_SEAL_KEY` | required | read |
| OIDC signing key lifetime | `SIGILLR_OIDC_KEY_LIFETIME` | `90d` | read |
| OIDC signing key pre-publication | `SIGILLR_OIDC_KEY_PREPUBLISH` | `7d` | read |
| OIDC signing key overlap | `SIGILLR_OIDC_KEY_OVERLAP` | `14d` | read |
| OIDC RSA key size | `SIGILLR_OIDC_RSA_BITS` | `2048` | read |
| Sigstore trust roots | `SIGILLR_SIGSTORE_ROOTS` | unset | read |
| largest Sigstore certificate (bytes) | `SIGILLR_SIGSTORE_MAX_CERT_BYTES` | `16384` | read |
| longest Sigstore chain | `SIGILLR_SIGSTORE_MAX_CHAIN_DEPTH` | `4` | read |
| TOTP key service address | `SIGILLR_TRANSIT_ADDR` | unset | read |
| TOTP key service mount | `SIGILLR_TRANSIT_MOUNT` | `transit` | read |
| TOTP key name | `SIGILLR_TRANSIT_TOTP_KEY` | `sigillr-totp` | read |
| TOTP key service token file | `SIGILLR_TRANSIT_TOKEN_FILE` | unset | read |
| TOTP key service CA certificates | `SIGILLR_TRANSIT_CA_FILE` | unset | read |
| TOTP key service timeout | `SIGILLR_TRANSIT_TIMEOUT` | `2s` | read |
| second-factor failures before lockout | `SIGILLR_2FA_MAX_FAILURES` | `5` | read |
| second-factor failure window | `SIGILLR_2FA_WINDOW` | `15m` | read |
| second-factor lockout | `SIGILLR_2FA_LOCKOUT` | `15m` | read |
| two-factor set-up lifetime | `SIGILLR_2FA_ENROL_TTL` | `10m` | read |
| name shown by authenticator apps | `SIGILLR_TOTP_ISSUER` | `Sigillr` | read |
| recovery-code hash memory (KiB) | `SIGILLR_ARGON2_M_KIB` | `19456` | read |
| recovery-code hash passes | `SIGILLR_ARGON2_T` | `2` | read |
| recovery-code hash lanes | `SIGILLR_ARGON2_P` | `1` | read |
| concurrent slow hashes | `SIGILLR_SLOW_HASH_CONCURRENCY` | `2` | read |
| pending second-factor renewal lifetime (seconds) | `SIGILLR_2FA_RENEW_PENDING_TTL_SECS` | `600` | read |
| second-factor renewals per hour | `SIGILLR_2FA_RENEW_PER_HOUR` | `3` | read |
| recovery finaliser interval | `SIGILLR_RECOVERY_FINALISER_INTERVAL` | `60s` | read |
| recovery failures a day before lockout | `SIGILLR_RECOVERY_MAX_FAILURES_PER_DAY` | `20` | read |
| disable finaliser interval | `SIGILLR_DISABLE_FINALISER_INTERVAL` | `60s` | read |
| wait for logout notices before a disable's purge | `SIGILLR_DISABLE_LOGOUT_WAIT` | `60s` | read |
| wait after a cancelled disable before another | `SIGILLR_DISABLE_COOLDOWN` | `24h` | read |
| audit object store endpoint | `SIGILLR_AUDIT_S3_ENDPOINT` | unset | read |
| audit bucket | `SIGILLR_AUDIT_S3_BUCKET` | unset | read |
| audit object store region | `SIGILLR_AUDIT_S3_REGION` | `us-east-1` | read |
| audit writer key id | `SIGILLR_AUDIT_S3_ACCESS_KEY_ID` | unset | read |
| audit writer secret key (*secret*) | `SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY` | unset | read |
| audit retention | `SIGILLR_AUDIT_RETENTION` | `2557d` | read |
| audit spool directory | `SIGILLR_AUDIT_SPOOL_DIR` | unset | read |
| audit spool limit | `SIGILLR_AUDIT_SPOOL_MAX` | `1GiB` | read |
| audit batch size | `SIGILLR_AUDIT_BATCH_MAX_BYTES` | `1MiB` | read |
| audit batch age | `SIGILLR_AUDIT_BATCH_MAX_AGE` | `5s` | read |
| logout delivery timeout (seconds) | `SIGILLR_LOGOUT_TIMEOUT_SECS` | `5` | read |
| logout token lifetime (seconds) | `SIGILLR_LOGOUT_TOKEN_TTL_SECS` | `120` | read |
| logout retry waits (seconds) | `SIGILLR_LOGOUT_BACKOFF_SECS` | `10,60,300,1800,7200` | read |
| logout deliveries in flight | `SIGILLR_LOGOUT_MAX_IN_FLIGHT` | `8` | read |
| logout deliveries to private addresses | `SIGILLR_LOGOUT_ALLOW_PRIVATE_TARGETS` | `false` | read |
| sign-ups per client | `SIGILLR_LIMIT_SIGNUP` | `5/3600` | read |
| sign-ups per IPv6 /48 | `SIGILLR_LIMIT_SIGNUP_WIDE` | `50/3600` | read |
| impersonation reports per client | `SIGILLR_LIMIT_REPORT` | `10/86400` | read |
| appeals per client | `SIGILLR_LIMIT_APPEAL` | `3/86400` | read |
| directory requests per client | `SIGILLR_LIMIT_DIRECTORY` | `120/60` | read |
| IPv4 client prefix (bits) | `SIGILLR_LIMIT_V4_PREFIX` | `32` | read |
| IPv6 client prefix (bits) | `SIGILLR_LIMIT_V6_PREFIX` | `64` | read |
| rate-limit table size | `SIGILLR_LIMIT_MAX_ENTRIES` | `100000` | read |
| decided reports kept (days) | `SIGILLR_REPORT_RETENTION_DAYS` | `90` | read |
| decided appeals kept (days) | `SIGILLR_APPEAL_RETENTION_DAYS` | `30` | read |
| unused name allowances kept (days) | `SIGILLR_ALLOWANCE_DAYS` | `30` | read |
| organisation invitation lifetime (days) | `SIGILLR_ORG_INVITE_TTL_DAYS` | `14` | read |
| members per organisation | `SIGILLR_ORG_MAX_MEMBERS` | `1000` | read |
| organisation invitations per organisation a day | `SIGILLR_ORG_INVITES_PER_ORG_PER_DAY` | `50` | read |
| organisation code lifetime (days) | `SIGILLR_ORG_CODE_TTL_DAYS` | `14` | read |
| organisation codes per identity in 30 days | `SIGILLR_ORG_CODES_PER_IDENTITY` | `5` | read |
| days members see that an organisation ended or removed them (0 off) | `SIGILLR_ORG_END_NOTICE_DAYS` | `30` | read |
| batch removals per organisation a day | `SIGILLR_ORG_BATCH_PER_ORG_PER_DAY` | `20` | read |
| directory page length | `SIGILLR_DIRECTORY_PAGE_SIZE` | `50` | read |
| longest directory page | `SIGILLR_DIRECTORY_MAX_PAGE_SIZE` | `100` | read |
| directory probation | `SIGILLR_DIRECTORY_PROBATION` | `7d` | read |
| directory facet scan limit | `SIGILLR_DIRECTORY_FACET_SCAN_MAX` | `50000` | read |
| key binding life | `SIGILLR_BINDING_LIFE` | `395d` | read |
| confirmation window before a binding ends | `SIGILLR_BINDING_CONFIRM_WINDOW` | `60d` | read |
| time with no valid key before parking | `SIGILLR_PARK_AFTER` | `365d` | read |
| park job interval | `SIGILLR_PARK_EVERY` | `1h` | read |
| identities parked per run | `SIGILLR_PARK_BATCH` | `100` | read |
| wait before a login publishes a registration | `SIGILLR_PROVISIONAL_CONFIRM_AFTER` | `24h` | read |
| provisional registration lifetime | `SIGILLR_PROVISIONAL_LIFETIME` | `7d` | read |
| provisional registrations held at once | `SIGILLR_PROVISIONAL_MAX` | `50000` | read |
| reserved names before provisional identities stop | `SIGILLR_RESERVED_NAMES_MAX` | `1000000` | read |
| domain proof re-check interval | `SIGILLR_DOMAIN_PROOF_RECHECK` | `24h` | read |
| domain proof grace window | `SIGILLR_DOMAIN_PROOF_GRACE` | `7d` | read |
| domain proof life | `SIGILLR_DOMAIN_PROOF_LIFE` | `90d` | read |
| domain proof checks to private addresses | `SIGILLR_DOMAIN_PROOF_ALLOW_PRIVATE_ADDRESSES` | `false` | read |
| operator name | `SIGILLR_OPERATOR_NAME` | unset | read |
| operator website | `SIGILLR_OPERATOR_URL` | unset | read |
| operator privacy page | `SIGILLR_OPERATOR_PRIVACY_URL` | unset | read |
| operator terms page | `SIGILLR_OPERATOR_TERMS_URL` | unset | read |
| operator security contact | `SIGILLR_OPERATOR_SECURITY_CONTACT` | unset | read |
| operator abuse contact | `SIGILLR_OPERATOR_ABUSE_CONTACT` | unset | read |
| security.txt validity | `SIGILLR_SECURITY_TXT_VALIDITY` | `90d` | read |

Status `read` means the binary reads and checks the setting; `reserved` means the name
is documented and accepted, but nothing reads it. Every setting listed here is `read`.

### The operator's pages and contacts

Legal and operator pages belong to whoever runs an instance, so the software carries none of its
own. These settings let an operator say who they are and where their privacy policy, terms and
contacts are. All are unset by default: the software names no operator.

- `SIGILLR_OPERATOR_NAME`: text, at most 100 characters, and, lowercased, a reserved user_id.
- `SIGILLR_OPERATOR_URL`, `SIGILLR_OPERATOR_PRIVACY_URL`, `SIGILLR_OPERATOR_TERMS_URL`: an https URL.
- `SIGILLR_OPERATOR_SECURITY_CONTACT`, `SIGILLR_OPERATOR_ABUSE_CONTACT`: a `mailto:` address or an
  https URL.
- `SIGILLR_SECURITY_TXT_VALIDITY`: a duration from `1d` to `365d`; `Expires` in security.txt is the
  time of the request plus this.

A value that breaks its rule stops the service at start, with a message naming the setting. The
pages show only what is set; see [Describing the operator](running.md#describing-the-operator).
With the OpenTofu module, the name is `operator_name` and the other settings go in `extra_settings` (see [Deploy to Kubernetes](running.md#deploy-to-kubernetes)).
An example, with the values the public instance sets in its deployment (not defaults of the
software):

```sh
SIGILLR_OPERATOR_NAME=provr
SIGILLR_OPERATOR_URL=https://provr.dev
SIGILLR_OPERATOR_PRIVACY_URL=https://provr.dev/privacy
SIGILLR_OPERATOR_TERMS_URL=https://provr.dev/terms
SIGILLR_OPERATOR_SECURITY_CONTACT=mailto:report-security@startr.trade
SIGILLR_OPERATOR_ABUSE_CONTACT=mailto:report-abuse@startr.trade
```

Audit events go to an object-locked S3-compatible bucket when `SIGILLR_AUDIT_S3_ENDPOINT` is set
(`https://…`; `http://` only for a local test store). `SIGILLR_AUDIT_S3_BUCKET`,
`SIGILLR_AUDIT_S3_ACCESS_KEY_ID`, `SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY` and
`SIGILLR_AUDIT_SPOOL_DIR` are then required. `SIGILLR_AUDIT_RETENTION` may only be lengthened.
Without an endpoint, audit events are only logged, which is for development only; `/readyz` then
reports `"audit": {"sink": "tracing"}`. See [Auditing](auditing.md).

When an authorisation, a key or a certificate is revoked, each client that registered a
`backchannel_logout_uri` is sent an OpenID Connect Back-Channel Logout token. A delivery that
fails is retried five times over about two and a half hours (after 10 s, 1 min, 5 min, 30 min
and 2 h, `SIGILLR_LOGOUT_BACKOFF_SECS`, a comma-separated list of seconds), then given up.
Receivers must be `https` with a certificate from a public CA, on a public address;
`SIGILLR_LOGOUT_ALLOW_PRIVATE_TARGETS=true` also allows internal addresses and loopback `http`,
for tests and local clusters only.

An organisation's verified domain ([Verify an organisation](verify-an-organisation.md)) is
re-checked every `SIGILLR_DOMAIN_PROOF_RECHECK`; when the checks have failed for
`SIGILLR_DOMAIN_PROOF_GRACE`, or the proof reaches the end of its `SIGILLR_DOMAIN_PROOF_LIFE`
without a renewal, the proof lapses. The life must be longer than the grace window plus the
re-check interval. The checks reach only public addresses over `https`;
`SIGILLR_DOMAIN_PROOF_ALLOW_PRIVATE_ADDRESSES=true` also allows internal addresses and loopback
`http`, for tests and local clusters only.

Rate limits are written `<requests>/<seconds>`: `5/3600` allows five in an hour. A client is its
connection's address, grouped by the first `SIGILLR_LIMIT_V4_PREFIX` bits of an IPv4 address and
`SIGILLR_LIMIT_V6_PREFIX` bits of an IPv6 one; no forwarded-for header is read. The counters are
kept in memory, per replica, and never stored or logged. A client over a limit is answered `429`
with `Retry-After` until its window ends. Past `SIGILLR_LIMIT_MAX_ENTRIES` live windows, a new
client is refused for its window. `SIGILLR_LIMIT_SIGNUP_WIDE` is an outer sign-up limit beside the
per-client one: it counts IPv6 clients by their first 48 bits, so one holder of a whole /48 cannot
open a fresh window on each of its networks. It does not apply to IPv4 clients, or when
`SIGILLR_LIMIT_V6_PREFIX` is 48 or less.

Two-factor (TOTP and recovery codes) is available only when `SIGILLR_TRANSIT_ADDR` names an
OpenBao or Vault Transit engine (`https://…`); `SIGILLR_TRANSIT_TOKEN_FILE` is then required. The
token file is re-read when it changes. Without a Transit engine, setting up two-factor answers
`503`.

## Formats

- **Durations** are written as `60s`, `5m`, `48h` or `7d`, and must be longer than zero.
- **Counts** are whole numbers of at least 1.
- **The public origin** is `https://host[:port]` with no path, query or fragment. It is also the
  OpenID Connect issuer. `http://127.0.0.1…` and `http://localhost…` are accepted for local
  development only.
- **Database URLs** use the `postgres://` or `postgresql://` scheme. They carry a password, so
  they are never printed or logged.
- **The registry signing key** is the path of an OpenSSH Ed25519 private key file. Its content is
  never printed.
- **The log format** is `json` or `text`.
- **The log filter** (`SIGILLR_LOG`): a successful run of a scheduled job whose interval is under
  five minutes, and that took under a second, is logged at DEBUG (logout delivery, the operation
  outbox, the recovery finaliser); `SIGILLR_LOG=info,sigillr_account::jobs=debug` brings those lines
  back.

## Command-line variables

The `sigillr` commands that run beside the service read their own variables, set by a flag first:

- `SIGILLR_CLIENT_INSTANCE` is the instance origin the verifying commands query; required unless
  `--instance` or git config `sigillr.instance` gives it.
- `SIGILLR_CLIENT_ONLINE` is the online service's base URL, else git config `sigillr.online`;
  unset, the instance is used.
- `SIGILLR_CLIENT_MIRROR` is a mirror to read every answer from, else git config `sigillr.mirror`;
  unset, none.
- `SIGILLR_HEALTHCHECK_ADDR` is the address `sigillr healthcheck` probes; unset, it is 127.0.0.1
  on the port of `SIGILLR_LISTEN`.

## Notes

- The code, token and refresh lifetimes, the pushed request lifetime and the OCSP/CRL cache
  limit follow the OAuth 2.0 Security Best Current Practice (RFC 9700). They may only be
  shortened: a value above the default is refused. The pushed request lifetime is at least
  `10s`.
- The refresh token is rotated on every use, and never outlives the login certificate. The CA
  revocation status is re-checked at every login and every token refresh; with no fresh OCSP or
  CRL answer, a login is refused.
- The housekeeping interval, connection counts and index intervals are starting values, to be
  tuned by benchmark.
- Three kinds of certificate sign up and log in:
  - self-signed certificates, always;
  - certificates from the operator's own certificate authorities: `SIGILLR_ACCEPTED_ISSUERS` is
    the path of a PEM bundle of them (unset: none). They are tried first, and a leaf with no
    extended key usage, or one that allows client authentication, is accepted;
  - certificates that public certificate authorities issue to persons, under the public roots
    built into the binary: Mozilla's web and email roots, generated from CCADB's published report
    (`make public-roots`, refreshed and committed at each release; its source, date and hashes
    are in `crates/sigillr-pki/public-roots/SOURCE`). Roots with a Mozilla distrust date for every
    purpose they are trusted for, or with name constraints Mozilla applies, are left out.
    `SIGILLR_PUBLIC_ROOTS_FILE` replaces the built-in set with another PEM bundle; a file that
    cannot be read or holds no certificate stops the start (exit code 78).
- Which public-CA certificates are a person's identity: every intermediate must allow client
  authentication or email protection (or carry no extended key usage), and the leaf must be
  marked for client authentication or email protection. A leaf marked for server authentication
  is refused as `server_certificate`, even when it also allows client authentication; a leaf with
  no extended key usage is refused as `issuer_not_accepted`. In short, under a public root:
  - no extended key usage: refused;
  - client authentication: accepted;
  - email protection only: accepted (an operator CA refuses it);
  - server authentication, alone or with client authentication: refused (an operator CA accepts
    the dual-use one).
- `SIGILLR_PUBLIC_ROOTS=false` turns the public roots off: only self-signed certificates and the
  operator's CAs are accepted, and `SIGILLR_PUBLIC_ROOTS_FILE` is ignored with a warning. Keys
  already bound under a public root then fail login with `issuer_not_accepted`; their CA
  revocation sweep and their lookup status go on, and their existing OIDC refresh grants keep
  refreshing until their absolute lifetime, since the refresh re-check does not verify the
  chain. The start log says how many anchors each set holds: `accepted issuers: operator=<n>
  public=<m>`. OIDC `tls_client_auth` trusts only the operator's CAs, never the public roots.
- Install the certificate with its intermediate certificates: browsers send what was installed,
  and Sigillr fetches no missing intermediates. The server names no CA in its certificate
  request, so browsers offer every client certificate they hold.
- What is kept and published: nothing of a certificate's subject or alternative names (a name or
  an email address in it) is stored, logged or published. The registry publishes permanently the
  public key, its validity and the issuing CA's name; the private store keeps the serial, the
  issuing CA's certificate, the OCSP and CRL addresses and the end of validity, for revocation
  checks. Anyone who holds the certificate can compute its key's fingerprint and find the
  user_id, and version 2 of the permanence notice says so before anything is published.
- OCSP privacy: each OCSP request tells the CA that the certificate with this serial is in use
  with this Sigillr instance, at login when no answer is cached and at each sweep (at most hourly
  per key). A CRL fetch reveals nothing about one certificate.
- With `SIGILLR_CERT_ORIGIN` unset, one host serves both the public pages and the certificate
  login (single-host development mode). When it is set, its host is the certificate host's TLS
  name, and `SIGILLR_CERT_ORIGIN_TLS_CERT_FILE` and `SIGILLR_CERT_ORIGIN_TLS_KEY_FILE` become
  required: that host's own server certificate and key.
- Passkeys (FTR-010) are bound to the certificate host: its host name is their relying-party ID
  and its origin the only one they answer (in single-host mode, `SIGILLR_PUBLIC_ORIGIN`'s).
  There is no setting of their own. **Renaming the certificate host orphans every passkey**:
  people then recover with a code and add their passkeys again.
- `SIGILLR_TLS_CERT_FILE` and `SIGILLR_TLS_KEY_FILE` are the public host's PEM server
  certificate chain and key, such as a mounted Kubernetes Secret; changed files are picked up
  without a restart.
- `SIGILLR_TLS_NEXT_CERT_FILE` and `SIGILLR_CERT_ORIGIN_TLS_NEXT_CERT_FILE` name the certificate
  each host will change to next. They are read only for its pin, which the instance document
  lists beside the one in use so clients can pin it before the change; the listener never serves
  them. The second is valid only with `SIGILLR_CERT_ORIGIN` set. A file that is not a
  certificate makes the instance document unavailable until it is fixed.
- `SIGILLR_CSRF_KEY` is 32 random bytes in base64 (for example `openssl rand -base64 32`); it
  signs the form tokens.
- `SIGILLR_SEALER` is `local`, the only sealer so far: the OIDC signing keys are sealed at rest
  with AES-256-GCM under `SIGILLR_SEAL_KEY`, which is then required: 32 random bytes in base64
  (for example `openssl rand -base64 32`). Keep it apart from the private store's backups, so a
  stolen backup alone opens nothing.
- `SIGILLR_CLIENTS_FILE` is the path of the YAML file of operator-registered OIDC clients (see
  the OpenID Connect page); unset, there are none. Changes take effect at the next start. Only
  this file can mark a public client `dpop_exempt`.
- `SIGILLR_DCR_INITIAL_TOKEN_HASHES` is a comma-separated list of the SHA-256 hashes, in hex, of
  the initial access tokens that may register clients at `/oauth2/register`
  (`sigillr oidc new-initial-token` prints a token and its hash). Unset, every registration is
  refused with `401`.
- The signing keys rotate as ADR-0003 decides: each signs for `SIGILLR_OIDC_KEY_LIFETIME`, is
  published `SIGILLR_OIDC_KEY_PREPUBLISH` before it signs, and stays published
  `SIGILLR_OIDC_KEY_OVERLAP` after. `SIGILLR_OIDC_RSA_BITS` is at least 2048 (RFC 7518).
- `SIGILLR_SIGSTORE_ROOTS` is a PEM bundle of the Fulcio root and intermediates whose signing
  certificates `POST /v1/sigstore/resolve` accepts (see the Sigstore page); unset, that route
  answers `501`. A file that cannot be read, or holds no self-signed root, stops the start. The
  start-up log names each root and its SHA-256. A certificate longer than
  `SIGILLR_SIGSTORE_MAX_CERT_BYTES`, or a chain above it of more than
  `SIGILLR_SIGSTORE_MAX_CHAIN_DEPTH` certificates, is refused.
- On SIGTERM the service stops accepting connections and gives requests in flight
  `SIGILLR_SHUTDOWN_GRACE` to finish, under Kubernetes' default 30 s termination grace.
- The index database can be deleted at any time: it is rebuilt from the registry repository.
- The `SIGILLR_SYNC_*` settings are read by `sigillr sync`, by `sigillr migrate` and by a
  mirror, not by the service. `SIGILLR_SYNC_UPSTREAM` is an instance's clone address
  (`https://<origin>/registry.git`; `http://` only to a loopback address, and never with user
  info). With it set, `SIGILLR_SYNC_INSTANCE` (the origin the registry must name) and
  `SIGILLR_SYNC_TRUSTED_SIGNERS` (an OpenSSH `allowed_signers` file, the trust anchor, taken out
  of band) are required. `SIGILLR_SYNC_CLONE` is the copy's directory: `sigillr sync` requires
  it, and `migrate` uses a scratch directory without it. `SIGILLR_SYNC_CONNECT_TO` is a
  `host:port` to connect to while the certificate is still checked against the clone address's
  name. `SIGILLR_SYNC_CA_FILE` holds PEM certificates that replace the system roots; an empty
  file means the system roots. `SIGILLR_SYNC_MAX_BYTES` is a size such as `512MiB`. The time,
  size and object limits are placeholders until the `sync_clone_throughput` bench measures them
  (see [Running](running.md)).
- `SIGILLR_MODE` is `service` or `mirror` (`sigillr serve --mirror` is the same as `mirror`); any
  other value refuses to start. A mirror serves the lookups from the copy in `SIGILLR_SYNC_CLONE`,
  syncs it every `SIGILLR_MIRROR_SYNC_INTERVAL` (`0s`: never), and marks its answers stale once
  the last sync is older than `SIGILLR_MIRROR_STALE_AFTER`.
- The listen port 8443 is the unprivileged HTTPS port, since the image runs as a non-root user.
- Metrics (FEAT-024) use the standard OpenTelemetry variables, not `SIGILLR_*` ones, and are not in
  the table above. `OTEL_EXPORTER_OTLP_ENDPOINT` is the collector's `http` or `https` URL (OTLP over
  gRPC); unset, metrics are off and the server starts as usual. `OTEL_METRIC_EXPORT_INTERVAL` is the
  export interval in milliseconds (default `60000`). `OTEL_SERVICE_NAME` overrides `service.name`
  (default `sigillr`). `OTEL_EXPORTER_OTLP_HEADERS` carries credentials for the collector and is
  never logged. An unparsable endpoint or interval stops the server, naming the variable. On
  shutdown the last metrics are flushed (at most five seconds).

## TLS to PostgreSQL

Each database has its own TLS setting and CA file: `SIGILLR_INDEX_DATABASE_TLS` with
`SIGILLR_INDEX_DATABASE_CA_FILE`, and `SIGILLR_PRIVATE_DATABASE_TLS` with
`SIGILLR_PRIVATE_DATABASE_CA_FILE`. A TLS setting is exactly `off` (the default) or `verify-full`;
any other value is refused.

- `off`: no TLS, as in 0.2.0. A CA file is then refused, so no one believes TLS is on when it is
  not. Each process logs a warning at start: `database connection mode: not encrypted (TLS off)`.
- `verify-full`: the connection is encrypted, the server's certificate must chain to a certificate
  in the CA file, and its name (or IP address) must match the URL's host. The CA file is required
  and is read at start; it is the only trust: there are no built-in roots. Without it the start is
  refused: `missing setting SIGILLR_…_CA_FILE (required while SIGILLR_…_TLS is verify-full; give
  the CA file, or set SIGILLR_…_TLS to off for a connection without TLS)`.

**When `off` is acceptable.** The database runs on the same node as Sigillr, or on a network you
alone control (the instance's own cluster namespace), with the NetworkPolicy limiting who reaches
port 5432 and SCRAM-SHA-256 passwords. `off` to a remote database is your responsibility: Sigillr
does not check where the database is.

**When TLS is required.** Use `verify-full` for any database reached over a network you do not
control, a managed or remote database in particular, with the provider's CA bundle in the CA file
setting. Use the endpoint host name the certificate names, never an IP address it does not list.

**Turning it on.** By hand, for each database: `SIGILLR_…_DATABASE_TLS=verify-full` and
`SIGILLR_…_DATABASE_CA_FILE=<path of the CA certificate>`. On Kubernetes, put the CA certificate in
ConfigMap `sigillr-db-ca` (key `ca.crt`), which the Deployment and the Jobs mount at
`/run/sigillr-db-ca`, and add the four rows to ConfigMap `sigillr` as its comment shows. With the
OpenTofu module it is one variable: `database_tls = "verify-full"` with `database_ca_configmap`
naming that ConfigMap; the module sets the rows and refuses verify-full with `dev_postgres`.

- A provider whose server certificates chain to public CAs may point the setting at the image's
  system bundle, `/etc/ssl/certs/ca-certificates.crt`.
- A provider whose certificate does not carry the connection host name cannot pass verification.
  Use its DNS-name certificate mode or its proxy.

**Upgrading from 0.2.0.** Nothing to do: the default is `off`, as 0.2.0 connected, so an
instance starts with its 0.2.0 environment. Turn verified TLS on when you are ready, as above.

Sigillr has no unverified mode. A URL may say `sslmode=verify-full` with TLS on, or
`sslmode=disable` with TLS off, so one URL can serve `pg_dump`. Any other `sslmode`, and any other
`ssl…` parameter in the URL (`sslrootcert`, `sslcert`, …), is refused at start. Each process logs
its choice once per database: `database connection mode database="index" tls="verify-full"
ca_file="/run/sigillr-db-ca/ca.crt"`, or the warning above for `off`.

## Metrics

Every label value is from a closed list; no metric carries a user id, key or certificate detail.

- `sigillr.revocation.checks` (`sigillr_revocation_checks_total`, `{check}`): labels `source`
  (`staple`, `ocsp`, `crl`, `none`) and `result` (`good`, `revoked`, `unknown`, `held`).
- `sigillr.ca_status.unknown_keys` (`sigillr_ca_status_unknown_keys`, gauge, `{key}`): CA-issued
  keys with no fresh revocation answer, set at the end of each CA sweep.
- `sigillr.ca.held_keys` (`sigillr_ca_held_keys`, gauge, `{key}`): bound keys whose certificate
  their CA has put on hold, set at the end of each CA sweep (FTR-013).
- `sigillr.ca.hold_events` (`sigillr_ca_hold_events_total`, `{event}`): label `event` (`held`,
  `lifted`, `final`), each change in a CA's hold on a bound key (FTR-013).
- `sigillr.kms.errors` (`sigillr_kms_errors_total`, `{error}`): label `operation` (`seal`, `open`).
- `sigillr.recoveries` (`sigillr_recoveries_total`, `{recovery}`): label `result` (`requested`,
  `effective`, `cancelled`, `lapsed`).
- `sigillr.disable.events` (`sigillr_disable_events_total`, `{event}`): label `event` (`requested`,
  `cancelled`, `completed`), each step of an identity's disable (FEAT-036).
- `sigillr.disable.pending` (`sigillr_disable_pending`, gauge, `{identity}`): identities in their
  disable window, set at each finaliser run.
- `sigillr.disable.overdue` (`sigillr_disable_overdue_seconds`, gauge, `s`): how long the oldest
  disable past its deadline has waited, 0 when none; set at each finaliser run.
- `sigillr.disable.purge_failures` (`sigillr_disable_purge_failures_total`, `{failure}`): purges of
  a disabled identity's private data that failed and will be retried.
- `sigillr.key.bind` (`sigillr_key_bind_total`, `{bind}`): labels `kind` (`ssh`) and `outcome`
  (`bound`, `bad_signature`, `expired`, `reused`, `already_bound`, `refused_key`), each signing-key
  bind by challenge (FEAT-041).
- `sigillr.key.challenge` (`sigillr_key_challenge_total`, `{challenge}`): label `kind` (`ssh`), each
  signing-key challenge issued (FEAT-041).
- `sigillr.sigstore.resolve` (`sigillr_sigstore_resolve_total`, `{resolution}`): label `outcome`
  (`ok`, `malformed`, `too_large`, `not_code_signing`, `untrusted_chain`, `wrong_issuer`,
  `no_identity_in_san`, `not_found`, `not_configured`, `unavailable`), each Sigstore certificate
  resolution (FEAT-043).
- `sigillr.did.requests` (`sigillr_did_requests_total`, `{request}`): label `outcome` (`ok`,
  `not_modified`, `invalid`, `not_found`, `deactivated`, `unavailable`), each did:web document
  request (FEAT-042).
- `sigillr.did.key_skipped` (`sigillr_did_key_skipped_total`, `{key}`): label `kind` (`x509`, `ssh`,
  `other`), each key left out of a did:web document because its stored text did not parse (FEAT-042).
- `sigillr.domain_proof.checks` (`sigillr_domain_proof_checks_total`, `{check}`): label `outcome`
  (`ok`, `absent`, `mismatch`, `unreachable`, `lapsed`, `renewed`), each domain-proof check and each
  proof renewed or lapsed (FTR-030).
- `sigillr.nip05.requests` (`sigillr_nip05_requests_total`, `{request}`): label `result` (`hit`,
  `empty`, `unavailable`), each NIP-05 name request (FEAT-044).
- `sigillr.registry.commit.duration` (`sigillr_registry_commit_duration_seconds`, histogram, `s`):
  label `result` (`committed`, `failed`), the time each registry commit holds the writer (DEF-027).
