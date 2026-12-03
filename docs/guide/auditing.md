# Auditing

sigillr records an audit event for every action that has no public record of its own, such as
authorisation revocations, logouts, second-factor renewals, recoveries and operator actions.
The events carry no personal data: an event kind, a time, public user_ids, fingerprints and
client ids.

Each event is written first to a local spool on the instance's volume, and `fsync`ed before the
action goes on. It is then uploaded to an S3-compatible bucket under compliance-mode object
lock. Nobody can change or delete an uploaded event before its retention ends, not even the
bucket's owner. The retention is seven years by default (`SIGILLR_AUDIT_RETENTION`, which may
only be lengthened).

## Registry head events

Four events concern the last verified registry head (DEF-008). Each carries commit ids only.

| Kind | Actor | Subjects | When |
|---|---|---|---|
| `registry.initialised` | operator | the root commit | the first start after `sigillr registry init` |
| `registry.adopted` | operator | the adopted head | the first start after `sigillr registry adopt` |
| `registry.restored` | operator | the restore notice, `restored_to`, `discarded_head` | the first start after `sigillr registry restore` |
| `registry.rollback_refused` | service | the volume's head, `recorded_head` | once, when a running server finds its volume head went back |

The first three are written at the start after the command, once the audit sink is up; a crash
before the start finishes writes them again at the next start (at least once, never dropped).

## Event reference

Every other event kind. The actor is the person's user_id unless the table says otherwise
(`service` is the server's own job, `ca` the issuing certificate authority's revocation, `operator`
an operator decision). Subjects are public ids, fingerprints, client ids and commit ids only.

| Kind | Written when | Actor; subjects |
|---|---|---|
| `identity.provisional` | a sign-up is held before it is published | user_id; the key fingerprint, the issuer's kind |
| `identity.registered` | a held sign-up is published | user_id; the commit |
| `identity.provisional_expired` | a held sign-up lapses and is purged | service; whether the name was reserved |
| `identity.provisional_cancelled` | the person cancels a held sign-up | user_id; whether the name was reserved |
| `identity.parked` | the lifecycle job parks an identity | service; the commit |
| `identity.unparked` | a parked identity is restored | user_id; the key, the commit |
| `identity.disable.requested` | a disable starts its cancellation window | user_id; the commit |
| `identity.disable.cancelled` | the person cancels a pending disable | user_id; the commit |
| `identity.disable.completed` | the window ended and the identity is irrevocably disabled | service; the commit |
| `identity.disable.purge_failed` | deleting the private data failed after the disable | service; no commit |
| `key.challenge.issued` | a signing-key challenge is issued | user_id; the key kind |
| `key.bound` | a key is bound | user_id; the key, the commit |
| `key.bind_refused` | binding a signing key is refused | user_id; the key if known, the reason |
| `key.confirmed` | a key is confirmed | user_id; the key, the commit |
| `key.renewed` | a key is renewed with its new certificate | user_id; the key, the commit |
| `key.revoked` | the person revokes a key | user_id; the key, the commit |
| `key.marked_compromised` | the person marks a revoked key as compromised | user_id; the key, the commit |
| `key.held_by_ca` | the key's CA first reports its certificate revoked (a hold) | ca; the user, the key |
| `key.hold_lifted` | the CA again reports the certificate good | ca; the user, the key |
| `key.revoked_by_ca` | the hold ends in a revocation by the CA | ca; the user, the key, the commit |
| `nip05.enabled`, `nip05.disabled` | the person turns the Nostr name on or off | user_id; the commit |
| `profile.edited`, `profile.retired` | the profile is edited or retired | user_id; the commit, the edited fields |
| `org.invite_created` | an administrator invites a member | user_id; the organisation, the member |
| `org.member_added`, `org.member_removed`, `org.member_left`, `org.member_role` | a member joins, is removed (once per member of a batch, with the reason), leaves or changes role | user_id; the organisation, the member |
| `org.forge_key_set` | a forge key is designated or withdrawn | user_id; the organisation, the key |
| `org.domain_verified`, `org.domain_removed` | an administrator verifies or removes the organisation's domain | user_id; the organisation, the domain, the commit |
| `org.domain_renewed`, `org.domain_lapsed` | the re-check job renews or lapses a domain proof | service; the organisation, the domain, the commit |
| `org.code_issued` | an organisation issues a registration code | user_id; the issuer |
| `org.code_used` | a registration with a code is stored | user_id; the issuer |
| `2fa.renewed` | the second factor is renewed | user_id; the user |
| `second_factor.enrolled`, `second_factor.locked` | a second factor is enrolled, or locked after failures | user_id; the user |
| `passkey.enrolled`, `passkey.removed` | a passkey is added or removed | user_id; the user |
| `recovery.requested`, `recovery.cancelled` | a recovery is requested or cancelled | user_id; the user, the recovery id |
| `recovery.effective` | a recovery takes effect after its wait | service; the user, the recovery id |
| `authorisation.revoked` | the person revokes an authorisation | user_id; the client, the grant |
| `oidc.grant_created` | tokens are issued for a new grant | user_id; the client, the grant |
| `oidc.grant_revoked` | a refresh ends a grant | service; the client, the grant |
| `oidc.grant_ended_by_client_logout` | a client's logout ends its grants | user_id; the client, the grant |
| `oidc.code_reuse` | an authorisation code is used twice | service; the client, the grant |
| `oidc.refresh_reuse` | a refresh token is used twice | service; the client, the grant |
| `logout.sent`, `logout.failed` | a back-channel logout notice is delivered or fails | service; the user, the client |
| `moderation.report_resolved`, `moderation.appeal_resolved` | a decision is made (written within about a minute) | operator; the report or appeal id |

## Audit sink

The sink is configured by the `SIGILLR_AUDIT_*` settings (see [Configuration](configuration.md)).
Without `SIGILLR_AUDIT_S3_ENDPOINT`, events are only written to the log. That is for development
only: `/readyz` then reports `"audit": {"sink": "tracing"}`.

### The bucket

The bucket is made by `sigillr audit init-bucket --writer <key id> --auditor <key id>`, run by the
operator or by the OpenTofu module's set-up Job (with `audit_store = true`, see
[the audit store in the namespace](running.md#the-audit-store-in-the-namespace)), with the store's
root credential in `SIGILLR_AUDIT_S3_ACCESS_KEY_ID` and `SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY` (or
`_FILE`). The serving process never creates or configures it. `init-bucket` prints one line per
step (bucket, object lock, default retention, versioning, policy) and exits 0 when the bucket is
complete, 78 when a setting is missing or refused, and 1 when the store refuses a step or the
bucket exists without object lock. It never deletes or shortens anything. The bucket needs:

- object lock and versioning turned on when it is created;
- a default retention in `COMPLIANCE` mode, as long as `SIGILLR_AUDIT_RETENTION`, as a second
  guard;
- two credentials:
  - **the writer**, which the service uses. It may only put objects, set their retention and read
    their retention (`crates/sigillr-audit/policy/writer.json`). It cannot read, list or delete
    events.
  - **the audit role**, for people who audit. It may only read and list objects
    (`crates/sigillr-audit/policy/auditor.json`).

In both policy files, `BUCKET` stands for the bucket's name.

### Objects and the chain

Each upload is one segment of the spool. Its key is
`events/<yyyy>/<mm>/<dd>/<instance>/<first seq>.jsonl`, and it holds one JSON line per event.
Every instance numbers its events from 1 (`seq`). Each line also carries the SHA-256 of the line
before it (`prev`), so a missing or altered event can be detected. An upload never replaces an
object (`If-None-Match: *`). A local segment is deleted only after the store confirms that the
object exists with its retention.

The instance id is in the `instance` file of the spool directory. It is kept across restarts.

### Checking the stored events

Run the verification with the **audit role's** credential, in place of the writer's:

```sh
SIGILLR_AUDIT_S3_ENDPOINT=https://… SIGILLR_AUDIT_S3_BUCKET=… \
SIGILLR_AUDIT_S3_ACCESS_KEY_ID=<audit role> SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY_FILE=<file> \
  sigillr audit verify --instance <instance id>
```

It reads every object of the instance in order and prints `verified <n> events up to seq <s>`.
If an event is missing or altered, it exits 1 and names the first gap or the first line whose
`prev` does not match.

`sigillr audit status [--spool-dir <dir>]` prints the local backlog: the instance, the segments
and bytes waiting for upload, and the oldest waiting seq. It reads the spool without locking it,
so it can run beside the service.

### Audit sink backlog

The alert `SigillrAuditBacklog` fires when the oldest event awaiting upload is older than 15
minutes (`sigillr_audit_oldest_unuploaded_age_seconds`). `sigillr_audit_spool_bytes` shows how
much is waiting.

1. Check the `audit` part of `/readyz` and the service log (target `sigillr::audit`).
2. If the store is unreachable or answers with errors, check that the endpoint is reachable from
   the pod and that the writer credential is valid. Uploads retry with backoff, from 1 s up to
   5 min. Nothing is lost while they wait, across restarts too.
3. If `/readyz` shows `"upload_halted": true`, an object with other contents already holds the
   key of the next segment. sigillr never overwrites it, so uploading stops and the segment
   stays in the spool. Compare the object with the local segment, and the instance id with the
   one in the spool directory (two instances must never share a spool). Restart the service once
   the cause is resolved.
4. While the spool has room, the service works normally. When the spool comes within one
   sixteenth of `SIGILLR_AUDIT_SPOOL_MAX`, every audited action, meaning any request on the
   certificate host other than GET and HEAD, is refused with `503 audit_unavailable` until uploads
   bring the spool down again. Logins and lookups keep working. Events of actions already under
   way are still written into that last sixteenth, and even past the limit if they must. Events
   are never dropped.

### Shutdown

On SIGTERM the service closes the open segment and uploads what it can within
`SIGILLR_SHUTDOWN_GRACE`. Anything left stays in the spool for the next start, so keep the spool
on the persistent volume (`SIGILLR_AUDIT_SPOOL_DIR`). A second process cannot open a spool while
another one holds it.
