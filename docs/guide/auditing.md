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

The alert `SigillrAuditBacklog` fires when the oldest event not yet uploaded is older than 15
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
