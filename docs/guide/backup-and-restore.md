# Backup and restore

An instance keeps two kinds of data. The registry is a git repository: copy it like any
repository, and every clone is a backup. The private store holds what is never published:
authorisations given to OpenID Connect clients and refresh-token hashes. It lives in the
`sigillr_private` schema of PostgreSQL. The relational index is disposable and is rebuilt from
the registry, so it needs no backup.

## Back up the private store

```sh
pg_dump --schema=sigillr_private --format=custom --no-owner \
  --file=sigillr-private.dump "$SIGILLR_PRIVATE_DATABASE_URL"
```

The dump holds token hashes and grant records. Keep it as carefully as the database itself,
and encrypt it at rest.

## Restore it

Restore into an empty database, then run the migration job, which does nothing when the
restored schema is already current:

```sh
pg_restore --no-owner --exit-on-error \
  --dbname="$SIGILLR_PRIVATE_DATABASE_URL" sigillr-private.dump
sigillr migrate
```

Users who disabled their identity before the backup was taken have their private data deleted
again by the next purge; nothing is resurrected for them.

Holds by a certificate's CA (certificateHold) are private state, never published, and the CA is
their source of truth, so a restore cannot make a public record wrong. A restored store can
still lack a hold that began after the backup, or keep one lifted since. Every restored CA
answer is past its freshness, so nothing cached is reused: logins ask the CA again at once, and
the next sweep re-checks every key. Until then a lookup can show a key that went on hold after
the backup as `active` with `ca_status: unknown`, and a key whose hold was lifted as
`suspended`. To close that window, re-check every key once the service is up:

```sh
sigillr jobs run ca-revocation-sweep
```

**Rolling back to the previous release** after this one has recorded holds: the previous release
treats a CA's hold as a final revocation and publishes a revoke for every held key at its next
check, and a published revocation is permanent. Its migrations are compatible (it never reads
the `ca_holds` table), so the rollback itself works; lift or wait out the holds first if you can.

## Restore the registry

The registry is restored from a copy or clone of it, never created anew. Check what you restored
with `sigillr registry verify` before the service starts on it.

Never run `sigillr registry init` on an empty volume in place of a restore. A new registry is a
new history: a new root commit with no link to the old one. Every published identity, key and
revocation would be gone, and every clone verifiers hold would stop matching it. In production
`registry init` is run once, by hand, for a new instance only ([Running an
instance](running.md)); the development environment's `--if-absent` Job exists for kind alone.

## Rehearse it

Every release, prove the backup works. The test `private_store_restore_round_trip` does the
steps above against a scratch database: it creates grants, dumps the schema, restores it into a
fresh database, and checks that the grants compare equal. Run it with `make test-pg`.

## The audit spool on the volume

The audit spool (`SIGILLR_AUDIT_SPOOL_DIR`, `/var/lib/sigillr/audit-spool` in `deploy/k8s`) lives
on the registry volume. It holds the audit events that are not yet uploaded to the bucket (see
[Auditing](auditing.md)). Uploaded events are safe in the object-locked bucket and need no backup.

When you rehearse or perform a restore of the registry volume, handle the spool as follows:

1. Before you stop the old instance, let the spool drain. `sigillr audit status` should show 0
   bytes waiting, and `/readyz` should show `"accepting": true`.
2. Restore the volume without the spool directory. An older copy of the spool would number new
   events from an old head. Those events would then collide with objects already stored under the
   same instance, and uploading would stop (`"upload_halted": true`). Without the directory, the
   service starts a new instance id with its own chain from seq 1.
3. After the restored instance starts, check that `sigillr audit status` names a new instance and
   that `/readyz` reports `"sink": "s3"`.

## Schedule and retention

Not yet decided: the schedule and how long dumps are kept are open question Q-25. Until it is
settled, take a dump before each upgrade and at least once a day.
