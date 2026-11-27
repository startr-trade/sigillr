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

## Rehearse it

Every release, prove the backup works. The test `private_store_restore_round_trip` does the
steps above against a scratch database: it creates grants, dumps the schema, restores it into a
fresh database, and checks that the grants compare equal. Run it with `make test-pg`.

## Schedule and retention

Not yet decided: the schedule and how long dumps are kept are open question Q-25. Until it is
settled, take a dump before each upgrade and at least once a day.
