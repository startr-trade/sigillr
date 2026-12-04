# Verifying the registry

Every record sigillr holds lives in a git repository that only the service writes to, and anyone can read. Each commit is signed by the service's key, so you can check for yourself that nothing in it was written by anyone else, and that history was never rewritten.

The registry holds the records and their operations, not a CA's view of a certificate. A CA's
revocation status, holds included, is only in the lookup API (`status` and `ca_status`): while a
certificate's CA has it on hold the lookup shows the key `suspended`, and the registry still
shows it `active`, because nothing about a hold is published. Only a final revocation is
written to the registry.

## Clone and check with git

Clone the repository, then verify commits with the allowed-signers file the repository carries:

```sh
git clone <the registry URL your instance publishes> registry
cd registry
git config gpg.ssh.allowedSignersFile .sigillr/allowed_signers
git verify-commit HEAD
git log --show-signature
```

The instance serves the repository over git's plain ("dumb") HTTP protocol and packs it as it
grows. git's client reads the instance's list of packs once per clone. A clone that runs longer
than the instance's pack grace (`SIGILLR_REGISTRY_PACK_GRACE`, 24 hours by default) can therefore
ask for an object that has meanwhile moved into a newer pack, and fail with `fetch failed`. Run
the clone again: a new clone reads the current list. `sigillr sync` reads the list again by itself.

`.sigillr/allowed_signers` lists the service's public key. For a stricter check, take that file from the root commit (`git show $(git rev-list --max-parents=0 HEAD):.sigillr/allowed_signers`) or from a source you already trust, because a later commit could change the copy at head.

## Check one operation

Each entry under an identity's `ops/` directory carries its own signature, made in the `sigillr-op` namespace. Check one with `ssh-keygen`:

```sh
ssh-keygen -Y verify -f .sigillr/allowed_signers -I sigillr \
  -n sigillr-op -s op.sig < op.yaml
```

## Check the whole chain

`sigillr registry verify` walks every commit from head to the root and checks that each has one parent and a valid signature by a trusted key:

```sh
sigillr registry verify --path ./registry/.git
sigillr registry verify --path ./registry/.git --signers trusted_signers
```

Without `--signers` it trusts the list in the root commit. On success it prints `verified <n> commits up to <head>; <m> objects rehashed` and exits 0. On any failure it prints the failing commit and exits 1: a commit that is unsigned, signed by another key, altered after signing, or a merge commit. Mirrors run it after each fetch.

Before it checks a signature it reads every object reachable from the head, commits, trees and blobs, loose or packed, and checks that its content hashes to its id. An object whose file was altered on disk, even an old tree nobody reads any more, fails the check with `object <id> does not match its content` and exit 1. A commit file swapped for another validly signed commit is named this way too, not as a bad signature.

### If the server finds an altered object

The server checks every object it reads in the same way, and runs a full pass over everything reachable from the head once a day. The first object that does not match is logged once, at error, as `registry object does not match its content` with the field `object=<id>`, and the alert `RegistryNotVerified` fires (`sigillr_registry_verified` is 0). From then on the instance stops:

- lookups (REST and gRPC) answer 503 `registry_not_verified`, and `/registry.git` answers 503;
- `/readyz` answers 503 and names the object;
- registrations, revocations and account changes are refused, and the index is not updated;
- a restart on the same volume fails, naming the object, until the volume is repaired.

To repair it:

1. Find the object in the log line `registry object does not match its content`.
2. Stop the service.
3. Restore the registry volume from the last backup, or replace it with a mirror's copy that passes `sigillr registry verify --path <copy>`.
4. Run `sigillr registry verify` on the restored volume, then start the service.
5. Never edit the repository with git.
6. Treat the volume as compromised until you know how it was altered.

### Restore notices and the recorded head

An operator who accepts an older backup deliberately (`sigillr registry restore`) leaves a signed
**restore notice** in the registry: the first commit after the restored head adds
`.sigillr/restores/<seq>.yaml` (format `sigillr.restore/v1`: `seq`, `at`, `origin`, `from`, the
discarded head, and `to`, the restored head) and its `.sig`, and changes nothing else.
`registry verify` checks every notice on the chain and lists each one:

```text
restore notice <commit>: from <discarded head> to <restored head> at <time>
```

With the private database address set (`SIGILLR_PRIVATE_DATABASE_URL` or its `_FILE`), it also
checks the head against the last head the server verified: `head descends from the recorded head
<A>` (exit 0), or `the registry head <h> does not descend from the last verified head <A>`
(exit 1), or `no head is recorded: run sigillr registry adopt --head <h>` (exit 1). Without it, it
prints `recorded head not checked: SIGILLR_PRIVATE_DATABASE_URL is not set` and exits 0.

A server whose volume head goes back while it runs stops answering as it does for an altered
object: lookups answer 503 `registry_not_verified`, `/readyz` names both commits, writes are
refused, `sigillr_registry_verified` is 0 and `RegistryNotVerified` fires, and one
`registry.rollback_refused` audit event is written.

### For verifiers that cache a registry head

A verifier (koshr, a mirror, a plain clone) that remembers a head `H` may later meet a head that
does not descend from it. That is a rollback unless a valid restore notice covers it. Accept the
new head only when every check below holds, and refuse it otherwise:

1. Walk first parents from the new head, verifying each commit's signature, until you reach a
   commit `T` that you hold. Let `N` be the commit right after `T` on that walk.
2. `N` has exactly one parent, `T`.
3. Against `T`'s tree, `N` adds exactly two paths, `.sigillr/restores/<seq>.yaml` and
   `.sigillr/restores/<seq>.yaml.sig`, where `<seq>` is six digits and one more than the number of
   `*.yaml` files under `.sigillr/restores` at `T`. Every other entry at the root and under
   `.sigillr` has the same id as in `T`.
4. The file parses as `sigillr.restore/v1` with that `seq`, `to` equal to `T`, `from` different
   from `to`, and `origin` equal to the origin in `T`'s `.sigillr/format`.
5. The `.sig` is an SSH signature in namespace `sigillr-op` over the file's exact bytes, by a key
   you trust (the registry's `.sigillr/allowed_signers` at the root, or your pins).
6. `from` is `H`, or an ancestor of `H`; and `T` is an ancestor of `from`.

If `from` is not a commit you hold (you are behind the discarded head), refuse and fetch the
registry again from scratch. `sigillr sync` runs exactly these checks.

## Keep a verified copy with `sigillr sync`

`sigillr sync` keeps a local copy of an instance's registry that is only ever moved to a verified head. It reads the same `/registry.git` files `git clone` does, so it needs no account and no key:

```sh
sigillr sync --upstream https://sigillr.provr.dev/registry.git \
  --instance https://sigillr.provr.dev \
  --trusted-signers trusted_signers \
  --clone ./sigillr-copy.git
```

Each flag defaults to its `SIGILLR_SYNC_*` variable (see [Configuration](configuration.md)).

- **The pins are yours.** `--trusted-signers` is an OpenSSH `allowed_signers` file you take out of band, for example the registry's root `.sigillr/allowed_signers` checked once, or the signing key's public line published by the operator. The copy's own `.sigillr/allowed_signers` is never used for trust. When the instance rotates its key, add the new line and keep the old one for as long as commits it signed are in the copy, because every sync first re-verifies the whole copy against the pins as they are now.
- **Nothing is used before it is verified.** Fetched objects land in a quarantine (`<copy>/sigillr-incoming`) where every object's content is checked against its id. Every new commit's signature is checked before any tree or blob is downloaded. `.sigillr/format` must name the pinned instance. Only then are the objects moved into the copy and `refs/heads/main` advanced, fast-forward only. A refused sync leaves the copy exactly as it was.
- **The copy is checked in full on a schedule.** A sync checks every object it fetches; every object already in the copy is read and its content checked against its id, and the whole signed chain re-verified against the pins, once every `SIGILLR_SYNC_FULL_CHECK_EVERY` (default `24h`; `0` checks before every sync), whenever the pins change, and when you run `sigillr sync --full-check`. A copy altered on disk (a record changed, or a commit swapped for an older signed one) is then refused with exit 6 and left as it is for you to inspect. Records read from the copy are checked as they are read in any case.
- **The copy keeps the packs it receives.** From a packed registry, the packs are kept as downloaded (each object in them checked first), so the copy holds a few large files rather than one file per object.
- **Limits.** One sync stops at `SIGILLR_SYNC_TIMEOUT`, `SIGILLR_SYNC_MAX_BYTES` or `SIGILLR_SYNC_MAX_OBJECTS`, and keeps nothing it fetched. The next run starts again.
- **State.** `<copy>/sigillr-mirror.json` records the upstream, the instance, the verified head, when it last synced, and how many commits have been verified in all. A copy with a head but no state file is refused, never rebuilt.

On success it prints `synced <head>: <n> new commits, <k> objects, <b> bytes`, or `up to date at <head>`, and exits 0. Otherwise:

| Exit | Meaning |
|---|---|
| 1 | local I/O failed (disk full, permissions) |
| 2 | no instance answered at the clone address |
| 3 | refused: a fetched commit or object failed verification (named), or the history is not a fast-forward of the copy |
| 4 | another sync holds the copy |
| 5 | the instance answered, then the transfer failed or hit a limit |
| 6 | the copy on disk fails its check, or its state file is missing or corrupt |
| 78 | a setting is missing or invalid |
