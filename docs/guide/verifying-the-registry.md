# Verifying the registry

Every record sigillr holds lives in a git repository that only the service writes to, and anyone can read. Each commit is signed by the service's key, so you can check for yourself that nothing in it was written by anyone else, and that history was never rewritten.

## Clone and check with git

Clone the repository, then verify commits with the allowed-signers file the repository carries:

```sh
git clone <the registry URL your instance publishes> registry
cd registry
git config gpg.ssh.allowedSignersFile .sigillr/allowed_signers
git verify-commit HEAD
git log --show-signature
```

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

Without `--signers` it trusts the list in the root commit. On success it prints `verified <n> commits up to <head>` and exits 0. On any failure it prints the failing commit and exits 1: a commit that is unsigned, signed by another key, altered after signing, or a merge commit. Mirrors run it after each fetch.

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
- **The copy is checked before each use.** Before every sync, every object already in the copy is read and its content checked against its id, then the whole signed chain is re-verified against the pins. A copy altered on disk (a record changed, or a commit swapped for an older signed one) is refused with exit 6 and left as it is for you to inspect.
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
