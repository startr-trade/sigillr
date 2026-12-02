# Verifying git commits

git checks SSH-signed commits against an allowed-signers file. `sigillr allowed-signers` writes that file from the registry for the people you name, so plain `git verify-commit` tells you which sigillr identity signed a commit, on any git host. `sigillr verify-commit` answers the same question for one commit and prints the registry's record behind the key.

## Set it up

Choose the instance once per clone, and list your signers in a committed file of user_ids, one per line (`#` starts a comment):

```sh
git config sigillr.instance https://sigillr.provr.dev
printf 'alice\nbob\n' > .sigillr-signers
```

Export the pair of files into the repository's git directory, and tell git about both, with absolute paths:

```sh
dir="$(git rev-parse --absolute-git-dir)"
sigillr allowed-signers --users-file .sigillr-signers -o "$dir/sigillr-allowed-signers"
git config gpg.ssh.allowedSignersFile "$dir/sigillr-allowed-signers"
git config gpg.ssh.revocationFile "$dir/sigillr-allowed-signers.revoked"
```

The export always writes both files: the allowed-signers file, and beside it the revocation file (`--revocations` names another path). Keep them together. A configured revocation file that is missing only makes git warn (`ssh signing revocation file configured but not found`), and git then checks without it.

## Check

```sh
git verify-commit HEAD
git log --show-signature
```

Judge by git's exit status and by the line `Good "git" signature for <user_id>@<instance host>`. git may print `Good "git" signature with … key` and still fail, for a key whose entry has ended; for a key in the revocation file it prints `Could not verify signature.`

Each entry's principal is the user_id and the instance host, such as `alice@sigillr.provr.dev`. A key that was revoked, or whose identity was disabled, keeps its entry with a `valid-before` time, so commits signed before then still verify and later ones fail. A key revoked as compromised (`key_compromise`, or any revocation code the client does not know) is also listed in the revocation file, so git fails every commit it signed, whatever its date.

## One commit, with the record

```sh
sigillr verify-commit HEAD
sigillr verify-commit HEAD --at-commit-date --json
```

It prints the commit, the key, the user_id, the key's status, the registry commit the answer was read at, and `result`. By default it judges the key now; `--at-commit-date` judges it at the committer date, as git does with the exported files. `--json` prints one object for every result.

## Refresh, and exit codes

Run the export on a schedule; its output only changes when the registry does. Both commands exit 0 when written or verified, 1 for a negative answer (unsigned, bad or unsupported signature, a key bound to no one, not valid, an unknown user_id), 3 when the registry gave no usable answer, 4 for a local problem (git missing, not a repository, a file that cannot be read or written) and 78 for configuration. A failed export writes nothing, so the previous pair stays in place; alert on exit 3.

In CI, check every commit of a change, judged as git judges it:

```sh
for c in $(git rev-list origin/main..HEAD); do sigillr verify-commit "$c" --at-commit-date || exit 1; done
```

## From a mirror

`--mirror <url>` (or `git config sigillr.mirror <url>`) reads every answer from a mirror and never contacts the online service; the output is the same. A mirror past its sync limit is used with a warning on stderr; `--refuse-stale-mirror` refuses it instead (exit 3). Every setting is a flag, else a `SIGILLR_CLIENT_*` variable, else git config.

## What the check proves

git compares a key's `valid-before` with the committer date, which the signer chooses. So someone who still holds a key revoked as no longer used can backdate a commit to before the revocation, and git accepts it. A key revoked as compromised is in the revocation file, which closes that for every date. `sigillr verify-commit` judges now by default, which cannot be backdated.

## Versions tested

git 2.39.5 with OpenSSH 9.2p1 (Debian 12) and git 2.53.0 with OpenSSH 10.2p1 behave as this page says. OpenSSH 8.9p1 (Ubuntu 22.04) refuses the `valid-before` time the export writes, so with it every commit of an ended key fails, before its end too.

Commits signed with a GPG key are not checked: GPG keys are not supported (FTR-018 holds them until an OpenPGP library passes the dependency check), and `verify-commit` reports such a commit as `unsupported_signature`.
