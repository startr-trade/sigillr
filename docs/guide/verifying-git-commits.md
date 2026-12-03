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

## Membership of an organisation

A verifier asks one of three questions about an organisation:

- **Member now**: is the signer listed in the organisation today? `--org <user_id>` asks this
  when no trusted time is given.
- **Member at a trusted time**: was the signer a member when the commit existed? The time comes
  only from evidence nobody can backdate, never from the commit's own date.
- **Authorised by delegation**: did the organisation authorise this work? See
  [Delegation](delegation.md).

The three trusted time sources, each over the raw commit object:

```sh
git cat-file commit HEAD > commit.bin
# 1. An RFC 3161 timestamp from a TSA you trust.
openssl ts -query -data commit.bin -sha256 -cert -out commit.tsq
curl -s -H 'Content-Type: application/timestamp-query' --data-binary @commit.tsq https://tsa.example.org > commit.tsr
sigillr verify-commit HEAD --org acme --timestamp commit.tsr --tsa-roots tsa-root.pem
# 2. A Sigstore bundle whose signature is over the commit object.
cosign sign-blob --bundle commit.sigstore.json commit.bin
sigillr verify-commit HEAD --org acme --sigstore-bundle commit.sigstore.json --rekor-key rekor.pem
# 3. The organisation's forge, signing a statement with a forge key on push.
ssh-keygen -Y sign -n sigillr-forge-time -f forge_key statement.json
sigillr verify-commit HEAD --org acme --forge-attestation statement.json --forge-signature statement.json.sig
```

The anchors are yours: no TSA root or log key is built in. Pass them with `--tsa-roots` and
`--rekor-key` (repeatable), or set `git config sigillr.tsaRoots` and `sigillr.rekorKeys`; the
public Sigstore ones are published by Sigstore. A bundle with a Rekor v1 entry gives the log's
integrated time once its promise, inclusion proof and checkpoint verify; otherwise its RFC 3161
timestamp is used. A forge statement counts only for its organisation, only while the forge key
is designated and valid: revoking the key voids every statement it signed. TSA certificate
revocation is not checked.

A member removed for cause may have an earlier effective time (see
[Organisations](organisations.md#being-removed)): after it the result is `not_a_member`, naming
that time. With `--at-commit-date` the key is still judged at the commit date, but membership is
judged now unless a trusted time is given. `--json` adds a `membership` object.

## Refresh, and exit codes

Run the export on a schedule; its output only changes when the registry does. Both commands exit 0 when written or verified, 1 for a negative answer (unsigned, bad or unsupported signature, a key bound to no one, not valid, an unknown user_id, `not_a_member`, `bad_trusted_time`), 2 for a usage error, 3 when the registry gave no usable answer, 4 for a local problem (git missing, not a repository, a file that cannot be read or written) and 78 for configuration. A failed export writes nothing, so the previous pair stays in place; alert on exit 3.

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

Commits signed with a GPG key are not checked: GPG keys are not planned (FTR-018 holds them until an OpenPGP library passes the dependency check), and `verify-commit` reports such a commit as `unsupported_signature`.
