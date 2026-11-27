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
