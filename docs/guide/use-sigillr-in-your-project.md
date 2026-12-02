# Use Sigillr in your project

Sigillr tells you which public key belongs to which pseudonym, in the open, with no email address collected.

| | |
|---|---|
| **Who** | Someone who accepts keys or signatures in a project and wants to know whose they are. |
| **What** | A lookup for the bound user_id and key status, a verified copy of the registry (a mirror), plain `git verify-commit`, and Sigstore and did:web resolution. |
| **When** | At the moment your project accepts a key, a signature or a signed commit. |
| **Where** | The lookup answers from the public instance; a copy of the registry can live in your project. |
| **Why** | No email addresses are collected. Limit: an answer says a key is bound to a pseudonym, not who the person is. |
| **How** | One lookup call, `GET /v1/keys/{fingerprint}`, no login, or `sigillr verify-commit` for a commit. |

## What you get

- A public answer to "whose key is this?": the user_id, the status (active, revoked or expired) and the history of the binding.
- No personal data to keep or lose. Sigillr holds no email addresses, names or photos, and it refuses a user_id that looks like an email address.
- Revocations that reach you fast. An answer says how long you may keep it (`cache_max_age`), and the client library keeps an answer for at most 60 seconds by default and never returns an older one.
- Two ways to ask: plain HTTP (`GET /v1/keys/{fingerprint}`, no login) or the `sigillr-client` crate for Rust programs.
- Plain git checks of signed commits ([Verifying git commits](verifying-git-commits.md)), a mirror you can serve ([Running a mirror](running-a-mirror.md)), and did:web and Sigstore answers ([Interoperability](interoperability.md), [Sigstore](sigstore.md)).
- Optional: log users in to your own site with OpenID Connect. The ID token carries only the issuer and the user_id.

## What it costs

| Who | Cost |
|---|---|
| A contributor | About five minutes, once: [register](register-in-five-minutes.md). They make their own certificate, choose a pseudonym, and accept that what they publish stays public for good. |
| Your project | Nothing to run. A paragraph in CONTRIBUTING (below). Optionally the `sigillr-client` crate. |
| You, as operator | Nothing, unless you run your own instance ([Running an instance](running.md)). |

Paste this into CONTRIBUTING.md:

```text
Optional: you can register the public key of a certificate you made yourself with Sigillr, a public registry, at https://sigillr.provr.dev, under a pseudonym of your choice (never an email address). Anyone can then look the key up and see which pseudonym it belongs to. Everything you publish there stays public for good, so choose a pseudonym you are happy to keep. Steps: https://sigillr.startr.trade/register-in-five-minutes.html
```

## If Sigillr disappears

The registry is a public git repository of signed records. The database is only a copy for speed, and it is rebuilt from the registry. So you keep every binding and its history.

1. Copy it. Clone the registry from the address your instance publishes.
2. Check it with git.
3. Keep a checked copy up to date with `sigillr sync`.

```sh
git clone <the registry URL your instance publishes> registry
cd registry
git config gpg.ssh.allowedSignersFile .sigillr/allowed_signers
git verify-commit HEAD
```

```sh
sigillr sync --upstream https://sigillr.provr.dev/registry.git \
  --instance https://sigillr.provr.dev \
  --trusted-signers trusted_signers \
  --clone ./sigillr-copy.git
```

What you lose is new registrations and live revocation answers. What you keep is every record up to your last copy. [Verifying the registry](verifying-the-registry.md) explains each command.

## How to start

1. Register yourself: [Register in five minutes](register-in-five-minutes.md).
2. Look your key up: [Looking up keys](looking-up-keys.md).
3. Paste the paragraph above into CONTRIBUTING.
4. Rust program? See [The client library](client-library.md).

<!-- commit-checks:start -->
## Checking signed commits

Plain git can check that each commit is signed by an SSH key bound in Sigillr to one of the people you name in a `.sigillr-signers` file of user_ids:

```sh
git config sigillr.instance https://sigillr.provr.dev
dir="$(git rev-parse --absolute-git-dir)"
sigillr allowed-signers --users-file .sigillr-signers -o "$dir/sigillr-allowed-signers"
git config gpg.ssh.allowedSignersFile "$dir/sigillr-allowed-signers"
git config gpg.ssh.revocationFile "$dir/sigillr-allowed-signers.revoked"
git verify-commit HEAD
```

[Verifying git commits](verifying-git-commits.md) shows what git's answer means, how to refresh the files and how to check a change in CI. A badge is not released.
<!-- commit-checks:end -->
