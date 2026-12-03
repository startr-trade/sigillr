# Adding SSH signing keys

<figure class="diagram">
{{#include diagrams/bind-ssh-key.svg}}
<figcaption>Four steps bind an SSH key; the challenge is valid for one attempt.</figcaption>
</figure>

You can bind SSH keys that sign commits, tags and files to your identity. A verifier, such as
koshr, then looks a signature's key up in sigillr and finds your user_id. sigillr never
receives a private key: you prove that you hold the key by signing a challenge with it.

Adding a key needs a login with a certificate that is already bound to your identity (see
[Registering and logging in](registering.md)).

## What is accepted

| Key type | Accepted |
|---|---|
| `ssh-ed25519` | yes |
| `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521` | yes |
| `ssh-rsa` | yes, from 3072 bits (`SIGILLR_KEY_MIN_RSA_BITS`) |
| Security-key types (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) | no |
| SSH certificates (`*-cert-v01@openssh.com`) | no |
| `ssh-dss` (DSA) | no |
| GPG keys | not planned until an OpenPGP library passes the dependency check (FTR-018) |

The comment at the end of a public key line is dropped and never stored, because it often
holds an email address.

## Steps

1. Open **Signing keys** on your account page (`/me/signing-keys`) and choose **Get a
   challenge** under "Add an SSH key".

   ![The signing keys page](images/screens/signing-keys-1280.png)
2. Save the message the page shows, exactly as shown, as `sigillr-challenge.txt` (the page has a
   download link). It is valid for 10 minutes (`SIGILLR_KEY_CHALLENGE_TTL`) and for one attempt.
3. Sign it with the key you are adding, in the namespace `sigillr`:

   ```sh
   ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n sigillr sigillr-challenge.txt
   ```

   This writes `sigillr-challenge.txt.sig`. Use the path of your own key.
4. Paste your public key (the output of `cat ~/.ssh/id_ed25519.pub`) and the content of
   `sigillr-challenge.txt.sig` into the form, acknowledge the permanence notice, and choose
   **Bind the key**.

The challenge names this instance, your user_id and the key kind, so a signature over it
cannot be used for another instance, another identity or another purpose. The `sigillr`
namespace keeps it apart from your commit signatures.

## What you can do with a key

| Operation | Where it is described |
|---|---|
| Bind an SSH key | [Steps](#steps) |
| Revoke a key | `/me/keys/{fingerprint}/revoke`; `POST /v1/me/keys/{fingerprint}/revoke` |
| Confirm a key | [Keeping a key bound](#keeping-a-key-bound) |
| Resolve a did:web document | [Interoperability](interoperability.md#didweb) |
| Use a NIP-05 name | [Interoperability](interoperability.md#your-nostr-name) |
| Resolve a Sigstore signature | [Sigstore](sigstore.md) |
| Delegate signing to an agent | [Delegation](delegation.md) |

## What is published

The binding is published in the public registry and is permanent (see
[What you publish is permanent](permanence.md)): the key's fingerprint, its type and algorithm,
the public key without its comment, the time it was bound, and a `bind` operation naming the
challenge id and the certificate you were logged in with. The challenge itself stays in the
instance's private store and is deleted with your private data if you disable your identity.

A key is bound at most once, ever: a key that is already bound, to you or to anyone else, or
that was revoked, is refused. An identity holds at most 20 keys
(`SIGILLR_MAX_KEYS_PER_IDENTITY`), and may ask for 10 challenges an hour
(`SIGILLR_KEY_CHALLENGES_PER_HOUR`).

## Looking a key up

`GET /v1/keys/{fingerprint}` (see [Looking up keys](looking-up-keys.md)) finds an SSH key by the
fingerprint OpenSSH prints (`ssh-keygen -lf ~/.ssh/id_ed25519.pub` gives `SHA256:<base64>`), with
or without its `=` padding, and by its hex form, `ssh:<64 hex>` or bare 64 hex. The answer
carries the user_id, the key's status, `key_type: ssh`, the `algorithm`, and
`matched_via: primary`. Short key ids (8 or 16 hex) are refused, as they do not name one key.

## Keeping a key bound

A key stays bound until its certificate ends, or 13 months (`SIGILLR_BINDING_LIFE`, 395 days)
after it was last bound, renewed or confirmed, whichever comes first. A login with the key in the
last 60 days before that end (`SIGILLR_BINDING_CONFIRM_WINDOW`) confirms it again; a login outside
that window writes nothing. Past its end the key is `lapsed`: lookups report it as not valid until
a login with it confirms it. Signing keys are confirmed with the login key of their identity. The
account page shows each key's end, and a warning when one is due or lapsed.

Keys bound before the lifecycle policy existed take one first end from the policy the instance
writes in `.sigillr/lifecycle.yaml`. An identity with no valid key for 365 days
(`SIGILLR_PARK_AFTER`) is parked: see [Recovering an identity](recovery.md).

A script confirms its key with a call a month, presenting its certificate:

```sh
curl --cert c.pem --key k.pem -X POST https://<login address>/v1/me/confirm
```

The answer holds `binding_until` and `confirmed`. `GET /v1/me/keys` lists each key's
`binding_until` and `due`.

## Your account at a glance

The site follows your colour scheme. The account page, `/me`, opens with four tiles, six where the instance sets a binding life. Each
shows its state in words and with an icon:
In order, Due soon, Needs action or None.

| Tile | What it says | What fixes it |
|---|---|---|
| Two-factor | Whether a second factor is set up | Set up two-factor |
| Certificate | When your latest login certificate ends; due soon within 60 days | Add a key from a new certificate |
| Key confirmation | When the next key binding ends, or which key has lapsed, in the same sentences as the key list | See your keys, and log in with that certificate |
| Parking | While no key is valid, the date the identity would be parked | Add a key |
| Bound keys | How many login and signing keys are bound | Add a key |
| Authorised services | How many services can log you in | Review them, and revoke any you no longer use |

A certificate that has ended but is not revoked is named in the certificate tile; revoke it when
you no longer need it.

![The page that asks why a key is revoked](images/screens/key-revoke-1280.png)
