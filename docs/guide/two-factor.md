# Two-factor

Two-factor adds a time-based one-time code (TOTP) from an authenticator app to an identity,
with 10 recovery codes for when the app is lost. It is offered after sign-up, and at every login
of an identity that does not have it yet.

An instance offers two-factor only when it is configured with a key service (an OpenBao or Vault
Transit engine, `SIGILLR_TRANSIT_ADDR`; see [Configuration](configuration.md)). Without one,
setting it up answers "two-factor is not available on this instance".
An operator running Sigillr on Kubernetes finds what the engine needs, and how to give it to the
server, in [The Transit engine](running.md#the-transit-engine).

![The two-factor page of an identity that has not set it up, with a Set up button](images/screens/two-factor-1280.png)

The passkeys page, which you open after the two-factor page, asks for an authenticator app to be set up first:

![The passkeys page, which asks for an authenticator app to be set up first](images/screens/passkeys-1280.png)

## Setting it up

1. Log in with your registered certificate and open `/me/2fa`.
2. Choose **Set up**. The page shows a QR code and the same secret as text, once. Scan the QR
   code with your authenticator app, or type the secret into it.
3. Enter the code the app shows. The secret then counts as set up.

The secret is shown only on that page. Reloading it makes a new secret and discards the old one.
A set-up that is not confirmed within 10 minutes expires; start again.

The secret is kept outside the public registry, encrypted by the key service. It is never written
to git.

## Keeping the recovery codes safe

After the first code, the page shows 10 recovery codes, once. No page shows them again: `/me/2fa`
only says how many are left. Keep them somewhere safe, apart from your authenticator app. Each
code works once. sigillr keeps only a slow hash of each code, so it cannot show them to you
again.

## What a lockout means

Five wrong codes within 15 minutes lock two-factor checks for the identity for 15 minutes. One
counter covers app codes and recovery codes together. While locked, every check is refused,
even with the right code, and the answer says when the lock ends. A code that is not six digits
does not count. Certificate login without a code is not affected.

## Passkeys for recovery

A passkey can stand in for a code when you recover your identity (see
[Recovering an identity](recovery.md)). It resists phishing: it works only on this instance's
certificate host, so a look-alike site cannot use it.

- **Only beside an authenticator app.** Set up the app first; `/me/passkeys` then offers
  **Add a passkey**. Up to 10 passkeys per identity, each removed one by one on the same page.
- **For recovery only.** A passkey is not asked for at logins to other services; the app's code
  stays the second factor there.
- **Renewing keeps them.** Replacing your authenticator app and recovery codes on `/me/2fa` keeps
  every passkey. The app cannot be dropped while passkeys exist: remove them first.
- **What is kept, and where.** Only this instance's private store keeps a passkey: its
  credential id, its public key (encrypted by the key service, like the TOTP secret), its
  signature counter, when it was added, and a random handle for your identity. No device name,
  no attestation, nothing personal. Nothing of it is published: removing a passkey, or
  disabling your identity, deletes it.
- **JavaScript.** Adding and using a passkey needs JavaScript in the browser (the site's one
  script, `/assets/passkey.js`). Codes work without it.
- **A key service is required**, as for the authenticator app.
