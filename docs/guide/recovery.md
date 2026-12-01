# Recovering an identity

If the certificate of your identity has expired, was revoked, or is lost, you can bind a new
certificate with your second factor (see [Two-factor](two-factor.md)). Without a second factor an
identity cannot be recovered.

![The recovery page: a user_id, a choice of second factor and a code](images/screens/recovery-1280.png)

## When to recover

Recover when you can no longer log in with any certificate bound to your identity. If one of
your certificates still works, add the new one from `/me` instead ("Add a key"): it takes effect
at once.

## When your certificate authority renews your certificate

A renewal over the same key needs no recovery. When your certificate authority issues you a new
certificate for the key you registered, the registry still shows the old certificate's end of
validity. Record the new one:

1. Log in with the new certificate. While the recorded validity has not ended, `/me` says "Your
   certificate was renewed; record its new validity". Once it has ended, the login answers
   "Certificate renewed" (`403 renewal_required`) instead.
2. Open `/keys/renew` with the new certificate. The page shows the recorded and the new end of
   validity and, if the issuer changed, both issuers.
3. Choose "Record the new validity".

The same checks as at sign-up apply to the new certificate: it must be valid now, from an
accepted issuer (any accepted issuer, a different one too, or self-signed), and not revoked by
its CA. Its key must be the one already bound to your identity, and its validity must end later
than the recorded one. A renewal never shortens the recorded validity: to stop using a key
sooner, revoke it. Nothing is recorded at login; only your confirmation records it.

What is published, permanently, is a `renew` operation in your identity's ledger with the new
`not_after`, the previous one, the new certificate's `notBefore` and its issuer (the CA's
distinguished name, or `self-signed`), and the previous issuer when it changed. The key record's
`not_after` and `issuer` change with it. The serial number, the subject and the CA's URLs are
never published. Lookups show the new validity at once.

From a script, with the new certificate and its key:

```sh
curl --cert new.cert.pem --key new.key.pem \
  -H 'Content-Type: application/json' -H 'Accept: application/json' \
  -d '{"fingerprint": "sha256:…"}' \
  https://<certificate host>/keys/renew
```

The answer is `200 {"fingerprint": …, "not_after": …, "commit": …}`, with `commit` `null` when the
record was already current. `409 renewal_mismatch` means the body names another key than the
certificate's. `403 not_renewable` means the certificate does not extend the recorded validity.
If your identity has not acknowledged the current permanence notice, the answer is
`422 notice_required`: add `notice_version` and `notice_sha256` from `GET /notice/permanence`.

## Requesting a recovery

1. Open `/recover` with the new certificate. It must be valid and not registered yet.
2. Enter your user_id, choose "Code from your authenticator app" or "Recovery code", and enter
   the code. A recovery code is used up by this, as at any other check. If you added a passkey
   (see [Two-factor](two-factor.md)), you can choose "Passkey" instead: the browser asks your
   authenticator, and no code is typed.
3. The page says when the recovery takes effect.

The recovery is published at once in the public registry as a pending recovery operation. It
names the new key and the kind of factor used (`totp`, `recovery_code` or `passkey`), never the
code and never the passkey itself: recovery with a passkey publishes only the word `passkey`.

## The 48 hours

A recovery takes effect after the waiting window, 48 hours by default
(`SIGILLR_WAITING_WINDOW`, see [Configuration](configuration.md)). At that time the new key is
checked again: if it is still valid (and, for a CA-issued certificate, not revoked by its CA), it
is bound to your identity. If it expired or was revoked in the meantime, the recovery is cancelled
as `lapsed`. Come back with the new certificate after the deadline; it is bound when you visit,
or within a minute without a visit.

Your old keys stay bound. Revoke a lost key yourself once you can log in again.

## Cancelling

While a recovery is pending, every page you see after logging in with one of the identity's
current keys shows it: when it was requested, with which kind of factor, when it takes effect and
the new key's fingerprint, with a **Cancel** button. If you did not ask for it, cancel it. The
cancellation is published too, with the fingerprint of the key that cancelled it, and the new key
is never bound.

## Limits

Recovery checks have their own counter, apart from the one for logged-in two-factor checks:
20 wrong codes in a day (`SIGILLR_RECOVERY_MAX_FAILURES_PER_DAY`) lock recovery for the identity
for a day. A passkey answer that is refused counts the same as a wrong code (another site's
origin, an unknown passkey, an expired or reused request, a bad signature); an answer the page
could not even read does not count, as a code that is not six digits does not. Someone who types your user_id into the recovery form cannot lock your own two-factor
checks. Only one recovery can be pending at a time.

## A parked identity

An identity with no valid key for 365 days is parked: it leaves the current registry tree, its
history stays, and its `user_id` is never given to anyone else. Logging in with one of its keys
whose certificate is still valid offers **Restore this identity**, which brings its records back
and confirms that key. When the certificate has expired too, recover the identity as above with
your second factor. To delete a parked identity's private data, restore it first, then disable it.

![The page that restores a parked identity](images/screens/unpark-1280.png)

## What verifiers see

Every step is an operation in the identity's public ledger: `state: pending` with the new key's
record, how it was authorised and the deadline; then `state: effective` together with the `bind`
of the new key (its `authorised_by` names the factor and its `recovery_id` the recovery), or
`state: cancelled` with `cancelled_by` the cancelling key or `lapsed`. The lookup API reports a
pending recovery in the identity's `pending_recovery` field, so a verifier can tell a recovery
from a normal key change and apply its own policy.

Published operations stay in the public history permanently.
