# Disabling your identity

Disabling ends your identity for good. Start it on your account page, under **Disable this
identity**, logged in with one of your certificates, and type your user_id to confirm.

## What happens

- The disable waits 48 hours by default before it takes effect. Until then your identity keeps working, your
  account page shows the deadline at every login, and lookups show it to everyone as
  `pending_disable`.
- When the deadline passes, every key of the identity is revoked, the identity is marked
  `disabled`, and its pseudonym and tags are removed from the current record.
- Your user_id is never given to anyone else.
- Your two-factor secret, recovery codes, authorisations and tokens are deleted. Services you
  signed in to are told you logged out.
- What was published stays in the public history of the registry.

![The disable page, where you type your user_id](images/screens/disable-1280.png)

## Cancelling

Anyone holding the identity's keys can start a disable, so you can stop one until its deadline:

![The account page with the pending-disable banner](images/screens/disable-pending-1280.png)

- logged in with any of your keys, with **Cancel** on your account page;
- without a certificate, on the cancel page, with your user_id and a code from your authenticator
  app or one of your recovery codes.

A cancelled disable is published too. After a cancel, a new disable can start only after a day by default.
