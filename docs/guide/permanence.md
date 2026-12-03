# What you publish is permanent

Sigillr keeps its registry in a public git history. Anyone can read it and copy it. Before
anything about you is published, Sigillr shows you a notice and asks you to acknowledge it.

## The notice

This is the current notice, version 3, word for word:

> **Everything you enter here is public and permanent.** It is published in a public git history
> that anyone can copy, and it stays there even after you change it or retire your identity.
> Don't enter anything that identifies you (a real name, an email address, a phone number, an
> exact location), or anything you might want removed later. Choose a pseudonym and tags you are
> happy to keep forever.
>
> **Your certificate's public key is published with your user_id.** Sigillr does not keep the
> certificate itself: the name or email address in it is never stored. But anyone who has your
> certificate, for example everyone who received an email you signed with it, can look up your
> user_id from it.
>
> **A verified organisation's domain is published with its identity.** When an organisation
> proves control of a domain, that domain and the dates of the proof are published in the same
> history, and they stay there after the proof lapses or is removed.

Pages also show its short form: "Everything you publish here is public
and permanent. Don't enter anything that identifies you. Anyone with your certificate can find
your user_id. A verified organisation's domain is published too."

Version 1 had only the first paragraph. Version 2 added the second, about your certificate.
Version 3 added the third, about an organisation's verified domain
([Verify an organisation](verify-an-organisation.md)).

## When you are asked

- **At sign-up.** The sign-up form carries your acknowledgement of the current notice. Without
  it, nothing is stored and nothing is published. A program that signs up through the JSON API
  gets `422` with `notice_required` and the current version.
- **Before your next publication after the notice changes.** If you acknowledged an earlier
  version, for example before you add a key, you are asked to acknowledge the current one first.

Beside the notice, the sign-up page and the account page show one more line: a key stays bound for
about 13 months after you last log in with it, so log in with it at least once a year. A login
that confirms a key publishes the time of that login and the key it used.

A program reads the notice from `GET /notice/permanence`. The answer holds the notice's `name`,
`version`, `sha256`, `text`, `line` (the short form) and `binding_line`. The program sends the `version` and the
`sha256` back with the request, so Sigillr knows which text you saw.

## What is recorded

Your acknowledgement is itself published: the commit that publishes your sign-up starts with an
`acknowledge` operation that names the notice version. It holds no personal data, only the
version number.

## Why the history is never rewritten

The registry is a chain of signed commits. Verifiers and mirrors keep copies of it and check
that each new state follows from the one they already hold. If Sigillr removed or changed a
past commit, every copy would stop matching, and a verifier could no longer tell an honest
correction from tampering. So the history is only ever added to. Sigillr refuses to move the
registry back to an earlier state, and once a copy exists elsewhere, nobody can recall it.

That is why nothing here can be taken back later. A later change is published as a new commit,
and the earlier values stay in the history. The same is true of keys: a revoked key is marked
revoked, and its record is not deleted.

See also [Choosing a user_id and pseudonym](choosing-a-user-id.md).
