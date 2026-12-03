# Reporting and appeals

Two things can go wrong with a name on Sigillr: someone registers a user_id that pretends to be
you, or Sigillr refuses a user_id or pseudonym that is not what it looks like. Both have a form
on the certificate host, and neither needs an account. Nothing about you is kept: not your
address, not your certificate, and not the time, only the day.

## Reporting an impersonation

The lookup page of an identity has a link, **Report impersonation**, to `/report`. The form
names the identity, and takes a short note (at most 500 characters) for the maintainers. Don't
put an email address or a phone number in the note: it is refused, because nothing personal is
kept. A program can send the same report as JSON:

```console
curl -X POST https://<certificate host>/v1/reports \
  -H 'Content-Type: application/json' \
  -d '{"target": "some-user-id", "reason": "impersonation", "note": "uses my project name"}'
```

A report changes nothing public. The maintainers review it and decide; the report is deleted
some time after the decision (90 days by default).

## Appealing a refused name

Sigillr refuses a user_id or pseudonym that looks like an email address or a phone number, in
any disguise (see [Choosing a user_id and pseudonym](choosing-a-user-id.md)). The rules can be
wrong. When the sign-up page refuses a name, it says why and links to **Think this is a
mistake? Appeal** (`/appeal`). Type the refused value again (it is never carried in a link) and,
if you like, a note.

The receipt shows an **appeal id** and a **token**, once. Keep the token: it is the only way to
read the decision, on `/appeal/status` or as JSON:

```console
curl https://<certificate host>/v1/appeals/<appeal id> -H 'Authorization: Bearer <token>'
```

The answer is `open`, `upheld` or `rejected`, with the maintainers' note. If it is **upheld**,
sign up again with the same value: it is accepted once. Remember that whatever you register is
published permanently ([What you publish is permanent](permanence.md)).

Some refusals cannot be appealed: hidden characters, the user_id's letters-digits-hyphens
grammar, a value that looks like an email address (no appeal can allow one), a value that more than one rule refuses (an appeal can allow only one rule, so choose
another value), and a user_id that already belongs to an identity (a user_id is never reused). An
appeal is deleted some time after its decision (30 days by default).

## Limits

The sign-up, report and appeal routes are rate limited per network: by default 5 sign-up
attempts an hour, 10 reports and 3 appeals a day. Over a limit, the answer is `429` with
`Retry-After`. See [Configuration](configuration.md) for the settings.

## For maintainers

The operator decides with `sigillr moderation` on the host, with the service's settings:

```console
sigillr moderation reports list --status open
sigillr moderation reports show <id>
sigillr moderation reports resolve <id> --outcome dismissed|upheld [--note <text>]
sigillr moderation appeals list
sigillr moderation appeals show <id>
sigillr moderation appeals resolve <id> --outcome upheld|rejected [--note <text>] [--yes]
```

Upholding an appeal asks for `--yes`, because the value is published for good once the person
registers it. Every decision becomes an audit event within about a minute, written by the
running service.

### Watching for open reports

The service exports the gauge `sigillr_reports_oldest_open_age_seconds`: how long the oldest
impersonation report without a decision has been open, 0 when none is. It counts from the start of
the day the report was filed, because the service keeps the day of a report and never the time,
so the age can read up to a day longer than the real wait. The Service health dashboard shows it,
with the number of open reports, in its Moderation row.

The alert `ReportsLeftOpen` fires when the oldest open report is older than 3 days for an hour.
When it fires, list the open reports, read each and decide it, with the commands above. The gauge
falls to the age of the next-oldest open report within a minute of each decision. If no one is
deciding, the fault is the maintainers' attention, not the service.
