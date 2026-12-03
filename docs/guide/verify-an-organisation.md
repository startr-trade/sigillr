# Verifying an organisation

Every identity starts **self-asserted**: anyone can register any pseudonym, and a lookup says
so. An organisation can reach the second level, **verified**, by proving that it controls a
domain. People stay self-asserted.

## What verified means

Verified means that this service asked the organisation to place a value it chose at a name
only the domain's holder controls, read the value back, and recorded the domain and the dates.
A lookup of a verified organisation answers:

```json
"proofing": "verified",
"proof": {
  "basis": "domain",
  "basis_ref": "example.org",
  "verified_at": "2026-12-03T10:00:00Z",
  "expires_at": "2027-03-03T10:00:00Z"
}
```

It says that whoever runs the organisation's identity also controls `example.org`, as of those
dates. It does not say who the organisation is beyond that domain, and it is not unique: two
organisations with similar pseudonyms are still told apart only by their user_id and domain. A
subdomain (`team.example.org`) proves that name only, not `example.org`. While one organisation
holds a verified domain, no other organisation can verify the same one.

## Proving the domain

An admin of the organisation, or the organisation's own login, opens the organisation's admin
page (`/o/<user_id>/admin`), enters the domain under **Verified domain** and presses **Start**.
The page then shows a challenge, open for 7 days. Place **one** of these:

- a DNS TXT record:

  ```text
  _sigillr.example.org.  TXT  "sigillr-verify=<challenge>"
  ```

- or a file at `https://example.org/.well-known/sigillr-verify.txt` whose content is the line
  `sigillr-verify=<challenge>`. It must be served over `https` with status 200, without a
  redirect, from a public address.

Then press **Check now**. A check can run once a minute. When the value is found, the
organisation's record is published with level `verified`, the domain and the dates. A program
does the same through the JSON routes `PUT /v1/me/orgs/<org>/domain` (start),
`POST /v1/me/orgs/<org>/domain/check` and `DELETE /v1/me/orgs/<org>/domain`, described in the
service's contract at `/openapi.json`.

## The domain is published permanently

Verifying publishes the domain in the public history, beside the organisation's identity. It
stays there after the proof lapses or is removed. Before the first verification, the
[permanence notice](permanence.md) (version 3, which names the domain) is shown and must be
acknowledged. The challenge value itself is never published.

## Renewal, failures and lapse

The service checks each verified domain again every 24 hours. A proof lasts 90 days; in its last
7 days, a passing check renews it for another 90 days, so a domain that keeps its record or file
in place stays verified without any action.

When a check fails, nothing is published at first: the organisation's admins see a warning on
their account page and on the admin page, naming the domain and the date the proof lapses. A
passing check clears the warning. When the checks have failed for 7 days, or the proof reaches
its end without a renewal, the proof **lapses**: the record goes back to `self-asserted` and a
`lapse` operation is published. A lookup reads `self-asserted` from the moment a proof's end date has
passed, even before the lapse is published. To be verified again, start a new proof.

An admin can also remove the verified domain on the admin page; the removal is published as a
lapse in the same way.

The operator's settings for the intervals are in [Configuration](configuration.md).
