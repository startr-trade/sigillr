# Delegation

A delegation lets a delegate, such as an automated agent or a member of an organisation, sign
work that a verifier accepts as done on behalf of a registered identity. The delegator signs a
short statement with a registered SSH signing key; the delegate signs the work with its own
key. The delegate's key does not have to be registered. A delegation is not a registry record,
a login or a token: the verifier checks it.

## The statement

```json
{"v":1,"id":"d-2026-12-03-01",
 "delegator":{"user_id":"alice","key":"ssh:10ca93524d62679d1e1ff0230043a394fd72284be37e3462d035611800fd746e"},
 "delegate":{"key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOYAKBROsi/HJBqjHXnr2wAkujqZaWUcebIe/GQ06/v"},
 "purpose":"push to alice/site","audience":"verifier:example",
 "not_before":"2026-12-03T08:00:00Z","not_after":"2026-12-03T16:00:00Z"}
```

`delegator.key` is the registry fingerprint of the signing key, as a lookup shows it.
`delegate.key` is the delegate's public key line without its comment. `audience` names the
verifier. The window is at most 24 hours unless the verifier sets another cap. Keep `purpose`
impersonal: it is published wherever the statement goes.

Sign the exact bytes in the namespace `sigillr-delegation`, with a key kept for delegations
alone:

```sh
ssh-keygen -Y sign -f ~/.ssh/delegation_key -n sigillr-delegation statement.json
```

## Attaching it

For a commit, the delegate adds two trailers to the message's last paragraph: the statement in
standard base64, and the signature's base64 body on one line.

```sh
git commit -S --trailer "Sigillr-Delegation: $(base64 -w0 statement.json)" \
  --trailer "Sigillr-Delegation-Signature: $(grep -v '^-----' statement.json.sig | tr -d '\n')"
```

The commit's own signature covers the trailers. Check where the delegate's signed commit
arrives: a rebase drops its signature and a squash drops the trailers. For other work, ship
`<id>.delegation.json` and `<id>.delegation.sig` beside it.

## Checking it

With the client library's `delegation` feature, `Client::verify_delegation` takes the
statement, its signature, the work, the work's signature and the verifier's `Policy`. It checks
the form, the cap, the audience and the window at the verifier's own clock, both signatures,
then the delegator's key in the registry. [Write a verifier](write-a-verifier.md#delegation)
gives the order for other languages.

## Organisations

An organisation delegates to its members. The statement names the organisation and is signed by
its own key or by an admin's. The delegate key must be a member's registered signing key.

## Ending a delegation

Revoking the signing key ends every statement it signed; a single statement ends at its
`not_after`. Work checked after a revocation is refused. A statement in a commit stays in that
repository's history.
