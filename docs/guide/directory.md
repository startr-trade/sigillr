# Directory

The directory lists every published, active identity, so you can find people and organisations
without an email address. It is on the public host, needs no login, and shows only what the
registry already publishes.

## Browsing by tag

`/directory` shows the most used tags with how many identities carry each. Choose one to see the
identities that carry it, 50 to a page, ordered by user_id. Tags are compared without case, so
`Rust` and `rust` are the same tag; `lang:` and `geo:` tags are listed like any other.

![The directory, listed by tag](images/screens/directory-1280.png)

## Searching by pseudonym

`/search` finds identities whose pseudonym has a word starting with each word you type: `jo`
finds José and Josie, not Mojo. Accents and case do not matter. Each word must be at least two
characters; the first four words are used. An identity without a pseudonym is found by its tags
only.

## Icons

Each identity has a small icon drawn from its user_id at `/icons/v1/<user_id>.svg`. The same
user_id always gives the same icon. Nobody uploads a picture, and none is accepted.

## Getting listed

You set tags when you sign up and change them on your profile page; each change is published
for good. Only active identities are listed: one being disabled, disabled or retired leaves the
directory with the commit that changes it.

The same lists are available as JSON under `/v1/directory/`; see
[Write a verifier in any language](write-a-verifier.md).
