# Directory

The directory lists every published, active identity, so you can find people and organisations
without an email address. It is on the public host, needs no login, and shows only what the
registry already publishes.

## Browsing by tag

`/directory` shows what the directory holds as a tag cloud in three groups: interests, languages
and countries. Within a group the most used tags are the largest, in five sizes on a log scale;
hover a tag, or open "All tags with counts", to see how many identities carry it. Interests show
the 20 most used, languages and countries the 15 most used. A country or language reads by name
("Germany", "German") and is listed like any other tag. Choose a tag to see the identities that
carry it, 50 to a page, ordered by user_id. Tags are compared without case, so `Rust` and `rust`
are the same tag.

A tag appears only when enough identities carry it, so that no one stands out: at least 3 for an
interest and at least 10 for a language or a country. The same limits apply to the JSON answer at
`/v1/directory/tags`.

![The directory, listed by tag](images/screens/directory-1280.png)

## Jumping to a user_id

If you know a user_id, type it in the "Go to a user_id" box on any directory page. The box takes
lower-case letters, digits, dots, dashes and underscores, up to 32 characters; capitals and spaces
around it are ignored. It opens that identity's page, or the page that says no such identity
exists. Anything else is refused with a message.

## Combining tags

On a tag page, add up to two more tags to narrow the list. Each selected tag is shown as a chip
that removes it, and the tags that would narrow the list are shown with the number of identities
each would leave: `+ Germany (12)`. Type a tag in "Add a tag" to add one that is not offered. A
combination shows its list only when enough identities carry it (3 for interests, 10 when it holds
a language or a country); below that the page says "Too few identities carry this combination to
list." When one tag holds more identities than the instance counts combinations for
(`SIGILLR_DIRECTORY_FACET_SCAN_MAX`, 50000 by default), no narrowing tags are offered and the page
asks for a narrower tag. The same answers are `GET /v1/directory/tags/{tag}?also=...` and
`GET /v1/directory/tags/{tag}/facets?also=...`.

![A tag page with two tags selected](images/screens/directory-combined-1280.png)

## The map

`/directory/map` shows where listed identities are, by the country they declare, on a world map
shaded in five steps. A table with the same numbers sits under it and each country links to its tag
page. Only countries with at least 10 listed identities are shown. The same numbers are at
`/v1/directory/countries`. The shapes come from Natural Earth (public domain).

![The country map](images/screens/directory-map-1280.png)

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
