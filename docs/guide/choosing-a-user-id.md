# Choosing a user_id and pseudonym

Everything you publish in sigillr stays in its public history permanently, so sigillr refuses any
user_id or pseudonym that could carry contact details. When it refuses one, it says why. This page
lists what is refused.

## The user_id

A user_id is permanent, public and never reused, even after an identity is disabled. It must:

- be 3 to 32 characters long;
- use only the letters `a` to `z`, the digits `0` to `9` and single hyphens;
- start and end with a letter or a digit.

Capital letters are folded to lower case, so `Alice` and `alice` are the same user_id. These names
are reserved for the service: `abuse`, `admin`, `api`, `koshr`, `provr`, `registry`, `root`,
`security`, `sigillr`, `startr`, `support`, `well-known` and `www`.

## The pseudonym

A pseudonym is the name others see. It can be written in any script, with spaces, and is 1 to 64
characters long. Extra spaces are removed, and the text is stored in its normalised Unicode form
(NFKC).

## Tags

Tags are optional and public: interests, `lang:` and a language code, `geo:` and a country code,
separated by commas on the form. They follow the same rules as on your profile page, where you
can change them later; a refused tag names its reason and nothing is published. The directory
lists you under each tag.

## What is refused, and why

Both the user_id and the pseudonym are checked against the rules below. The first rule that
matches gives the reason.

![The sign-up page refusing a user_id that looks like an email address, with the reason](images/screens/sign-up-refused-1280.png)

| What | Example | Reason code |
|---|---|---|
| Hidden characters: zero-width spaces, text-direction marks and other invisible or control characters | `ali​ce` (with a zero-width space) | `hidden_characters` |
| An email address | `alice@example.com`, `a.b+c@sub.example.co.uk`, `me @ home` | `email_plain` |
| An email address with a look-alike `@` | `alice＠example.com`, `alice﹫example.com` | `email_lookalike_at` |
| An email address written out | `alice at example dot com`, `alice(at)example(dot)com`, `alice [at] example [dot] com` | `email_spelled_out` |
| An email address hidden with look-alike letters from another script | `jоhn аt gmаil dоt cоm` (with Cyrillic letters) | `email_mixed_script` |
| A mail provider or domain ending after "at", "dot" or a separator | `alice at gmail`, `gmail-com`, `example.in`, `johnatgmail` | `mail_domain` |
| A phone number: 7 or more digits, in any script, with at most one space, dot, hyphen, slash or bracket between two digits | `+91 98765 43210`, `(555) 123-4567`, `५५५१२३४५६७` | `phone_number` |
| A user_id that breaks the rules above, is too short or too long, or is reserved | `al--ice`, `ab`, `admin` | `syntax`, `too_short`, `too_long`, `reserved` |

Full-width letters and digits (`ａｌｉｃｅ`, `５５５`) are read as their ordinary forms before these
checks, so they are refused in the same way.

Names that only look like these patterns, such as `Dot Matrix`, `Atlas`, `Mr. Smith`, `at-home`,
`rust-dev` or `agent-007`, are accepted. The rules are strict on purpose, and sometimes refuse an
honest name: choose another one, since nothing published can be taken back.

The user_id must also be new: one that was ever registered is refused for every new identity, with
the code `user_id_taken`.
