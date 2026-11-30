# Sigillr

<div class="brand-lockup">
  <img class="on-light" src="images/brand/sigillr-lockup-light.svg" alt="Sigillr, a seal you can check">
  <img class="on-dark" src="images/brand/sigillr-lockup-dark.svg" alt="Sigillr, a seal you can check">
</div>

**Register your key under a pseudonym. Anyone can check it. Nothing about you is stored.**

Sigillr is a public registry that says which key belongs to which user_id.

<figure class="diagram">
{{#include diagrams/overview.svg}}
<figcaption>You register a key. Anyone can ask whose key it is and get an answer.</figcaption>
</figure>

<!-- recording goes here: see docs/media/README.md -->

## Pick your door

- **I want an identity.** Make a certificate, log in with it, and your key is registered. [Register in five minutes](register-in-five-minutes.md)
- **I maintain a project.** Check who a key belongs to, with no email address collected. [Use Sigillr in your project](use-sigillr-in-your-project.md)
- **I run servers.** Start Sigillr with one command, then run it for real. [Quickstart](quickstart.md), [Running an instance](running.md)

> Status: this release works. You can register a key with a certificate, log in with it, look up keys and identities, use Sigillr as an OpenID Connect provider, add a second factor and recovery, and verify the registry.

Sigillr is open-source (MIT OR Apache-2.0). The public instance is run by provr at `sigillr.provr.dev`.
It is not a certificate authority, it never stores private keys, and it holds no personal data.
Values you publish stay in the public history for good; you are told so before anything is published.
