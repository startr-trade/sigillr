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

**At a glance.**

| | |
|---|---|
| **Who** | Person, maintainer or operator: whoever holds a key, checks one, or runs Sigillr. |
| **What** | Binds a public key to a pseudonymous user_id; anyone can look it up. |
| **When** | Once to register; whenever a key is accepted; at each upgrade. |
| **Where** | On your own servers, or on the public instance named below. |
| **Why** | No email or name; private keys never stored; what you publish stays public. |
| **How** | Register with a certificate, look up by key, run with one script. |

## Pick your door

- **I want an identity.** [Register in five minutes](register-in-five-minutes.md)
- **I maintain a project.** [Use Sigillr in your project](use-sigillr-in-your-project.md)
- **I run servers.** [Quickstart](quickstart.md), [Running an instance](running.md)

Released version: 0.2.0

{{#include snippets/public-instance.txt:2:}}
