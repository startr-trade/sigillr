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

<video controls preload="none" poster="media/quickstart-poster.png" width="960">
  <source src="media/quickstart.webm" type="video/webm">
  <track kind="captions" src="media/quickstart.vtt" srclang="en" label="English" default>
  Your browser cannot play the recording. The commands are on this page.
</video>

**At a glance.**

| | |
|---|---|
| **Who** | Person, maintainer or operator: whoever holds a key, checks one, or runs Sigillr. |
| **What** | Binds a key to a pseudonym; anyone can look it up, mirror it or check commits. |
| **When** | Once to register; when a key is accepted or a commit checked; at upgrades. |
| **Where** | On your own servers, or on the public instance named below. |
| **Why** | No email or name; private keys never stored; what you publish stays public for good. |
| **How** | Register with a certificate; look up a key; run one script or image. |

## Pick your door

- **I want an identity.** [Register in five minutes](register-in-five-minutes.md), then [log in and recover](registering.md), edit your [profile](profile.md), join an [organisation](organisations.md), be found in the [directory](directory.md), add [signing keys](keys.md) or [disable](disable.md) the identity.
- **I maintain a project.** [Use Sigillr in your project](use-sigillr-in-your-project.md), [check signed commits](verifying-git-commits.md), resolve [Sigstore and did:web](interoperability.md), or [compare](comparison.md) it.
- **I run servers.** [Quickstart](quickstart.md), [Running an instance](running.md), [a mirror](running-a-mirror.md), [Sigstore](sigstore.md), [the observability check](observability-check.md).

Also: the [roadmap](roadmap.md) and [getting help](getting-help.md).

Released version: 0.2.1

{{#include snippets/public-instance.txt:2:}}
