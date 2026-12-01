# Roadmap

This page lists releases and milestones, not dates or promises. The board is the system of record: <https://github.com/startr-trade/sigillr-board>.

<figure class="diagram">
{{#include diagrams/what-changed.svg}}
<figcaption>What v0.2.1 changes, by reader.</figcaption>
</figure>

## Released

- [v0.2.1](releases/v0.2.1.md)
- [v0.2.0](releases/v0.2.0.md)
- [v0.1.1](releases/v0.1.1.md)
- [v0.1.0](releases/v0.1.0.md)

## Versions to ship

### v0.2.1

State: released

#### For a person

- Bind an SSH signing key by signing a challenge.
- List and revoke the services you authorised.
- Look up keys and identities in a browser.

#### For a maintainer

- Write a verifier in any language, with test vectors.
- Revoke and introspect tokens.
- Read the instance document.

#### For an operator

- Run the image and archive on ARM.
- Start the quickstart from PowerShell.
- Keep audit logs in object storage.
- Watch capacity alerts.

### v0.2.2

State: planned

#### For a person

- Revoke a bound key, disable an identity, edit a pseudonym.

#### For a maintainer

- Check signed git commits against the registry; run a mirror.

#### For an operator

- Build the index and pack the registry at a million identities.

## Not planned

- GPG keys, until an OpenPGP library passes the dependency check (FTR-018).

## Milestones

Each milestone builds on the one it depends on. The last column lists the releases that hold its items.

<!-- milestones:start -->
| Milestone | Name | Depends on | Releases |
|---|---|---|---|
| MS-001 | Open-source shape and CI | none | v0.1.0 released, v0.1.1 released |
| MS-002 | Minimum working release | MS-001 | v0.2.0 released, v0.2.1 released, v0.2.2 planned |
| MS-003 | Authorisations and revocation | MS-002 | v0.2.0 released, v0.2.1 released, v0.2.2 planned |
| MS-004 | Second factor and recovery | MS-003 | v0.2.0 released, v0.2.2 planned |
| MS-005 | Disable, permanence and certificate education | MS-004 | v0.2.2 planned |
| MS-006 | Signing keys and interoperability | MS-005 | v0.2.0 released, v0.2.1 released, v0.2.2 planned |
| MS-007 | Organisations and the directory | MS-006 | v0.2.1 released, v0.2.2 planned |
| MS-008 | Operating the public instance | MS-002 | v0.2.1 released, v0.2.2 planned |
<!-- milestones:end -->
