# Roadmap

This page lists releases and milestones, not dates or promises. The board is the system of record: <https://github.com/startr-trade/sigillr-board>.

<figure class="diagram">
{{#include diagrams/what-changed.svg}}
<figcaption>What v0.2.2 changes, by reader.</figcaption>
</figure>

## Released

- [v0.2.2](releases/v0.2.2.md)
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

State: released

#### For a person

- Identity life: provisional sign-up, revoking a key, editing a pseudonym, retiring or disabling an identity.
- Organisations and the directory, NIP-05 names, and an account dashboard.
- Certificate instructions for Linux, macOS and Windows.

#### For a maintainer

- Interoperability: check signed git commits with plain git, resolve a Sigstore signature, read a did:web document, use a mirror.
- Accept work signed by an agent or a member on someone's behalf.

#### For an operator

- Scale: build the index and pack the registry for a million identities.
- Serve a read-only mirror.

### v0.3.0

State: planned

#### For a person

- Use the public instance at sigillr.provr.dev (MNT-009).
- Watch a live lookup on the register-in-five-minutes page (DOC-013).

#### For a maintainer

- Sign in from a command-line tool with a device code (FTR-040).
- Sign with public Sigstore under a sigillr identity (FTR-041).

#### For an operator

- Take screenshots without Selenium or ChromeDriver (MNT-016).

### v0.4.0

State: planned

#### For a person

- Bind a GPG key, if an OpenPGP library passes the dependency check (FTR-018).

#### For a maintainer

- No change.

#### For an operator

- Use the stable releases of the signing and SSH key libraries in place of their release candidates (DEF-017, MNT-011).

## Not planned

- GPG keys carry no date: v0.4.0 holds them only if an OpenPGP library passes the dependency check (FTR-018).

## Milestones

Each milestone builds on the one it depends on. The last column lists the releases that hold its items.

<!-- milestones:start -->
| Milestone | Name | Depends on | Releases |
|---|---|---|---|
| MS-001 | Open-source shape and CI | none | v0.1.0 released, v0.1.1 released |
| MS-002 | Minimum working release | MS-001 | v0.2.0 released, v0.2.1 released, v0.3.0 planned |
| MS-003 | Authorisations and revocation | MS-002 | v0.2.0 released, v0.2.1 released, v0.2.2 released |
| MS-004 | Second factor and recovery | MS-003 | v0.2.0 released, v0.2.2 released |
| MS-005 | Disable, permanence and certificate education | MS-004 | v0.2.2 released |
| MS-006 | Signing keys and interoperability | MS-005 | v0.2.0 released, v0.2.1 released, v0.2.2 released, v0.4.0 planned |
| MS-007 | Organisations and the directory | MS-006 | v0.2.1 released, v0.2.2 released |
| MS-008 | Operating the public instance | MS-002 | v0.2.1 released, v0.2.2 released, v0.3.0 planned, v0.4.0 planned |
<!-- milestones:end -->
