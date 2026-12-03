# Sigillr screenshot tool

Regenerates the screenshots of the guide and the README in
[`../../docs/guide/images/screens/`](../../docs/guide/images/screens/) by driving a real browser over a
local quickstart instance, using a **Selenium Grid in Docker** and a small **Rust WebDriver** client
([`thirtyfour`](https://crates.io/crates/thirtyfour)). The tool is a crate of its own, outside the
product's workspace, so its dependencies never enter the product's build or its no-C proof.

```mermaid
flowchart LR
  T["cargo run<br/>(this tool)"] -->|WebDriver| G["selenium/standalone-chromium<br/>(Docker, :4444)"]
  G -->|"https, client certificate"| Q["quickstart instance<br/>(login.sigillr.localhost:18444)"]
  G -->|screenshots| P["PNGs and manifest.json<br/>in docs/guide/images/screens/"]
```

## Prerequisites

- **Docker** with Compose v2.20 or later (the grid image is pulled once, about 1 GB).
- `openssl`, `curl` and a Rust toolchain.
- The image `sigillr:dev`: run `make image` first.

## Run it

```bash
make screenshots              # from the repository root
# or directly:
tools/screenshots/capture.sh
```

`capture.sh` starts the quickstart on its own port and state folder (`tools/screenshots/state`, git-ignored),
makes a second certificate that is never registered, starts or reuses the grid, copies the certificates
into it, runs the tool, and on every exit, success or failure, stops the grid and the quickstart it started (one that
was already running is left alone). Set `SHOTS_KEEP=1` to leave both running.

### Manual / debugging

```bash
docker compose -f tools/screenshots/docker-compose.yml up -d   # the grid, with the policy mounted
cd tools/screenshots && cargo run --locked                     # capture (uses the variables below)
docker compose -f tools/screenshots/docker-compose.yml down    # stop the grid
```

`make screenshots-check` (no browser) reports screenshots older than the page templates;
`make screenshots-deny` runs `cargo deny` over this tool's own dependencies with `deny.toml` in this folder: the product's policy plus CDLA-Permissive-2.0 (from webpki-root-certs, through reqwest), since the tool is never shipped.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SELENIUM_URL` | `http://localhost:4444` | WebDriver endpoint of the grid |
| `SHOTS_BASE` | `https://login.sigillr.localhost:18444` | base URL of the login host |
| `SHOTS_USER_ID` | `shots-demo` | the quickstart's user id |
| `SHOTS_GRID` | `sigillr-screenshots-grid` | the grid's container name |
| `SHOTS_FORMS` | `on` | `off` leaves out the two screens that submit a form |
| `OUT_DIR` | `docs/guide/images/screens` | output folder |

`capture.sh` also reads `SHOTS_PORT` (default 18444), `SIGILLR_SHOTS_IMAGE` (default `sigillr:dev`) and `SHOTS_KEEP`.

## Output

One PNG per screen, the viewport only (the permanence notice is cut to the notice block's band, since the
whole sign-up page fits the viewport), light theme, at 1280 pixels wide (800 high) or, for the sign-up, account
and not-registered pages, 390 wide (844 high, as a phone by device metrics). Each is at most 200 KB.
`manifest.json` lists every image with its page, route, persona, size and SHA-256, and a fingerprint of the
templates and styles (`pages_sha256`); it holds no timestamp.

| File | Page | Route | Certificate |
|---|---|---|---|
| `sign-up-1280.png`, `sign-up-390.png` | sign up | `/signup` | newcomer |
| `permanence-notice-1280.png` | the notice in the sign-up form, cut to the notice block's band (full width) | `/signup` | newcomer |
| `account-1280.png`, `account-390.png` | the account page | `/me` | registered |
| `claim-a-key-1280.png` | claiming a ticket | `/keys/claim` | newcomer |
| `two-factor-1280.png` | two-factor, not set up | `/me/2fa` | registered |
| `passkeys-1280.png` | passkeys | `/me/passkeys` | registered |
| `recovery-1280.png` | recover an identity | `/recover` | newcomer |
| `not-registered-1280.png`, `not-registered-390.png` | a certificate that is not registered | `/me` | newcomer |
| `no-certificate-1280.png` | no certificate presented | `/me` | none |
| `sign-up-refused-1280.png`, `add-key-ticket-1280.png` | forms (`SHOTS_FORMS=on`) | `/signup`, `/me` | newcomer, registered |

The screens of the release's newer pages come from demonstration identities that `seed.sh` makes in the run's own registry, each with its own certificate (a persona): an organisation (`shots-org`), an admin (`shots-admin`) and a member (`shots-member`) of it, an identity with an invitation waiting (`shots-guest`), seventy for the directory screens (`shots-dir-01` to `shots-dir-70`, signed up with the run's no-probation setting so the directory lists them at once; five countries clear 10 identities, with counts from 10 to 40), one that disables itself (`shots-leaver`) and one that the park job has parked (`shots-parked`; the service restarts once with short binding and parking times from `park.override.yaml` while it is made, then with its usual settings). All images are 1280 wide, in both themes.

| File | Page | Route | Persona |
|---|---|---|---|
| `invite-codes-1280.png` | codes for registering an organisation | `/me/org-codes` | registered |
| `organisation-1280.png` | an organisation's public page | `/o/shots-org` | none |
| `organisation-admin-1280.png` | invite form, pending invitations, members, roles | `/o/shots-org/admin` | org |
| `invitations-1280.png` | an invitation with Accept and Decline | `/me/invites` | pending |
| `directory-1280.png` | the directory: jump box, search, the tag cloud in three groups | `/directory` | none |
| `directory-combined-1280.png` | a tag page with two tags selected, the chips and the facets | `/tags/rust?also=geo%3Ade` | none |
| `directory-map-1280.png` | the country map, its legend and table | `/directory/map` | none |
| `profile-1280.png`, `profile-retire-1280.png` | pseudonym and tags; retiring | `/me/profile`, `/me/profile/retire` | admin |
| `disable-1280.png`, `disable-pending-1280.png` | disabling; the account page with the pending-disable banner | `/me/disable`, `/me` | leaver |
| `disable-cancel-1280.png` | cancelling a disable with a code | `/disable/cancel` | none |
| `key-revoke-1280.png` | confirming a key's revocation (not submitted) | `/me/keys/<fingerprint>/revoke` | member |
| `nostr-name-1280.png` | a NIP-05 name turned on | `/me/nostr` | member |
| `unpark-1280.png` | restoring a parked identity | `/me/unpark` | parkee |

Only the quickstart's test identity and these demonstration identities appear. The tool refuses a page whose text holds an email address,
a page whose title is not the one the screen expects, an image of the wrong width and one over 200 KB; if
any screen fails nothing is written. The set-up pages that show a fresh secret are not captured.

## Keep the grid running between runs

By default the grid and the quickstart a run started are stopped when it ends. With `SHOTS_KEEP=1` they stay
up so reruns are fast. Stop them with:

```bash
tools/screenshots/capture.sh --down     # or: make screenshots-down
```

## How the browser presents the certificate

1. The grid image is pinned by digest in `docker-compose.yml`, which is the one place `capture.sh` reads it from.
2. A managed browser policy, `grid/policy.json`, mounted into the container, sets
   `AutoSelectCertificateForUrls` for `https://[*.]sigillr.localhost` with an empty filter: the browser
   presents its one certificate to the local login host without a prompt. The policy covers only those
   hosts. Without it the first page load waits for the prompt.
3. A persona is a PKCS#12 file copied into the container; `grid/persona.sh` leaves exactly one certificate
   in the browser's NSS database (`registered`, `newcomer`) or none (`none`). A new WebDriver session is
   made after each swap, because a session keeps the certificate it started with.
4. The sessions accept the instance's self-signed server certificates (`acceptInsecureCerts`), and
   `*.localhost` resolves to the loopback by itself, so the grid needs no host rules.

## Limits

- The browser's own certificate prompt is a dialog outside the page, so WebDriver cannot capture it.
- The two form screens post a form from the browser, which works only where the same-origin guard accepts a browser's `Origin: null` with `Sec-Fetch-Site: same-origin`; against an older instance set `SHOTS_FORMS=off`.
- Only Chromium was tried. The tool is for Linux and macOS maintainers, like the quickstart script.
