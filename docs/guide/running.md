# Running an instance

Sigillr is written in Rust. This page covers what works today and what later releases add.

## Install

Build from source with a recent stable Rust toolchain. Clone
`https://github.com/startr-trade/sigillr`, then from the checkout:

```sh
cargo build --release --locked
./target/release/sigillr --help
```

## Preparing the index

The relational index is disposable and is rebuilt from the registry. `sigillr index prepare`
can run before a rollout. It verifies the registry, builds the next index schema
from its head and exits 0 printing `prepared at <commit>: <n> identities, <k> keys in <s> s`. It
never swaps, so a running service is not disturbed; the new version swaps the schema in when it
starts. Running it twice is safe.

```sh
SIGILLR_INDEX_DATABASE_URL=postgres://… SIGILLR_INDEX_DATABASE_TLS=verify-full \
  SIGILLR_INDEX_DATABASE_CA_FILE=/run/sigillr-db-ca/ca.crt \
  sigillr index prepare --from /var/lib/sigillr/registry
sigillr index status    # live and next schema hashes, the commit, the lag behind the head
```

Both commands read `SIGILLR_INDEX_DATABASE_URL`, `SIGILLR_INDEX_DATABASE_TLS` (`off` unless set
to `verify-full`) and, while it is `verify-full`, `SIGILLR_INDEX_DATABASE_CA_FILE` (see
[TLS to PostgreSQL](configuration.md#tls-to-postgresql)). They take the registry from `--from` or
`SIGILLR_REGISTRY_PATH`.

`sigillr migrate`, the migration job's command, applies the private-store migrations and then
pre-builds the index from one registry source. It reads the same TLS settings as the service for
each database it reaches: `SIGILLR_PRIVATE_DATABASE_TLS` and `SIGILLR_PRIVATE_DATABASE_CA_FILE`,
and, when it pre-builds, `SIGILLR_INDEX_DATABASE_TLS` and `SIGILLR_INDEX_DATABASE_CA_FILE`:

- `SIGILLR_SYNC_UPSTREAM` set: a verified copy of the registry, fetched from the running instance
  like any outsider would (`sigillr sync`, see [Verifying the registry](verifying-the-registry.md)).
  This is how the Kubernetes migration Job runs: it holds no signing, TLS or form token key, and
  never mounts the server's volume.
- `SIGILLR_REGISTRY_PATH` set: a local registry, as `index prepare` reads it.
- neither: it prints `index pre-build skipped: no registry source` and exits 0.

Setting both is refused (exit 78). Skipping is always safe: the new version builds the index itself
when it starts, only more slowly.

### The migration Job's copy

The Job keeps its verified copy on a claim of its own, `sigillr-migrate-copy`, mounted at
`/var/lib/sigillr-migrate` (`SIGILLR_SYNC_CLONE=/var/lib/sigillr-migrate/registry.git`). It is
never the server's volume `sigillr-registry`, and the server never mounts it. It holds public
registry data only, so it needs no backup: losing it costs one full clone. Because it persists,
each upgrade fetches only the commits made since the last release.

Before every fetch the Job checks the copy: every object in it must match its id, the whole signed
chain must verify against the pins as they are now, and `.sigillr/format` must name the pinned
instance. Then it fetches, verifies and adds only what is new, fast-forward only.

**The pins.** ConfigMap `sigillr-sync` carries the clone address (`<public origin>/registry.git`),
the pinned instance, the in-cluster host to connect to (`sigillr.<namespace>.svc.cluster.local:443`,
while the certificate is still checked against the public name), the pinned signers
(`allowed_signers`) and, for a private CA, `ca.pem`. OpenTofu writes them from `public_origin`,
`registry_allowed_signers` and `sync_ca_pem`. The pinned signers are the registry signing key's
public line, `sigillr namespaces="git,sigillr-op" ssh-ed25519 …`: take it out of band, from the
registry's root `.sigillr/allowed_signers` (checked once) or from the signing key itself
(`ssh-keygen -y -f <key>`). The copy's own signer list is never trusted. When you rotate the
signing key, add the new line and keep the old one for as long as commits it signed are in the
copy, because every check re-verifies the whole chain with the current pins.

**What the Job does with the result:**

| Sync result | Job prints | Job exits | Rollout |
|---|---|---|---|
| ok (incremental, up to date, or full clone) | `index pre-build from copy at <head> (<n> new commits[, full clone])`, then `prepared at …` | 0 (1 if preparing fails) | proceeds |
| no instance answered | `warning: index pre-build skipped: no instance answered at <upstream> (<cause>)` | 0 | proceeds |
| the transfer stopped (slow, too large, too many objects) | `warning: index pre-build skipped: transfer from <upstream> stopped: <cause>; raise SIGILLR_SYNC_TIMEOUT / _MAX_BYTES / _MAX_OBJECTS if it recurs` | 0 | proceeds |
| another sync holds the copy | `warning: index pre-build skipped: the copy is in use by another sync` | 0 | proceeds |
| fetched data refused | `registry copy refused: <first bad commit or object>` | 1 | stops |
| the copy on the claim fails its check | `registry copy invalid: <reason>; see …` | 1 | stops |
| local I/O or configuration | `registry copy failed: <error>` | 1, or 78 | stops |

When the instance's name (`SIGILLR_SYNC_CONNECT_TO`) does not resolve, the Job looks it up again,
up to 5 tries 2 s apart (10 s at most), before it skips as "no instance answered"; any other
failure to reach the instance skips at once.

**The first deploy** skips: Service `sigillr` does not exist yet when the Job runs, so no instance
answers, and the Deployment builds the index itself. The next release's Job finds an empty copy and
makes a full clone within the limits; if it stops at a limit, it skips with a warning and the
rollout proceeds. A rollback reruns the old release's Job, which reads no `SIGILLR_SYNC_*` and skips;
the claim stays for the next forward release.

**Sizing the claim.** It must hold the copy plus one sync's quarantine (up to
`SIGILLR_SYNC_MAX_BYTES`): `migrate_copy_size`, default `2Gi`, a placeholder until the
`sync_clone_throughput` bench measures disk use per identity (loose objects cost a filesystem block
each). A full disk fails the Job (exit 1): grow the claim (`migrate_copy_size`, where the storage
class allows expansion).

### When the migrate job refuses its copy

The Job never repairs its copy. When the copy fails its check (`registry copy invalid`) or the
instance's history does not descend from it (`registry copy refused: … not a fast-forward`), the
Job fails, the rollout stops, and the volume is left as it was so you can look at it. Possible
causes: the volume was altered or corrupted; a signer line was removed from the pins while commits
it signed are still in the copy; the instance was restored from an older backup or its history was
rewritten; or the pinned instance changed.

1. Read the Job's log line: `kubectl -n <namespace> logs job/sigillr-migrate-<release>`.
2. Inspect the copy from a debug pod that mounts the claim and ConfigMap `sigillr-sync`:
   `sigillr registry verify --path /var/lib/sigillr-migrate/registry.git --signers /etc/sigillr-sync/allowed_signers`.
3. Fix the cause: restore the missing signer line, or confirm the instance restore. If the copy
   itself is at fault, discard it: `kubectl -n <namespace> delete pvc sigillr-migrate-copy`, then
   `tofu apply`. The claim is recreated empty and the next Job makes a full clone.

## Create the registry, once

A new instance needs its registry created once, before its first start. In production the
operator does this by hand; nothing in the deployment does it for you:

```sh
sigillr registry init \
  --path /var/lib/sigillr/registry \
  --signing-key /run/secrets/sigillr/registry-signing-key \
  --origin https://sigillr.example.org
```

Each flag defaults to its setting (`SIGILLR_REGISTRY_PATH`, `SIGILLR_REGISTRY_SIGNING_KEY_FILE`,
`SIGILLR_PUBLIC_ORIGIN`). It also needs the private database address
(`SIGILLR_PRIVATE_DATABASE_URL_FILE` or `SIGILLR_PRIVATE_DATABASE_URL`): it records the root as
the first verified head there, migrating the private store first, so it may run before the
migration Job. It prints the root commit, and refuses a folder that is not empty. With the
container image, run it with the registry and signing-key volumes the service uses, and the
private database address:

```sh
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/registry:/var/lib/sigillr" \
  -v "$PWD/secrets:/run/secrets/sigillr:ro" \
  --env-file sigillr.env \
  ghcr.io/startr-trade/sigillr:0.2.0 registry init
```

On Kubernetes, run it once in a pod that mounts the `sigillr-registry` claim, the signing key and
the private database address the way `deploy/k8s/dev/registry-init.yaml` does, before the first
`tofu apply` rolls out the Deployment.

### The recorded head

The private store is required at start. The server keeps there the last registry head it
verified, and starts only on a head that is that commit or a descendant of it, and of the index's
own commit. A start is refused, and the pod restarts until the cause is fixed, when:

- the private store is unreachable or not migrated (`cannot reach the private store: …`);
- the private store records no head (`no verified registry head is recorded`). For a new registry
  run `sigillr registry init`. For an existing registry with no record (a private store restored
  empty) run `sigillr registry adopt --head <head>`, with the service stopped, after checking the
  head against a mirror;
- the volume's head does not descend from the recorded one (`the registry head <h> does not
  descend from the last verified head <r>`): the volume was moved back or restored from an older
  backup. Follow [Backup and restore](backup-and-restore.md#restore-the-registry).

The upgrade to this release needs no adoption: no instance runs an earlier release. A
development volume from before it (kind, the quickstart) is recreated, or adopted once with
`registry adopt`. A running server goes on answering through an outage of the private store;
the record catches up afterwards.

Never create a registry on an empty volume in place of a restore. A new registry is a new
history, with a new root commit and no link to the old one: every published identity and key
would be gone, and every clone of the old registry would stop matching. When the registry volume
is lost, restore it from a clone ([Backup and restore](backup-and-restore.md)).

## Run the container image

From 0.2.0 each release is also a container image, `ghcr.io/startr-trade/sigillr:<version>` (and
`:<major>.<minor>`). There is no `latest` tag: a deployment names the release it runs. The image
holds only the `sigillr` binary and the one runtime library it needs, on a distroless base without
OpenSSL. It runs as uid 65532, needs no capabilities, and writes nothing to its root filesystem, so
it runs with a read-only root.

Every setting comes from the environment ([Configuration](configuration.md)).
`deploy/sigillr.env.example` lists them with safe samples. Secrets and certificates are files you
mount read-only; the registry repository lives in a directory owned by uid 65532
(`sudo chown 65532:65532 registry`):

```sh
docker run -d --name sigillr \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp \
  -v "$PWD/registry:/var/lib/sigillr" \
  -v "$PWD/secrets:/run/secrets/sigillr:ro" \
  -v "$PWD/tls:/run/secrets/sigillr-tls:ro" \
  -v "$PWD/login-tls:/run/secrets/sigillr-login-tls:ro" \
  --env-file sigillr.env \
  -p 8443:8443 \
  ghcr.io/startr-trade/sigillr:0.2.0
```

The image has no shell and no `curl`, so the probe is the binary: `sigillr healthcheck` exits 0
when the service answers ready on `/readyz`, and 1 otherwise. Use it as the health command
(`docker run --health-cmd "/sigillr healthcheck"`) or a Kubernetes `exec` probe.

### Check the image you run

The release notes list the image's digest. Pull by digest, and check the build provenance that
the release workflow attested:

```sh
docker pull ghcr.io/startr-trade/sigillr@sha256:<digest from the notes>
gh attestation verify oci://ghcr.io/startr-trade/sigillr:0.2.0 --repo startr-trade/sigillr
```

Each release also carries the image's CycloneDX SBOM (`sigillr-<version>-image.cdx.json`). Every
image is scanned before it is published, and the latest one is scanned again every week.

### Deploy to Kubernetes

<figure class="diagram">
{{#include diagrams/deployment.svg}}
<figcaption>One instance on Kubernetes: what it talks to and what runs before each release.</figcaption>
</figure>


`deploy/k8s` holds plain manifests: a namespace with the restricted Pod Security level, the
ConfigMap, the registry volume, a migration Job that runs before each new release starts (it
holds no key, does not mount the registry volume, and keeps its verified copy of the public
registry on its own claim `sigillr-migrate-copy`, with ConfigMap `sigillr-sync`), the Deployment (one replica: only one process writes the registry) and a Service on port 443. Both
host names, public and login, are served on that one port; your load balancer or TLS-passthrough
ingress forwards to it, since sigillr ends its own TLS.

`deploy/tofu/modules/sigillr` applies them with OpenTofu, and `deploy/tofu/envs/example` is an
environment to copy. It takes your public and login origins, the names of the Secrets you created
(their shape is `deploy/k8s/secrets.example.yaml`) and the release to deploy; it has no default
instance or domain. Its README lists what you provide: DNS, certificates, PostgreSQL and the audit
bucket. It does not create the registry: do that once by hand first (see above). To roll back, apply the previous release: `tofu apply -var image_tag=<previous>`.

### The secrets to create

Every secret is a key of a Kubernetes Secret, mounted as a file and named by a `_FILE` entry of
the ConfigMap; none is put in a container's environment. Create these before the first
`tofu apply` (their shape is `deploy/k8s/secrets.example.yaml`):

| Secret | Key | What it is | How to make it |
|---|---|---|---|
| `sigillr` | `SIGILLR_INDEX_DATABASE_URL` | the index database | `postgres://user:password@host:5432/db` from your PostgreSQL |
| `sigillr` | `SIGILLR_PRIVATE_DATABASE_URL` | the private store database | the same form |
| `sigillr` | `SIGILLR_CSRF_KEY` | the form token key | `openssl rand -base64 32` |
| `sigillr` | `SIGILLR_SEAL_KEY` | the local sealer's key (`SIGILLR_SEALER=local`, the default) | `openssl rand -base64 32` |
| `sigillr` | `registry-signing-key` | the registry signing key | `ssh-keygen -q -t ed25519 -N '' -C sigillr-registry -f registry-signing-key` |
| `sigillr-tls` | `tls.crt`, `tls.key`, `client-ca.crt` | the public host's certificate | cert-manager or your CA |
| `sigillr-login-tls` | `tls.crt`, `tls.key` | the login host's certificate | cert-manager or your CA |
| `sigillr-audit` | see [Auditing](auditing.md) | the audit bucket and its writer | your object store |

```sh
ssh-keygen -q -t ed25519 -N '' -C sigillr-registry -f registry-signing-key
kubectl -n sigillr create secret generic sigillr \
  --from-literal=SIGILLR_INDEX_DATABASE_URL='postgres://…' \
  --from-literal=SIGILLR_PRIVATE_DATABASE_URL='postgres://…' \
  --from-literal=SIGILLR_CSRF_KEY="$(openssl rand -base64 32)" \
  --from-literal=SIGILLR_SEAL_KEY="$(openssl rand -base64 32)" \
  --from-file=registry-signing-key=registry-signing-key
```

Keep the seal key apart from the private store's backups ([Configuration](configuration.md)).
The kind environment generates its own for each cluster.

### Protecting the database connection

The connection from Sigillr to PostgreSQL is not encrypted in this release (TLS to the database
comes in the next one). Until then, two things protect it: password authentication with
SCRAM-SHA-256, and a network policy that lets only Sigillr's own pods reach the database.

- Use SCRAM-SHA-256 on your PostgreSQL: `password_encryption = scram-sha-256` and the
  `scram-sha-256` method in `pg_hba.conf` for Sigillr's connections. The development PostgreSQL
  of the kind environment is set up this way.
- `deploy/k8s/networkpolicy.yaml` is a NetworkPolicy, `sigillr-postgres`. It selects the database
  pods and admits connections on port 5432 only from pods labelled
  `app.kubernetes.io/name: sigillr` with `app.kubernetes.io/component` set to `server`,
  `migrate` or `registry-init`: the server, the migration Job and the development registry-init
  Job. The OpenTofu module applies it with the development PostgreSQL. If your own PostgreSQL
  runs in the same namespace, set the module's `database_pod_labels` to the labels of its pods,
  and the module applies the policy to them.
- If your database is outside the namespace (another namespace, a managed database, or a host
  outside the cluster), this policy does not reach it. Restrict it by your own means, so that
  only Sigillr's pods can connect: for example the database's own firewall or allowed networks,
  or a NetworkPolicy in the database's namespace.
- An ingress controller or a metrics scraper never needs to talk to PostgreSQL. If yours does,
  it needs its own allowance in the policy.

A NetworkPolicy only takes effect where the cluster's network plugin enforces it. kind's default
plugin may not, so on kind the policy is applied but not necessarily enforced.

### Try it on kind

With docker, [kind](https://kind.sigs.k8s.io/), kubectl and OpenTofu installed, from a checkout:

```sh
make image      # docker build, tagged sigillr:dev
make kind-up    # a local cluster, reachable on 127.0.0.1:8443 only
make kind-test  # tofu apply of deploy/tofu/envs/kind, then scripts/kind-smoke.sh
make kind-down
```

The kind environment is the development switch (`dev_postgres = true`): it runs its own
PostgreSQL, and a registry-init Job (`deploy/k8s/dev/registry-init.yaml`) that runs
`sigillr registry init --if-absent` on the registry volume before the migration Job. On the first
apply it creates the registry; later it prints the existing root and changes nothing. It also
generates a local CA, server certificates for `sigillr.localhost` and `login.sigillr.localhost`, a
client certificate, the registry signing key, and a random form token key and seal key, all per
cluster. Browsers resolve
`*.localhost` to your machine, so `https://sigillr.localhost:8443` works once you trust the local
CA (`kubectl -n sigillr get secret sigillr-tls -o jsonpath='{.data.client-ca\.crt}' | base64 -d`).

### Testing with a local Sigstore

`make sigstore-test` proves that Sigstore accepts Sigillr as an OpenID Connect issuer, before any
public instance relies on it. It starts a throwaway kind cluster (`sigillr-sigstore`) with Sigstore's
own test stack: Fulcio, Rekor v2, a CT log, a timestamp authority and a TUF root, on Knative.
Fulcio is configured to trust the Sigillr from the kind environment above. The test then does the
following:

1. It registers a random identity with a new certificate.
2. It logs in through the authorisation code flow and gets an ID token.
3. It signs a file with `cosign`.
4. It checks that the certificate Fulcio issued names Sigillr's `iss` and the user_id. The
   signature must verify, and must fail for another issuer or a changed file.

Nothing leaves the machine: the cluster and the port-forwards listen on 127.0.0.1 only, and cosign
runs with its own home, so your own Sigstore settings are not touched.

You need docker, kubectl, OpenTofu, openssl, jq and curl, about 5 GiB of free memory, and port 8443
free, so run `make kind-down` first if the kind environment above is up. If another program
already listens on 127.0.0.1:8443 (or on the port-forwards' 5555, 3000, 3001 or 8081), run on
another loopback address instead: `SIGSTORE_HOST_IP=127.0.0.2 make sigstore-test`. kind and cosign themselves
are downloaded at pinned versions and checked against their sha256 (`scripts/sigstore/versions.env`).

```sh
make image           # the image under test
make sigstore-test   # starts the stack (make sigstore-up) if needed, then runs the test
make sigstore-down   # deletes the cluster
```

Each step prints one `OK:` or `FAIL:` line; the long output and the port-forward logs are in
`.sigstore/*.log`. A failed run leaves the cluster up so you can look at it (the test prints the
relevant log tails and the Fulcio and Sigillr pod logs). Rerunning `make sigstore-test` against a
running cluster takes a few minutes. The test runs nightly in CI (`.github/workflows/sigstore.yml`),
never on a pull request.

## What later releases add

This release serves the registry: mutual-TLS login and key registration, public verification,
revocation checks and the OpenID Connect provider all work. The milestones that follow are on the
[roadmap](roadmap.md). Each release's notes are under [Release notes](releases/README.md).

The settings an instance takes are listed in [Configuration](configuration.md).

## Publishing this guide

The guide is built with [mdBook](https://rust-lang.github.io/mdBook/) (`make docs`, or
`mdbook build docs/guide`) and published to GitHub Pages by `.github/workflows/docs.yml`. GitHub
Pages must be enabled once for the repository: Settings, Pages, Source "GitHub Actions". That
switch belongs to the repository owner.

The guide is served at `https://sigillr.startr.trade`, at the root of that host. For that reason
`site-url` in `docs/guide/book.toml` must stay `/`.
