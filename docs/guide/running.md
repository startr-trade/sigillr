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

The relational index is disposable and is rebuilt from the registry. A migration job runs
`sigillr index prepare` before a rollout. It verifies the registry, builds the next index schema
from its head and exits 0 printing `prepared at <commit>: <n> identities, <k> keys in <s> s`. It
never swaps, so a running service is not disturbed; the new version swaps the schema in when it
starts. Running it twice is safe.

```sh
SIGILLR_INDEX_DATABASE_URL=postgres://… sigillr index prepare --from /var/lib/sigillr/registry
sigillr index status    # live and next schema hashes, the commit, the lag behind the head
```

Both commands read `SIGILLR_INDEX_DATABASE_URL` and take the registry from `--from` or
`SIGILLR_REGISTRY_PATH`.

## Run the container image

From 0.2.0 each release is also a container image, `ghcr.io/startr-trade/sigillr:<version>` (and
`:<major>.<minor>`). There is no `latest` tag: a deployment names the release it runs. The image
holds only the `sigillr` binary on a distroless base, runs as uid 65532, needs no capabilities, and
writes nothing to its root filesystem, so it runs with a read-only root.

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

`deploy/k8s` holds plain manifests: a namespace with the restricted Pod Security level, the
ConfigMap, the registry volume, a migration Job that runs before each new release starts, the
Deployment (one replica: only one process writes the registry) and a Service on port 443. Both
host names, public and login, are served on that one port; your load balancer or TLS-passthrough
ingress forwards to it, since sigillr ends its own TLS.

`deploy/tofu/modules/sigillr` applies them with OpenTofu, and `deploy/tofu/envs/example` is an
environment to copy. It takes your public and login origins, the names of the Secrets you created
(their shape is `deploy/k8s/secrets.example.yaml`) and the release to deploy; it has no default
instance or domain. Its README lists what you provide: DNS, certificates, PostgreSQL and the audit
bucket. To roll back, apply the previous release: `tofu apply -var image_tag=<previous>`.

### Try it on kind

With docker, [kind](https://kind.sigs.k8s.io/), kubectl and OpenTofu installed, from a checkout:

```sh
make image      # docker build, tagged sigillr:dev
make kind-up    # a local cluster, reachable on 127.0.0.1:8443 only
make kind-test  # tofu apply of deploy/tofu/envs/kind, then scripts/kind-smoke.sh
make kind-down
```

The kind environment runs its own PostgreSQL and generates a local CA, server certificates for
`sigillr.localhost` and `login.sigillr.localhost`, and a client certificate. Browsers resolve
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

The current build is the workspace skeleton: it has the command-line entry point and nothing that
serves requests yet. Later releases add, in order, the registry repository and index, mutual-TLS
login and key registration, public verification, revocation checks (CRL and OCSP), and the OpenID
Connect provider. Each release's notes are under [Release notes](releases/README.md).

The settings an instance will take are listed in [Configuration](configuration.md).

## Publishing this guide

The guide is built with [mdBook](https://rust-lang.github.io/mdBook/) (`make docs`, or
`mdbook build docs/guide`) and published to GitHub Pages by `.github/workflows/docs.yml`. GitHub
Pages must be enabled once for the repository: Settings, Pages, Source "GitHub Actions". That
switch belongs to the repository owner.
