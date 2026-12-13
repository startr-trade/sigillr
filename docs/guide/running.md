# Running an instance

Sigillr is written in Rust. This page covers what the service does and how to run it.

## The public instance's shape

The public instance runs on arm64 nodes, and the image also runs on x86-64. One replica of the
server ends its own TLS and serves the public host and the login host on one port. It keeps the
registry on one volume with one writer, and uses a PostgreSQL of its own for the index and the
private store. OpenBao's Transit engine seals the second factor's secrets, and OpenBao unseals
itself through Oracle's key service (OCI KMS). Audit records go to an object store with object
lock, run in the namespace. The figure under "Deploy to Kubernetes" shows the parts.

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

**The first deploy** skips: Service `sigillr` does not exist when the Job first runs, so no instance
answers, and the Deployment builds the index itself. The next deploy's Job finds an empty copy and
makes a full clone within the limits; if it stops at a limit, it skips with a warning and the
rollout proceeds. A rollback reruns the old version's Job, which reads no `SIGILLR_SYNC_*` and skips;
the claim stays for the next forward version.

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

A registry made by `registry init` needs no adoption: it records its first head. A
development volume made before that (kind, the quickstart) is recreated, or adopted once with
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

Releases after 0.2.0 hold, under one tag, the image for `linux/amd64` and for `linux/arm64`: a pull takes the one for
the machine's own processor, so the same name runs on x86_64 and on ARM nodes.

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
(`docker run --health-cmd "/sigillr healthcheck"`) or a Kubernetes `exec` probe. With `--live` it
also exits 0 while a start is making progress; the section on the index build says how.

Before it does anything else, every command checks that the processor has the CPU features its TLS
library (graviola) needs: `aes`, `neon`, `pmull` and `sha2` on arm64, and `adx`, `aes`, `avx`,
`avx2`, `bmi1` and `pclmulqdq` on x86_64. On a processor that lacks any of them it exits 69 with a
message naming the missing features, rather than crashing at its first TLS handshake. On
Kubernetes, a pod in `CrashLoopBackOff` with that message in its log needs other nodes: choose them
with a node selector.

### Describing the operator

An instance links to its operator's own pages and publishes two things about itself, all from
[settings](configuration.md#the-operators-pages-and-contacts):

- **The footer and the sign-up page.** Every page links to `/keeps`, and shows the operator's name,
  privacy page, terms page and a Report abuse link for each of those that is set. Nothing is shown
  for a setting that is unset.
- **`/.well-known/security.txt`**, on both hosts, in the RFC 9116 form with `Contact`, `Expires`,
  `Preferred-Languages` and `Canonical`. It is answered only when
  `SIGILLR_OPERATOR_SECURITY_CONTACT` is set; otherwise the path is 404. `Expires` is the time of the
  request plus `SIGILLR_SECURITY_TXT_VALIDITY`, so the file does not lapse while the service runs.
- **`/keeps`**, "What this instance keeps", on both hosts: what is public and permanent, what is
  private and deleted when an identity is irrevocably disabled, what is never held, what is kept and
  for how long (the audit, report, appeal, allowance and ended-authorisation periods as this
  instance's settings hold them), client addresses, and cookies (none are set). It states facts of
  the software and is not legal text. Ordinary service logs are the operator's matter, which the
  operator covers in their own privacy policy.

### The registry packs itself

The service packs the registry repository in-process: the image has no `git`, and needs none. A
packing pass runs at start, every `SIGILLR_REGISTRY_GC_EVERY` commits (default 1000), and every 10
minutes as the scheduler job `registry-pack` (`sigillr jobs run registry-pack` runs one now). A
pass writes the loose objects into packs of at most 25 000 objects and makes them durable. Loose
copies are removed only after `SIGILLR_REGISTRY_PACK_GRACE` (default `24h`), a few hundred at a
time, so a commit waits for at most one small batch. Small packs are merged: packs older than a
week geometrically, and the young ones once there are more than eight. A pack a merge replaced
moves to `sigillr-superseded/` inside the repository and is still served for the grace, then
deleted. Nothing in the history, the refs or the objects changes. A pack sync that fails stops
registry writes until a restart, as a failed commit sync does.

What a copy downloads changes with this. A fresh clone fetches a few packs and their indexes, not
one request per object. A mirror less than the grace behind still fetches loose objects. One that
is further behind fetches the packs that hold what it lacks.

The metrics `sigillr_registry_loose_objects`, `sigillr_registry_packs`,
`sigillr_registry_disk_bytes` and `sigillr_registry_pack_last_success_timestamp_seconds` show the
packing, and the alert `RegistryPackStale` fires when no pass has succeeded for two hours.

Packs store similar objects as git deltas (chains of at most 50), without the filesystem block each
loose file takes. These figures are estimates for whole objects, so an upper bound until the packed
size is measured on a cluster:

| Identities | Loose | Packed |
|---|---|---|
| 901 | 16 323 files, 70 MiB (measured, cluster, 2026-11-30) | about 12 MB |
| 10 000 | about 0.18 M files, 0.8 GiB | about 0.14 GB |
| 100 000 | about 1.9 M files, 9 GiB | about 1.7 GB |
| 1 000 000 | about 21 M files, 100 GiB | about 22 GB |

### Check the image you run

The release notes list the image's digest: the digest of the image index, which names the
`linux/amd64` and the `linux/arm64` image. Pull by digest, and check the build provenance that the
release workflow attested for the index and for each platform's image:

```sh
docker pull ghcr.io/startr-trade/sigillr@sha256:<digest from the notes>
gh attestation verify oci://ghcr.io/startr-trade/sigillr:0.2.0 --repo startr-trade/sigillr
```

`gh attestation verify` takes the tag, as above, or either platform's digest
(`oci://ghcr.io/startr-trade/sigillr@sha256:<digest>`, as `docker buildx imagetools inspect` lists
them).

Each release also carries a CycloneDX SBOM of each platform's image
(`sigillr-<version>-image-linux-amd64.cdx.json` and `sigillr-<version>-image-linux-arm64.cdx.json`).
Every platform's image is scanned before it is published, and the latest release's are scanned
again every week.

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

The image runs on any node, x86_64 or arm64. To keep Sigillr's pods on some nodes, set the module's
`node_selector` (for example `{ "kubernetes.io/arch" = "arm64" }`), which places the server, its
Jobs and, with `openbao`, OpenBao; with the plain manifests, add a `nodeSelector` to the Deployment
and the Jobs. With `openbao`, set `openbao_platform` to the platform of the nodes `node_selector`
picks: it chooses which build of OpenBao's key-service plugin is pinned.

The module writes `SIGILLR_OPERATOR_NAME` from `operator_name`, and any other plain setting from
`extra_settings`, a map of setting names to values. At plan it refuses a name without the
`SIGILLR_` prefix, a secret (which belongs in Secret `sigillr`), and a name it writes itself.

### What the cluster must provide

| What | Needed for | Where it goes |
|---|---|---|
| Two PostgreSQL databases (index and private store) | everything | Secret `sigillr` (`SIGILLR_INDEX_DATABASE_URL`, `SIGILLR_PRIVATE_DATABASE_URL`) |
| One ReadWriteOnce volume for the registry | everything | `deploy/k8s/pvc.yaml` (claim `sigillr-registry`) |
| The two TLS certificates, public and login | everything | Secrets `sigillr-tls` and `sigillr-login-tls` |
| A TCP load balancer or TLS passthrough to port 443 | login with a certificate | the Service `sigillr` |
| A Transit engine (OpenBao or Vault) | two-factor, recovery codes, passkeys | Secret `sigillr-transit`, module input `transit_addr` (or `openbao = true`) |
| An object store bucket | the audit log | Secret `sigillr-audit` |
| An OTLP collector | metrics | `OTEL_EXPORTER_OTLP_ENDPOINT` in ConfigMap `sigillr` |

Every pod the repository ships sets `enableServiceLinks: false`, so a Service named `sigillr`
injects no `SIGILLR_*` variables into it. If your own manifests leave service links on, the
server warns about each such variable at start and reads none of them as a setting.

### Checking the cluster

Three rows of the table above depend on a provider's service behaving as Sigillr needs. Check
each before going live; `scripts/measure-cluster.sh check` runs the checks it can (see
[Sizing and capacity](sizing.md) for the rest of the script). Its lines are C-1 to C-6.

**The load balancer passes mutual TLS through (C-1).** The service ends its own TLS and asks for
the client certificate on the certificate host, so the balancer must forward TCP, not end TLS.
It must also keep the client's address: the rate limiter keys on the peer address, and with the
node's address instead every client shares one limit. On Oracle's OKE that is a network load
balancer with `externalTrafficPolicy: Local` (required: with `Cluster` the client's address is
lost):

```yaml
apiVersion: v1
kind: Service
metadata:
  name: sigillr-public
  namespace: sigillr
  annotations:
    oci.oraclecloud.com/load-balancer-type: "nlb"
    oci-network-load-balancer.oraclecloud.com/security-list-management-mode: "None"
spec:
  type: LoadBalancer
  externalTrafficPolicy: Local
  selector:
    app.kubernetes.io/name: sigillr
    app.kubernetes.io/component: server
  ports:
    - { name: https, port: 443, targetPort: 8443, protocol: TCP }
```

The balancer is yours, as `deploy/k8s/service.yaml` says; the repository does not ship it. The
check: through the balancer's address, a `curl --cert` sign-in on the certificate host succeeds
(`measure-cluster.sh check --through <address>`), and the address the service logs for it at
debug level is your client's, not a node's.

**Which database TLS mode the network allows (C-2).** `database_tls = "off"` is acceptable only
for a database in the same namespace, when the cluster enforces NetworkPolicy and
`database_pod_labels` is set. The check applies a deny-all NetworkPolicy to a throwaway pod and
reports whether traffic to it stopped. If NetworkPolicy is not enforced (a network plugin
without policy support), use `database_tls = "verify-full"` with the database's CA in
`database_ca_configmap`, even on the same node.

**The object store accepts compliance-mode object lock (C-3).** The audit sink writes each object
with `x-amz-object-lock-mode: COMPLIANCE`, `x-amz-object-lock-retain-until-date`,
`x-amz-checksum-sha256` and `If-None-Match: *`, and confirms the lock with GetObjectRetention
before it deletes its spool segment. The store must accept all of them. With the writer's
credentials in `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_REGION`, and the bucket's URL
in `BUCKET`:

```sh
KEY=sigillr-check/$(date -u +%Y%m%dT%H%M%SZ)
UNTIL=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)
SUM=$(printf check | openssl dgst -sha256 -binary | base64)
put() {
  printf check | curl -s -o /dev/null -w '%{http_code}\n' -X PUT --data-binary @- \
    --aws-sigv4 "aws:amz:$AWS_REGION:s3" --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
    -H 'x-amz-object-lock-mode: COMPLIANCE' -H "x-amz-object-lock-retain-until-date: $UNTIL" \
    -H "x-amz-checksum-sha256: $SUM" -H 'If-None-Match: *' "$BUCKET/$KEY"
}
put    # 200: stored and locked
put    # 412: refused, never replaced
curl -s --aws-sigv4 "aws:amz:$AWS_REGION:s3" --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
  "$BUCKET/$KEY?retention"   # names COMPLIANCE and the date
```

`measure-cluster.sh check --audit-bucket <url>` runs the same three requests. The object stays
locked for a day. Oracle's Object Storage S3 compatibility API does not list object lock or
GetObjectRetention among its operations, so the audit sink cannot use it directly.

**Room on the node and in the namespace (C-4 to C-6).** The node is `arm64` or `amd64`, as the
image you run; its unreserved requests cover what the running workloads of the
[sizing table](sizing.md#sizing) request (1050m CPU and 576Mi for the service, PostgreSQL and
OpenBao, plus otel-lgtm's if you run it; the migrate Job's 100m and 128Mi run before the
service starts); and no LimitRange in the namespace sets a CPU limit, which would bring back the
throttling the sizing avoids.

### The Transit engine

Only a key service may seal a TOTP secret or a passkey, so two-factor, recovery codes and
passkeys need an OpenBao or Vault Transit engine reachable over `https` from the pod. Without
one, certificate login and every lookup work, those pages answer "not available on this
instance", and the server's start says so: `two-factor, recovery codes and passkeys are
unavailable: no Transit engine (set SIGILLR_TRANSIT_ADDR)`. With one, it logs `two-factor
available` with the engine's host.

The engine needs:

- a Transit mount (`SIGILLR_TRANSIT_MOUNT`, default `transit`) and a key
  (`SIGILLR_TRANSIT_TOTP_KEY`, default `sigillr-totp`) created with `derived=true` and type
  `aes256-gcm96`: the server sends a context, which only a derived key accepts;
- a token whose policy allows only `update` on the key's encrypt and decrypt paths, kept fresh in
  Secret `sigillr-transit` (key `token`): a periodic token renewed by your platform, or an agent
  that writes the Secret. The kubelet updates the mounted file (within about a minute) and the
  server re-reads it when it changes;
- its CA certificate in ConfigMap `sigillr-transit-ca` (key `ca.crt`), unless the engine's
  certificate chains to a public CA.

The key must outlive the instance's private store: losing it makes every sealed TOTP secret and
passkey unreadable.

```sh
bao secrets enable transit
bao write -f transit/keys/sigillr-totp derived=true type=aes256-gcm96
cat > sigillr-transit.hcl <<'HCL'
path "transit/encrypt/sigillr-totp" {
  capabilities = ["update"]
}
path "transit/decrypt/sigillr-totp" {
  capabilities = ["update"]
}
HCL
bao policy write sigillr-transit sigillr-transit.hcl
bao token create -policy=sigillr-transit -orphan -period=768h -field=token > token
kubectl -n sigillr create secret generic sigillr-transit --from-file=token
kubectl -n sigillr create configmap sigillr-transit-ca --from-file=ca.crt
```

Then give the module the engine: `transit_addr = "https://openbao.example.org:8200"`, and
`transit_ca_configmap = "sigillr-transit-ca"` when it has its own CA (`transit_secret_name`
names the token's Secret if it is not `sigillr-transit`). The module writes
`SIGILLR_TRANSIT_ADDR`, `SIGILLR_TRANSIT_TOKEN_FILE` and `SIGILLR_TRANSIT_CA_FILE` into ConfigMap
`sigillr`. Without `transit_addr` the plan warns that two-factor will be unavailable, applies
anyway, and outputs `two_factor_available = false`.

### OpenBao in the cluster

The module can run the engine itself, as the public instance does: `openbao = true` applies
`deploy/k8s/openbao` (OpenBao 2.7.3, MPL-2.0, pinned by digest) in the namespace: one server on
raft storage on a block volume (`openbao_storage_class`, `openbao_storage_size`, default `50Gi`),
a TLS listener on 8200 (Secret `openbao_tls`, default `openbao-tls`, for
`openbao.<namespace>.svc`), and a NetworkPolicy that admits only Sigillr's server. With
`transit_addr` empty, Sigillr uses it.

It unseals itself through Oracle's key service (OCI KMS): the seal `ocikms` comes from the
kms-oci v0.1.1 plugin of openbao-plugins (MPL-2.0), which OpenBao fetches at each start from its
OCI artifact, pinned by digest, and checks against the binary's SHA-256 for
`openbao_platform` (`linux/arm64` by default, or `linux/amd64`). The pod needs egress to
`ghcr.io`. Give the key's OCID and the vault's endpoints (`openbao_oci_kms_key_id`,
`openbao_oci_kms_crypto_endpoint`, `openbao_oci_kms_management_endpoint`); it authenticates as
the node (instance principal), so the nodes' dynamic group needs a policy that lets it use that
key. No API key is kept in the cluster.

Once, after the first apply, initialise it and make the mount, the key, the policy and Sigillr's
token (the policy is in the pod at `/etc/openbao/sigillr-transit.hcl`):

```sh
kubectl -n sigillr exec -it openbao-0 -- sh
export BAO_ADDR=https://127.0.0.1:8200 BAO_SKIP_VERIFY=true
bao operator init          # keep the recovery keys and the root token offline
export BAO_TOKEN=<the root token>
bao secrets enable transit
bao write -f transit/keys/sigillr-totp derived=true type=aes256-gcm96
bao policy write sigillr-transit /etc/openbao/sigillr-transit.hcl
bao token create -policy=sigillr-transit -orphan -period=768h -field=token
```

Put that token in Secret `sigillr-transit` and renew it before its period ends
(`bao token renew`). A restart unseals by itself; check with `bao status` (`Seal Type ocikms`,
`Sealed false`).

### Applying the manifests by hand

The module writes rows of ConfigMap `sigillr` from its inputs: the two origins
(`SIGILLR_PUBLIC_ORIGIN` and `SIGILLR_CERT_ORIGIN`, `https://host[:port]`), the Transit rows, the
operator's name and the extra settings.
Applying `deploy/k8s` without it, add those rows yourself (the ConfigMap's comments name them).
Without the public origin the development registry-init Job starts and exits naming the setting.

### The index build at start

A start whose index database already holds the running version's index applies only the commits since
the index's commit, in milliseconds. A full build runs at start only with a new or emptied index
database, or a release whose index migrations changed and whose migration Job could not
pre-build. It reads the registry on up to four threads while it writes to the database. Its budget
is 0.6 ms for each identity: about 1 minute at 100,000 identities and 10 minutes at 1,000,000
identities. The [sizing page](sizing.md) has the measurement row (F-10) that records it.

A build that makes progress is never killed, however long it takes. While it runs, `sigillr serve`
writes its phase and count to a file in the temporary directory every 5 seconds, and
`sigillr healthcheck --live` exits 0 while the service is ready or that count moved in the last 120
seconds (`--stall-secs` changes the window). The Deployment's startup and liveness probes run the
live check and its readiness probe the ready check, so the pod takes no traffic until the index is
ready, and a build that stops moving is restarted within about 150 seconds. The OpenTofu module
waits for the migration Job for `migrate_timeout`, 60 minutes by default.

The migration Job reads its copy of the registry through a sync, which is refused above
`SIGILLR_SYNC_MAX_BYTES` (512 MiB) and above 5,000,000 objects. A registry larger than that is
built at start instead.

### The secrets to create

Every secret is a key of a Kubernetes Secret, mounted as a file and named by a `_FILE` entry of
the ConfigMap; none is put in a container's environment. Create these before the first
`tofu apply` (their shape is `deploy/k8s/secrets.example.yaml`), except the three the OpenTofu
module can make for you if you switch it on (the "Made by" column; [below](#let-the-module-make-the-secrets)):

| Secret | Key | What it is | Made by | How to make it |
|---|---|---|---|---|
| `sigillr` | `SIGILLR_INDEX_DATABASE_URL` | the index database | you, always | `postgres://user:password@host:5432/db` from your PostgreSQL |
| `sigillr` | `SIGILLR_PRIVATE_DATABASE_URL` | the private store database | you, always | the same form |
| `sigillr` | `SIGILLR_CSRF_KEY` | the form token key | you, or the module with `generate_secrets` | `openssl rand -base64 32` |
| `sigillr` | `SIGILLR_SEAL_KEY` | the local sealer's key (`SIGILLR_SEALER=local`, the default) | you, or the module with `generate_seal_key` and encrypted state | `openssl rand -base64 32` |
| `sigillr` | `registry-signing-key` | the registry signing key | you, or the module with `generate_registry_signing_key` and encrypted state | `ssh-keygen -q -t ed25519 -N '' -C sigillr-registry -f registry-signing-key` |
| `sigillr-tls` | `tls.crt`, `tls.key`, `client-ca.crt` | the public host's certificate | you, always | cert-manager or your CA |
| `sigillr-login-tls` | `tls.crt`, `tls.key` | the login host's certificate | you, always | cert-manager or your CA |
| `sigillr-audit` | see [Auditing](auditing.md) | the audit bucket and its writer | you, always | your object store |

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

### Let the module make the secrets

The module never makes TLS certificates, the audit store's credentials or the database addresses:
those are yours. It can make the three keys that are only random values or a key pair, each behind
its own switch, all off by default:

- `generate_secrets` makes the form token key (`SIGILLR_CSRF_KEY`, 32 random bytes).
- `generate_seal_key` makes the sealing key (`SIGILLR_SEAL_KEY`, 32 random bytes).
- `generate_registry_signing_key` makes the registry signing key (Ed25519, OpenSSH format) and pins
  its public line for the migration Job, ahead of any lines in `registry_allowed_signers`.

The module puts what it makes in a second Secret, `sigillr-generated` (`generated_secret_name`),
and the Deployment reads those keys from it. Your Secret `sigillr` then holds only what you
supply, so a value you bring never enters the OpenTofu state, and a key is never in both.

**What it means for the state.** A generated value is written to the OpenTofu state (the
Secret's `data` is in it too). With `generate_seal_key`, whoever can read the state could unseal
every stored OIDC signing key and TOTP secret; with `generate_registry_signing_key`, they could
sign registry commits that verifiers accept. So the module makes those two only when you state,
with `state_encryption_configured = true`, that the state is encrypted, and otherwise stops at
`tofu plan` with a message saying why. It cannot check your statement (it cannot read the root
module's `encryption` block): the example environment ties it to a real block. Create the key
yourself and leave the switch off if you cannot encrypt the state.

#### Encrypt the state

OpenTofu encrypts its state and its plan files with the `encryption` block of the root module.
`deploy/tofu/envs/example/main.tf` carries one, commented out and ready to use: uncomment it,
export `TF_VAR_state_passphrase` (at least 16 characters, kept out of the repository), and set
`state_encryption_configured = true`.

```hcl
terraform {
  encryption {
    key_provider "pbkdf2" "state" {
      passphrase = var.state_passphrase
    }
    method "aes_gcm" "state" {
      keys = key_provider.pbkdf2.state
    }
    state {
      method   = method.aes_gcm.state
      enforced = true
    }
    plan {
      method   = method.aes_gcm.state
      enforced = true
    }
  }
}
```

`enforced = true` makes OpenTofu refuse a plain state or plan. Plan files are encrypted only
when the block has a `plan` part, so keep both. A passphrase is only as strong as where you keep
it; a KMS key provider is the stronger choice. Never send the state or a plan to a shared place
without encryption.

#### First apply with a generated signing key

The registry must exist before the Deployment starts, and creating it needs the signing key. So
the first apply has three steps:

1. `tofu apply -target=module.sigillr.kubernetes_manifest.generated_secret` makes the keys.
2. Read the signing key from the cluster and create the registry as in
   [Create the registry, once](#create-the-registry-once):
   `kubectl -n sigillr get secret sigillr-generated -o jsonpath='{.data.registry-signing-key}' | base64 -d > registry-signing-key`.
   Delete that file when the registry exists.
3. Run the full `tofu apply`. The module's output `registry_allowed_signers` prints the pinned
   line (public); take it out of band as the pin verifiers use.

#### Rotating a generated secret

| Secret key | Rotation |
|---|---|
| `SIGILLR_INDEX_DATABASE_URL`, `SIGILLR_PRIVATE_DATABASE_URL` | yours: change the Secret, then `kubectl rollout restart deploy/sigillr` |
| `SIGILLR_CSRF_KEY` | `tofu apply -replace='module.sigillr.random_bytes.csrf_key[0]'`, then `kubectl rollout restart deploy/sigillr` (the service reads the file at start). Form pages open at that moment must be reloaded |
| `SIGILLR_SEAL_KEY` | **Cannot be rotated.** A new key cannot open what the old one sealed (the stored OIDC signing keys and any sealed TOTP secret), and there is no re-seal command. The module refuses a plan that would replace it. Keep the old key, and if a replacement was applied by mistake, restore the old value into the Secret |
| `registry-signing-key` | `tofu apply -replace='module.sigillr.tls_private_key.registry_signing[0]'`, then add the old public line to `registry_allowed_signers` and keep it for as long as commits it signed are in the registry, as [The migration Job's copy](#the-migration-jobs-copy) says for any rotation. The module wires no extra-signers file for the service |
| TLS certificates, `sigillr-audit` credentials | theirs: cert-manager or your CA; your object store |

**Publish the instance document before a key changes.** Clients pin the TLS keys and mirrors pin
the registry signing key, and they take both from the
[instance document](instance-document.md). Before you renew a TLS certificate or rotate the
signing key, set `SIGILLR_TLS_NEXT_CERT_FILE` (and `SIGILLR_CERT_ORIGIN_TLS_NEXT_CERT_FILE`) to the
new certificate, run `sigillr instance` with the instance's configuration, check the pins it
prints, and publish its output through your second channel. Change the key only once clients
have had time to pin the next one.

**Back up the keys.** If you lose the state, the keys still exist in Secret `sigillr-generated`:
recover them with `kubectl`, not from the state. Back up the sealing key and the signing key from
that Secret, apart from the database backups.

### Protecting the database connection

The connection from Sigillr to PostgreSQL is not encrypted by default (`SIGILLR_INDEX_DATABASE_TLS` and
`SIGILLR_PRIVATE_DATABASE_TLS` default to `off`; [TLS to PostgreSQL](configuration.md#tls-to-postgresql)
turns on verified TLS). With it off, two things protect it: password authentication with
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

### The audit store in the namespace

The audit sink needs an S3-compatible bucket with object lock in compliance mode
([Auditing](auditing.md)). If your cloud's object store does not offer object lock, the OpenTofu
module can run one in Sigillr's namespace: set `audit_store = true`.

**What it is.** [versitygw](https://github.com/versity/versitygw) (Apache-2.0), pinned by digest
to the version Sigillr's audit tests use, on its own block volume (claim `sigillr-audit-store`,
`audit_store_volume_size`, default 50Gi; `audit_store_storage_class`), with a ClusterIP Service on
port 7070 (S3) and 7080 (its admin API), and a NetworkPolicy. The manifests are in
`deploy/k8s/audit-store/`. The store and its set-up Job run on the nodes `node_selector` picks
for the server. Before the server starts, at every release, the module runs the set-up
Job `sigillr-audit-store-init-<release>`. It creates the writer and the audit role in the store
(or sets their secrets, when they exist), then runs `sigillr audit init-bucket`, which creates the
bucket with object lock (or finds it), sets a compliance-mode default retention at least as long
as `SIGILLR_AUDIT_RETENTION` (it never shortens one), checks versioning, and puts the bucket policy
that gives the writer and the audit role their rights. It prints one line per step:

```text
bucket sigillr-audit: created
object lock: enabled
default retention: COMPLIANCE 2557 days (set)
versioning: enabled
policy: writer sigillr-writer, auditor sigillr-auditor
```

On a rerun the first line says `exists` and the retention line `(kept, <n> days)`. It
exits 78 when a setting is missing or refused (naming it, never its value), and 1 when the store
refuses a step or the bucket exists without object lock (make a new bucket then: object lock
cannot be turned on later). It never deletes or weakens anything, so it is safe to run again.
With the store on, the module also sets `SIGILLR_AUDIT_BATCH_MAX_AGE` to `60s`, so the store holds
fewer, larger objects.

**Set it up.** Create two Secrets before the apply:

```sh
kubectl -n sigillr create secret generic sigillr-audit-store \
  --from-literal=root-access-key-id=sigillr-root \
  --from-literal=root-secret-access-key="$(openssl rand -hex 32)" \
  --from-literal=auditor-access-key-id=sigillr-auditor \
  --from-literal=auditor-secret-access-key="$(openssl rand -hex 32)"
kubectl -n sigillr create secret generic sigillr-audit \
  --from-literal=SIGILLR_AUDIT_S3_ENDPOINT=http://sigillr-audit-store.sigillr.svc.cluster.local:7070 \
  --from-literal=SIGILLR_AUDIT_S3_BUCKET=sigillr-audit \
  --from-literal=SIGILLR_AUDIT_S3_REGION=us-east-1 \
  --from-literal=SIGILLR_AUDIT_S3_ACCESS_KEY_ID=sigillr-writer \
  --from-literal=SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY_FILE=/run/secrets/sigillr-audit/secret-access-key \
  --from-literal=secret-access-key="$(openssl rand -hex 32)"
```

The endpoint is the module's output `audit_store_endpoint`. The root credential in
`sigillr-audit-store` is yours: only the store and the set-up Job read it, and the server never
mounts that Secret. Keep a copy of the audit role's credential for the people who audit.

To change the writer's or the audit role's secret, change the Secret and apply: the set-up Job
sets the new secret in the store; then restart the server for the writer
(`kubectl -n sigillr rollout restart deploy/sigillr`). To change the root secret, change the
Secret and restart the store (`kubectl -n sigillr rollout restart deploy/sigillr-audit-store`):
the store reads its root credential only at start, and keeps its users and the bucket.

**What it protects against.** The service, or anyone holding the writer credential (for example
a compromised server pod), cannot read, overwrite or delete a stored event, or shorten its
retention: the writer may only put new objects, extend their lock and read their lock. The audit
role can read and list, and change nothing. Even the store's root credential cannot delete a
locked event or shorten its lock through the S3 API.

**What it does not protect against.** The store is as safe as the cluster's disks and
administrators. The locks are attributes of files on the store's volume, so:

- anyone who can run a pod that mounts the claim, exec into the store's pod, or reach the node or
  the block volume, can delete events directly;
- deleting the claim or the namespace deletes the volume, and every event with it, unless the
  bound PersistentVolume's reclaim policy is `Retain`. Set it once the claim is bound:
  `kubectl patch pv <name> -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}'`
  (`kubectl -n sigillr get pvc sigillr-audit-store` shows the name). The module itself refuses
  a plan that would delete the claim (turning `audit_store` off, or destroying the environment);
- the root credential can remove the bucket policy (uploads then stop, which `/readyz` and the
  backlog alert show) or the default retention (locks already set stay, and the sink sends its
  own lock with every upload);
- losing the volume without a backup loses the events. The hash chain (`sigillr audit verify`)
  detects a gap or an altered event between two stored ones, not the loss of the whole store.

**Backups.** Back the volume up outside the cluster. On Oracle Cloud, assign a block volume backup
policy to the volume behind the claim (its OCID is the PersistentVolume's `volumeHandle`), from the
cluster's own Terraform or the console. These backups are scheduled and incremental, and copy the
file system block by block, locks included. They are not write-once: whoever administers the
tenancy can delete them. A restored volume holds the events up to the backup's time; the sink then
uploads what its spool still holds, and starts a new chain only if its spool was lost too. CSI
volume snapshots also work where the cluster has the snapshot controller.

**Checking it.**

- Verify the stored events with the audit role, by the verify Job (not applied by the module):

  ```sh
  kubectl -n sigillr exec deploy/sigillr -- /sigillr audit status   # the instance id
  sed -e "s/IMAGE_TAG/<release>/" -e "s/AUDIT_INSTANCE/<instance>/" \
    deploy/k8s/audit-store/verify-job.yaml | kubectl -n sigillr apply -f -
  kubectl -n sigillr logs job/sigillr-audit-verify   # verified <n> events up to seq <s>
  ```

  Delete the Job before running it again.
- Watch the volume's inodes as well as its bytes: `kubectl -n sigillr exec deploy/sigillr-audit-store
  -- df -i /vgw` (and `df -h /vgw`). The store keeps one file per object, so the volume's file
  slots bound it before its bytes do. A full volume shows as the sink's backlog alert: uploads
  fail, the spool grows, and audited actions are refused when the spool limit is reached.
- The NetworkPolicy `sigillr-audit-store` admits the S3 port only from the server's pods and the
  set-up and verify Jobs, and the admin port only from the set-up Job. It takes effect only where
  the cluster's network plugin enforces NetworkPolicy (see "What the cluster must provide"); where
  it does not, the store still refuses any request that is not signed, except `/health`.

**Sizing.** The store requests 50m CPU and 64Mi memory, with a 256Mi memory limit and no CPU
limit (`audit_store_resources`); it uses about 11 MiB when idle. The set-up Job runs for seconds at
each release. With batches closing after 60 s, the worst case is 1,440 objects a day: about 6.3
years of objects on 50Gi of ext4, so the public instance uses 200Gi to hold its seven years
([Sizing](sizing.md)).

To remove the store on purpose, first take the claim out of OpenTofu's state
(`tofu state rm 'module.sigillr.kubernetes_manifest.audit_store_pvc[0]'`), then turn `audit_store`
off; the claim and its volume stay until you delete them yourself.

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

To sign by hand with your own certificate while the stack is up, run `make sigstore-sign`. It
opens the sign-in in your browser, signs the file, verifies the signature and resolves the
signing certificate through `POST /v1/sigstore/resolve`, with one `OK:` line for each step. The
certificate must be registered on `https://login.sigillr.localhost:8443`, a registry of its own,
apart from the quickstart's. The browser is the first of Chromium, Chrome, Edge and Firefox found,
unless `SIGSTORE_BROWSER` names another; the sign-in returns to cosign on port 18999, unless
`SIGSTORE_CALLBACK_PORT` names another. The bundle is written beside the file.

```sh
make sigstore-sign FILE=artifact.txt SIGSTORE_BROWSER=chromium
```

Each step prints one `OK:` or `FAIL:` line; the long output and the port-forward logs are in
`.sigstore/*.log`. A failed run leaves the cluster up so you can look at it (the test prints the
relevant log tails and the Fulcio and Sigillr pod logs). Rerunning `make sigstore-test` against a
running cluster takes a few minutes. The test runs nightly in CI (`.github/workflows/sigstore.yml`),
never on a pull request.

The [roadmap](roadmap.md) lists the plans, and [Release notes](releases/README.md) holds each release's notes.

The settings an instance takes are listed in [Configuration](configuration.md).

## Publishing this guide

The guide is built with [mdBook](https://rust-lang.github.io/mdBook/) (`make docs`, or
`mdbook build docs/guide`) and published to GitHub Pages by `.github/workflows/docs.yml`. GitHub
Pages must be enabled once for the repository: Settings, Pages, Source "GitHub Actions". That
switch belongs to the repository owner.

The guide is served at `https://sigillr.startr.trade`, at the root of that host. For that reason
`site-url` in `docs/guide/book.toml` must stay `/`.
