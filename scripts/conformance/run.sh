#!/bin/sh
# The OpenID Foundation conformance gate (FEAT-019, ADR-0003 Compliance): runs the Basic OP and
# Config OP plans against a throwaway local instance, in containers, once per release.
#
# Usage: scripts/conformance/run.sh <release tag, e.g. v0.2.0>
#
# It is a release gate, not part of `make ci`: run it once per release, after shipped code has
# stopped changing. Run it under the machine's lock, as one job that both builds and runs
# containers:  heavy excl scripts/conformance/run.sh v0.2.0
#
# What it does:
#   1. builds `sigillr` (release) and a throwaway image of it;
#   2. starts, on a private Docker network: PostgreSQL, the instance (public host sigillr.test,
#      certificate host login.sigillr.test, the committed test PKI), and the OpenID Foundation
#      suite (its MongoDB, server and HTTPS front) at the pinned ref $SUITE_REF;
#   3. registers the two conformance clients (self_signed_tls_client_auth, keyed by the test
#      certificates s3 and s4) through the operator clients file, and the person who logs in
#      (test certificate s1) by the JSON sign-up with the permanence notice acknowledged;
#   4. runs each plan in scripts/conformance/plans/ with the suite's run-test-plan.py;
#   5. writes the suite's result to target/conformance/<tag>/ and appends a "Conformance" line
#      to the release record docs/guide/releases/<tag>.md (when it exists);
#   6. removes every container, network, volume and image it made, whatever the outcome.
#
# Exit status: 0 when every plan passes; 1 when one fails; 2 on a usage or set-up error.
# Every key used here is a committed test-only key (*.test-key.pem); nothing is published.
set -eu

TAG=${1:-}
if [ -z "$TAG" ]; then
  echo "usage: $0 <release tag>" >&2
  exit 2
fi

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE=$ROOT/scripts/conformance
PKI=$ROOT/crates/sigillr/tests/all/fixtures/pki
OUT=$ROOT/target/conformance/$TAG
WORK=$OUT/work
# The OpenID Foundation suite, pinned. Change it only on purpose and say so in the release notes.
SUITE_REPO=${SUITE_REPO:-https://gitlab.com/openid/conformance-suite.git}
SUITE_REF=${SUITE_REF:-release-v5.1.24}
RUN=sigillr-conformance-$$
NET=$RUN-net
IMAGE=$RUN-sigillr:local
ISSUER=https://sigillr.test:8443
CERT_ORIGIN=https://login.sigillr.test:8443
SUITE_URL=https://localhost.emobix.co.uk:8443

for tool in docker git openssl python3 cargo; do
  command -v "$tool" >/dev/null 2>&1 || { echo "$0: $tool is needed" >&2; exit 2; }
done

cleanup() {
  status=$?
  docker ps -aq --filter "label=$RUN" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker volume ls -q --filter "label=$RUN" | xargs -r docker volume rm >/dev/null 2>&1 || true
  docker image rm "$IMAGE" >/dev/null 2>&1 || true
  if [ -d "$WORK/suite" ]; then
    (cd "$WORK/suite" && docker compose -p "$RUN" down -v --rmi local >/dev/null 2>&1) || true
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

rm -rf "$OUT"
mkdir -p "$WORK"

# --- 1. The instance's image -------------------------------------------------------------------
cargo build -q --release --locked -p sigillr
cp "$ROOT/target/release/sigillr" "$WORK/sigillr"
cat > "$WORK/Dockerfile" <<'EOF'
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
 && rm -rf /var/lib/apt/lists/*
COPY sigillr /usr/local/bin/sigillr
ENTRYPOINT ["/usr/local/bin/sigillr"]
EOF
docker build -q --label "$RUN" -t "$IMAGE" "$WORK" >/dev/null

# --- 2. Secrets and files for the instance (throwaway) ------------------------------------------
mkdir -p "$WORK/etc" "$WORK/registry"
ssh-keygen -q -t ed25519 -N '' -C conformance -f "$WORK/etc/registry_signing_key"
cp "$PKI/server_public.chain.pem" "$WORK/etc/public.pem"
cp "$PKI/server_public.test-key.pem" "$WORK/etc/public.key"
cp "$PKI/server_login.chain.pem" "$WORK/etc/login.pem"
cp "$PKI/server_login.test-key.pem" "$WORK/etc/login.key"

# The JWK of a P-256 certificate's public key: the SPKI DER ends with 04 || x || y.
jwk_of() {
  openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform DER | python3 -I -c '
import base64, json, sys
d = sys.stdin.buffer.read()[-65:]
assert d[0] == 4
b = lambda v: base64.urlsafe_b64encode(v).rstrip(b"=").decode()
print(json.dumps({"keys": [{"kty": "EC", "crv": "P-256", "x": b(d[1:33]), "y": b(d[33:])}]}))'
}
REDIRECT_1=$SUITE_URL/test/a/sigillr-basic-op/callback
cat > "$WORK/etc/clients.yaml" <<EOF
clients:
  - client_id: conformance-1
    client_name: Conformance one
    client_type: confidential
    token_endpoint_auth_method: self_signed_tls_client_auth
    redirect_uris: [$REDIRECT_1]
    jwks: $(jwk_of "$PKI/s3.cert.pem")
  - client_id: conformance-2
    client_name: Conformance two
    client_type: confidential
    token_endpoint_auth_method: self_signed_tls_client_auth
    redirect_uris: [$REDIRECT_1]
    jwks: $(jwk_of "$PKI/s4.cert.pem")
EOF

docker network create --label "$RUN" "$NET" >/dev/null
DB_PASSWORD=$(openssl rand -hex 16)
docker run -d --label "$RUN" --network "$NET" --name "$RUN-pg" \
  -e POSTGRES_PASSWORD="$DB_PASSWORD" postgres:17-alpine >/dev/null
until docker exec "$RUN-pg" pg_isready -q -U postgres; do sleep 1; done
docker exec "$RUN-pg" psql -q -U postgres -c 'CREATE DATABASE sigillr_index' -c 'CREATE DATABASE sigillr_private'
DB=postgres://postgres:$DB_PASSWORD@$RUN-pg:5432

docker run -d --label "$RUN" --network "$NET" --name "$RUN-sigillr" \
  --network-alias sigillr.test --network-alias login.sigillr.test \
  -v "$WORK/etc:/etc/sigillr:ro" -v "$WORK/registry:/var/lib/sigillr/registry" \
  -e SIGILLR_REGISTRY_PATH=/var/lib/sigillr/registry \
  -e SIGILLR_REGISTRY_SIGNING_KEY_FILE=/etc/sigillr/registry_signing_key \
  -e SIGILLR_INDEX_DATABASE_URL="$DB/sigillr_index" \
  -e SIGILLR_PRIVATE_DATABASE_URL="$DB/sigillr_private" \
  -e SIGILLR_INDEX_DATABASE_TLS=off -e SIGILLR_PRIVATE_DATABASE_TLS=off \
  -e SIGILLR_PUBLIC_ORIGIN="$ISSUER" \
  -e SIGILLR_CERT_ORIGIN="$CERT_ORIGIN" \
  -e SIGILLR_TLS_CERT_FILE=/etc/sigillr/public.pem \
  -e SIGILLR_TLS_KEY_FILE=/etc/sigillr/public.key \
  -e SIGILLR_CERT_ORIGIN_TLS_CERT_FILE=/etc/sigillr/login.pem \
  -e SIGILLR_CERT_ORIGIN_TLS_KEY_FILE=/etc/sigillr/login.key \
  -e SIGILLR_CSRF_KEY="$(openssl rand -base64 32)" \
  -e SIGILLR_SEALER=local \
  -e SIGILLR_SEAL_KEY="$(openssl rand -base64 32)" \
  -e SIGILLR_CLIENTS_FILE=/etc/sigillr/clients.yaml \
  "$IMAGE" serve >/dev/null

# Wait for the instance, then sign the person up (test certificate s1), acknowledging the
# permanence notice it serves.
in_net() { docker run --rm --label "$RUN" --network "$NET" -v "$PKI:/pki:ro" curlimages/curl:8.11.1 "$@"; }
tries=0
until in_net -sfk "$ISSUER/.well-known/openid-configuration" -o /dev/null; do
  tries=$((tries + 1))
  [ "$tries" -lt 60 ] || { docker logs "$RUN-sigillr" >"$OUT/sigillr.log" 2>&1; echo "$0: the instance did not start (see $OUT/sigillr.log)" >&2; exit 2; }
  sleep 1
done
NOTICE=$(in_net -sfk -H 'Accept: application/json' "$ISSUER/notice/permanence")
SIGNUP=$(printf '%s' "$NOTICE" | python3 -I -c '
import json, sys
n = json.load(sys.stdin)
print(json.dumps({"user_id": "conformance-person", "notice_version": n["version"], "notice_sha256": n["sha256"]}))')
in_net -sfk --cert /pki/s1.cert.pem --key /pki/s1.test-key.pem \
  -H 'Content-Type: application/json' -d "$SIGNUP" "$CERT_ORIGIN/signup" -o /dev/null

# --- 3. The OpenID Foundation suite ------------------------------------------------------------
git clone -q --depth 1 --branch "$SUITE_REF" "$SUITE_REPO" "$WORK/suite"
(
  cd "$WORK/suite"
  docker compose -p "$RUN" -f builder-compose.yml run --rm builder >/dev/null
  docker compose -p "$RUN" up -d >/dev/null
)
for svc in $(cd "$WORK/suite" && docker compose -p "$RUN" ps -q); do
  docker network connect "$NET" "$svc"
done
tries=0
until curl -sfk "$SUITE_URL/api/runner/available" -o /dev/null; do
  tries=$((tries + 1))
  [ "$tries" -lt 180 ] || { echo "$0: the conformance suite did not start" >&2; exit 2; }
  sleep 2
done

# --- 4. The plans ------------------------------------------------------------------------------
fill() {
  python3 -I - "$1" "$2" <<EOF
import json, sys
src, dst = sys.argv[1], sys.argv[2]
text = open(src).read()
for k, v in {
    "@ISSUER@": "$ISSUER",
    "@CERT_ORIGIN@": "$CERT_ORIGIN",
    "@CLIENT1_CERT@": open("$PKI/s3.cert.pem").read(),
    "@CLIENT1_KEY@": open("$PKI/s3.test-key.pem").read(),
    "@CLIENT2_CERT@": open("$PKI/s4.cert.pem").read(),
    "@CLIENT2_KEY@": open("$PKI/s4.test-key.pem").read(),
}.items():
    text = text.replace(k, json.dumps(v)[1:-1])
doc = json.loads(text)
plan = doc.pop("_plan")
doc.pop("_note", None)
json.dump(doc, open(dst, "w"), indent=2)
print(plan)
EOF
}
failed=0
results=""
for plan_file in "$HERE"/plans/basic-op.json "$HERE"/plans/config-op.json; do
  name=$(basename "$plan_file" .json)
  plan=$(fill "$plan_file" "$WORK/$name.json")
  if CONFORMANCE_SERVER=$SUITE_URL CONFORMANCE_DEV_MODE=1 \
     python3 "$WORK/suite/scripts/run-test-plan.py" --export-dir "$OUT/$name" \
       "$plan" "$WORK/$name.json" >"$OUT/$name.log" 2>&1; then
    results="$results $name=passed"
  else
    results="$results $name=failed"
    failed=1
  fi
done
docker logs "$RUN-sigillr" >"$OUT/sigillr.log" 2>&1 || true

# --- 5. The release record ---------------------------------------------------------------------
summary="OpenID Foundation conformance ($SUITE_REF, $(date -u +%Y-%m-%d)):$results"
printf '%s\n' "$summary" >"$OUT/result.txt"
RECORD=$ROOT/docs/guide/releases/$TAG.md
if [ -f "$RECORD" ]; then
  printf '\n- Conformance: %s\n' "$summary" >>"$RECORD"
fi
echo "$summary"
echo "logs and exported results: $OUT"
exit "$failed"
