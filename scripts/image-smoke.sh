#!/usr/bin/env bash
# Smoke test of the sigillr image (FEAT-023 R-1): it starts from environment configuration only,
# runs as uid 65532 on a read-only root with no capabilities, reports ready through
# `sigillr healthcheck`, leaks no secret value into its logs or layers, and refuses to start when a
# required setting is missing; and it loads the built-in public roots, whose SOURCE and licence ship
# in it (FTR-012).
#
#   scripts/image-smoke.sh <image>          e.g. scripts/image-smoke.sh sigillr:ci
#
# Needs docker, openssl, ssh-keygen and jq, and PostgreSQL on 127.0.0.1:5432 with the user, password
# and database deploy/sigillr.env.example names (the release workflow's service container).
# Env: SMOKE_READY_SECS (default 60), SMOKE_ENV_FILE (default deploy/sigillr.env.example).
set -euo pipefail

image="${1:?usage: image-smoke.sh <image>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
env_file="${SMOKE_ENV_FILE:-$root/deploy/sigillr.env.example}"
ready_secs="${SMOKE_READY_SECS:-60}"
name="sigillr-smoke-$$"
volume="$name-registry"
tmp="$(mktemp -d)"

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  docker rm -f "$name" "$name-missing" "$name-prime" "$name-init" "$name-migrate" "$name-live" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

fail() { echo "image-smoke: FAIL: $*" >&2; exit 1; }

# The run is a two-host instance (FEAT-023 T18): with SIGILLR_CERT_ORIGIN set the server answers 421
# to any host but its own, so `sigillr healthcheck` passing below proves it names the public host.
grep -q '^SIGILLR_CERT_ORIGIN=https://' "$env_file" || fail "$env_file must set SIGILLR_CERT_ORIGIN (the two-host case)"

# TLS material and the registry signing key, generated here; never committed, never in the image.
mkdir -p "$tmp/tls" "$tmp/login-tls" "$tmp/secrets"
gen_cert() { # <dir> <host>
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=$2" -addext "subjectAltName=DNS:$2" \
    -keyout "$1/tls.key" -out "$1/tls.crt" 2>/dev/null
}
gen_cert "$tmp/tls" sigillr.localhost
cp "$tmp/tls/tls.crt" "$tmp/tls/client-ca.crt"
gen_cert "$tmp/login-tls" login.sigillr.localhost
ssh-keygen -q -t ed25519 -N '' -C sigillr-smoke -f "$tmp/secrets/registry-signing-key"
# The container runs as 65532; the mounts are read-only, so world-readable test files are enough.
chmod -R a+rX "$tmp"

# shellcheck disable=SC2054 # the commas are --tmpfs mount options
run_args=(
  --network host
  # MNT-004: the release job's PostgreSQL is a service container on 127.0.0.1, so no TLS.
  -e SIGILLR_INDEX_DATABASE_TLS=off
  -e SIGILLR_PRIVATE_DATABASE_TLS=off
  --read-only
  --user 65532:65532
  --cap-drop ALL
  --security-opt no-new-privileges
  --tmpfs /tmp:rw,noexec,nosuid,size=64m
  -v "$volume:/var/lib/sigillr"
  -v "$tmp/tls:/run/secrets/sigillr-tls:ro"
  -v "$tmp/login-tls:/run/secrets/sigillr-login-tls:ro"
  -v "$tmp/secrets:/run/secrets/sigillr:ro"
)

# The registry outlives one container, as the quickstart's does: init, migrate and serve share it,
# and it is owned by the uid the container runs as. A new named volume is root-owned when its mount
# point is not in the image, so it is first mounted once at the image's /home/nonroot (65532-owned
# in the distroless base): docker copies that ownership into the empty volume. Cleanup removes it.
docker volume create "$volume" >/dev/null
docker run --rm --name "$name-prime" --read-only --user 65532:65532 --cap-drop ALL \
  --security-opt no-new-privileges -v "$volume:/home/nonroot" "$image" --version >/dev/null \
  || fail "could not prepare the registry volume"

echo "image-smoke: image size $(docker image inspect --format '{{.Size}}' "$image") bytes (budget 60 MiB compressed, not enforced yet)"

# Since DEF-008 serve needs a migrated private store and a recorded registry head: initialise the
# registry, then migrate, with the same run arguments, as scripts/quickstart.sh does.
docker run --rm --name "$name-init" "${run_args[@]}" --env-file "$env_file" "$image" registry init --if-absent \
  || fail "registry init --if-absent failed"
docker run --rm --name "$name-migrate" "${run_args[@]}" --env-file "$env_file" "$image" migrate \
  || fail "migrate failed"

start=$(date +%s)
docker run -d --name "$name" "${run_args[@]}" --env-file "$env_file" "$image" >/dev/null

ready=""
while [ $(( $(date +%s) - start )) -lt "$ready_secs" ]; do
  if [ "$(docker inspect --format '{{.State.Running}}' "$name")" != "true" ]; then
    docker logs "$name" >&2 || true
    fail "the container stopped before it was ready"
  fi
  if docker exec "$name" /sigillr healthcheck >/dev/null 2>&1; then
    ready=yes
    break
  fi
  sleep 1
done
if [ -z "$ready" ]; then
  docker logs "$name" >&2 || true
  docker exec "$name" /sigillr healthcheck || true
  fail "not ready within ${ready_secs}s"
fi
echo "image-smoke: ready after $(( $(date +%s) - start ))s (budget 10s, recorded only)"

# The process runs as uid 65532.
pid="$(docker inspect --format '{{.State.Pid}}' "$name")"
uid="$(ps -o uid= -p "$pid" | tr -d ' ')"
[ "$uid" = "65532" ] || fail "the process runs as uid $uid, not 65532"

# No secret value from the env file, nor the signing key, appears in the logs or the layers (B-031, B-046).
logs="$tmp/logs.txt"
history="$tmp/history.txt"
docker logs "$name" >"$logs" 2>&1
docker history --no-trunc "$image" >"$history"
secrets=()
for key in SIGILLR_INDEX_DATABASE_URL SIGILLR_PRIVATE_DATABASE_URL SIGILLR_CSRF_KEY SIGILLR_SEAL_KEY; do
  value="$(grep -E "^${key}=" "$env_file" | head -n1 | cut -d= -f2-)"
  [ -n "$value" ] && secrets+=("$value")
  # The password inside a database URL, on its own.
  pw="$(printf '%s' "$value" | sed -n 's#^[a-z]*://[^:]*:\([^@]*\)@.*#\1#p')"
  [ -n "$pw" ] && secrets+=("$pw")
done
secrets+=("$(sed -n 2p "$tmp/secrets/registry-signing-key")")
for s in "${secrets[@]}"; do
  if grep -qF -- "$s" "$logs"; then fail "a secret value appears in the container logs"; fi
  if grep -qF -- "$s" "$history"; then fail "a secret value appears in the image history"; fi
done

# The logs are structured lines (B-075; JSON when stdout is not a terminal, FEAT-022).
while IFS= read -r line; do
  [ -z "$line" ] && continue
  printf '%s' "$line" | jq -e . >/dev/null 2>&1 || fail "a log line is not structured: $line"
done <"$logs"

# image_has_public_roots (FTR-012): the default start loads the built-in public roots (at least
# 100), and their provenance and licence ship in the image.
public="$(sed -n 's/.*accepted issuers: operator=[0-9]* public=\([0-9]*\).*/\1/p' "$logs" | head -n1)"
[ -n "$public" ] || fail "the start log has no 'accepted issuers: ... public=' line"
[ "$public" -ge 100 ] || fail "only $public public roots loaded (expected at least 100)"
docker cp "$name:/usr/share/doc/sigillr/public-roots/SOURCE" "$tmp/public-roots-SOURCE" >/dev/null \
  || fail "the image lacks /usr/share/doc/sigillr/public-roots/SOURCE"
docker cp "$name:/usr/share/doc/sigillr/public-roots/LICENSE-CDLA-Permissive-2.0" "$tmp/public-roots-LICENSE" >/dev/null \
  || fail "the image lacks the public roots' licence"
docker cp "$name:/usr/share/doc/sigillr/places/PLACES-NOTICE.txt" "$tmp/places-NOTICE" >/dev/null \
  || fail "the image lacks the place-name list's attribution (PLACES-NOTICE.txt)"

docker rm -f "$name" >/dev/null

# image_live_check_passes_during_start (FTR-024): a start that cannot reach its index database keeps
# retrying; while it does, `healthcheck --live` passes through the start file in the read-only
# container's /tmp, and the ready check does not.
docker run -d --name "$name-live" "${run_args[@]}" --env-file "$env_file" \
  -e SIGILLR_INDEX_DATABASE_URL=postgres://sigillr:unused@127.0.0.1:1/sigillr "$image" >/dev/null
live=""
for _ in $(seq 1 8); do
  if [ "$(docker inspect --format '{{.State.Running}}' "$name-live")" != "true" ]; then
    docker logs "$name-live" >&2 || true
    fail "the container with an unreachable index database stopped within 8s"
  fi
  if said="$(docker exec "$name-live" /sigillr healthcheck --live 2>&1)"; then
    live=yes
    break
  fi
  sleep 1
done
[ -n "$live" ] || { docker logs "$name-live" >&2 || true; fail "healthcheck --live did not pass during the start: $said"; }
printf '%s' "$said" | grep -q starting || fail "healthcheck --live did not name the start: $said"
if docker exec "$name-live" /sigillr healthcheck >/dev/null 2>&1; then
  fail "the ready check passed while the index database is unreachable"
fi
docker rm -f "$name-live" >/dev/null

# A required setting removed: the start exits non-zero naming it (FEAT-022 R-2).
grep -v '^SIGILLR_REGISTRY_PATH=' "$env_file" >"$tmp/missing.env"
set +e
out="$(docker run --name "$name-missing" "${run_args[@]}" --env-file "$tmp/missing.env" "$image" 2>&1)"
code=$?
set -e
[ "$code" -ne 0 ] || fail "the start without SIGILLR_REGISTRY_PATH exited 0"
printf '%s' "$out" | grep -q SIGILLR_REGISTRY_PATH || fail "the refusal does not name SIGILLR_REGISTRY_PATH: $out"

echo "image-smoke: passed"
