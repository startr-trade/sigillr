#!/usr/bin/env bash
# shellcheck disable=SC2012 # the checks compare ls -l mode strings (the test plan)
# The quickstart's container checks (FTR-003): quickstart_registers_and_looks_up (R-1) and
# quickstart_stays_local (R-2), run against scripts/quickstart.sh with its own state folder,
# Compose project and port.
#
#   scripts/quickstart-test.sh <image>          e.g. scripts/quickstart-test.sh sigillr:ci
#   SIGILLR_QUICKSTART_TEST_SHELL=pwsh scripts/quickstart-test.sh <image>
#   scripts/quickstart-test.sh --print-images   print the compose file's pinned images and exit (the archtest's check)
#
# The second form runs the same checks against scripts/quickstart.ps1 under PowerShell 7
# (FTR-014) and reports them as powershell_quickstart_registers_and_looks_up and
# powershell_quickstart_stays_local.
#
# Needs docker with Compose v2, openssl, curl, jq and git (and pwsh for the second form).
set -euo pipefail
image="${1:?usage: quickstart-test.sh <image>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
compose="${SIGILLR_QUICKSTART_TEST_COMPOSE:-$root/deploy/quickstart/compose.yaml}"

# The compose file's pinned images, as written there, with or without a registry host (DEF-068).
postgres="$(sed -n -E 's#^ *image: *(([^ /]+/)*postgres:[^@ ]+@sha256:[0-9a-f]{64}) *$#\1#p' "$compose" | head -n1)"
[ -n "$postgres" ] || { echo "quickstart-test: no pinned postgres image in $compose" >&2; exit 1; }
openbao="$(sed -n -E 's#^ *image: *(([^ /]+/)*openbao/openbao:[^@ ]+@sha256:[0-9a-f]{64}) *$#\1#p' "$compose" | head -n1)"
[ -n "$openbao" ] || { echo "quickstart-test: no pinned openbao image in $compose" >&2; exit 1; }
if [ "$image" = --print-images ]; then
  printf '%s\n' "$postgres" "$openbao"
  exit 0
fi
cd "$root"

shell="${SIGILLR_QUICKSTART_TEST_SHELL:-sh}"
case "$shell" in
  sh) tools=(docker openssl curl jq git); prefix="" ;;
  pwsh) tools=(docker openssl curl jq git pwsh); prefix="powershell_" ;;
  *) echo "quickstart-test: SIGILLR_QUICKSTART_TEST_SHELL must be sh or pwsh, not $shell" >&2; exit 2 ;;
esac

for tool in "${tools[@]}"; do
  command -v "$tool" >/dev/null 2>&1 || { echo "quickstart-test: $tool is required" >&2; exit 69; }
done
docker compose version >/dev/null 2>&1 || { echo "quickstart-test: docker compose is required" >&2; exit 69; }

tmp_dirs=()
down_cmds=()
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  local i
  for i in "${!down_cmds[@]}"; do
    eval "${down_cmds[$i]}" >/dev/null 2>&1 || true
  done
  for i in "${tmp_dirs[@]}"; do rm -rf "$i"; done
}
trap cleanup EXIT

fail() { echo "quickstart-test: FAIL: $*" >&2; exit 1; }

# Image pulls are the runtime's (Q-E) and are not timed.
docker pull -q "$postgres" >/dev/null
docker pull -q "$openbao" >/dev/null
docker image inspect "$image" >/dev/null 2>&1 || fail "setup: the image $image is not here (make image)"

git_state() { git -C "$root" status --porcelain --ignored --untracked-files=all; }

# quickstart_cmd <args…>: the quickstart's command line for the shell under test; the bash options
# --user-id X, --yes and --down become -UserId X, -Yes and -Down for PowerShell.
quickstart_cmd() {
  if [ "$shell" = sh ]; then
    printf '%s\0' scripts/quickstart.sh "$@"
    return
  fi
  printf '%s\0' pwsh -NoProfile -File scripts/quickstart.ps1
  local a
  for a in "$@"; do
    case "$a" in
      --user-id) printf '%s\0' -UserId ;;
      --yes) printf '%s\0' -Yes ;;
      --down) printf '%s\0' -Down ;;
      *) printf '%s\0' "$a" ;;
    esac
  done
}

# run_quickstart <variant> <dir> <port> <project> <args…>: the quickstart with the variant's
# environment, every proxy pointed at a closed port so any request that is not local fails.
run_quickstart() {
  local a variant="$1" dir="$2" port="$3" project="$4"
  shift 4
  local cmd=()
  while IFS= read -r -d '' a; do cmd+=("$a"); done < <(quickstart_cmd "$@")
  env SIGILLR_QUICKSTART_DIR="$dir" SIGILLR_QUICKSTART_PORT="$port" \
    SIGILLR_QUICKSTART_PROJECT="$project" SIGILLR_QUICKSTART_IMAGE="$image" \
    HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9 \
    http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 all_proxy=http://127.0.0.1:9 \
    "${cmd[@]}" </dev/null
}

# The state folder's entries and their mode strings, the registry repository as one entry.
state_listing() { # <dir>
  (cd "$1" && find . -path ./registry -prune -o -print | while read -r p; do
    [ "$p" = . ] && continue
    printf '%s %s\n' "$(ls -ld "$p" | cut -c1-10)" "${p#./}"
  done
  printf '%s %s\n' "$(ls -ld registry | cut -c1-10)" registry) | LC_ALL=C sort
}

expected_listing() {
  cat <<'EOF'
-rw------- client/client.key
-rw------- client/client.pub.pem
-rw------- client/client.spki.der
-rw------- client/fingerprint
-rw------- client/lookup.json
-rw------- client/notice.json
-rw------- client/signup-request.json
-rw------- client/signup.json
-rw------- client/user-id
-rw------- openssl.cnf
-rw------- port
-rw------- secrets/csrf-key
-rw------- secrets/database-url
-rw------- secrets/db-password
-rw------- secrets/registry-signing-key
-rw------- secrets/seal-key
-rw------- tls/login.key
-rw------- tls/public.key
-rw-r--r-- client/client.crt
-rw-r--r-- secrets/registry-signing-key.pub
-rw-r--r-- tls/login.crt
-rw-r--r-- tls/public.crt
drwx------ client
drwx------ registry
drwx------ secrets
drwx------ tls
EOF
}

variant="$shell"
{
  port=18443; down_arg=--down; yes_arg=--yes
  base="$(mktemp -d)"
  tmp_dirs+=("$base")
  dir="$base/state"
  project="sigillr-quickstart-test-$$-$variant"
  out="$base/first.out"
  down_cmds+=("$(printf 'run_quickstart %q %q %q %q %q' "$variant" "$dir" "$port" "$project" "$down_arg")")
  before="$(git_state)"

  # R-1: quickstart_registers_and_looks_up — the first run starts, registers and looks up within 120 s.
  start=$(date +%s)
  if ! run_quickstart "$variant" "$dir" "$port" "$project" "$yes_arg" >"$out" 2>"$base/first.err"; then
    tail -n 40 "$base/first.err" >&2
    fail "quickstart_registers_and_looks_up $variant: the first run failed"
  fi
  first_secs=$(( $(date +%s) - start ))
  echo "quickstart-test: $variant first run ${first_secs}s (target 60s, asserted 120s)"
  [ "$first_secs" -le 120 ] || fail "quickstart_registers_and_looks_up $variant: the first run took ${first_secs}s"
  user_id="$(head -n1 "$dir/client/user-id")"
  case "$user_id" in qs-*) ;; *) fail "quickstart_registers_and_looks_up $variant: user_id $user_id is not qs-…" ;; esac
  grep -qF "\"user_id\":\"$user_id\"" "$out" || fail "quickstart_registers_and_looks_up $variant: stdout has no \"user_id\":\"$user_id\""
  jq -e '.status == "active"' "$dir/client/lookup.json" >/dev/null ||
    fail "quickstart_registers_and_looks_up $variant: the lookup status is not active"
  fp="$(openssl x509 -in "$dir/client/client.crt" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)"
  served="$(jq -r '.fingerprint' "$dir/client/lookup.json")"
  case "$served" in
    "sha256-$fp"|"sha256:$fp"|"$fp") ;;
    *) fail "quickstart_registers_and_looks_up $variant: the lookup fingerprint $served is not $fp" ;;
  esac
  code="$(curl -sS --noproxy '*' --resolve "sigillr.localhost:$port:127.0.0.1" --cacert "$dir/tls/public.crt" \
    -o /dev/null -w '%{http_code}' "https://sigillr.localhost:$port/v1/identities/$user_id")"
  [ "$code" = 200 ] || fail "quickstart_registers_and_looks_up $variant: GET /v1/identities/$user_id answered $code"
  # A rerun reuses everything and treats the existing registration as success, within 60 s.
  start=$(date +%s)
  run_quickstart "$variant" "$dir" "$port" "$project" "$yes_arg" >"$base/second.out" 2>"$base/second.err" ||
    { tail -n 40 "$base/second.err" >&2; fail "quickstart_registers_and_looks_up $variant: the rerun failed"; }
  second_secs=$(( $(date +%s) - start ))
  echo "quickstart-test: $variant rerun ${second_secs}s (target 20s, asserted 60s)"
  [ "$second_secs" -le 60 ] || fail "quickstart_registers_and_looks_up $variant: the rerun took ${second_secs}s"
  grep -q 'already registered' "$base/second.out" || fail "quickstart_registers_and_looks_up $variant: the rerun did not print already registered"
  echo "ok ${prefix}quickstart_registers_and_looks_up $variant"

  # DEF-026 R-6: image_packs_the_registry — started again with no grace, the service packs the
  # registry in-process (the image has no git): no loose object is left, git checks it as whole,
  # and the published repository still clones to the same head.
  QS_UID="$(id -u)"
  QS_GID="$(id -g)"
  case "$(docker info --format '{{.SecurityOptions}}' 2>/dev/null)" in
    *rootless*) QS_UID=0; QS_GID=0 ;;
  esac
  QS_DB_PASSWORD="$(cat "$dir/secrets/db-password")"
  export QS_DIR="$dir" QS_PORT="$port" QS_IMAGE="$image" QS_UID QS_GID QS_DB_PASSWORD
  QS_PACK_GRACE=0s docker compose -p "$project" -f "$compose" up -d --force-recreate --no-deps sigillr \
    >/dev/null 2>"$base/pack.err" || { cat "$base/pack.err" >&2; fail "image_packs_the_registry $variant: the restart failed"; }
  loose_left() { find "$dir/registry/objects" -mindepth 2 -path "$dir/registry/objects/[0-9a-f][0-9a-f]/*" -type f | wc -l; }
  deadline=$(( $(date +%s) + 60 ))
  until [ "$(loose_left)" -eq 0 ]; do
    [ "$(date +%s)" -lt "$deadline" ] ||
      { docker compose -p "$project" -f "$compose" logs --tail 40 sigillr >&2 || true
        fail "image_packs_the_registry $variant: $(loose_left) loose objects left after 60 s"; }
    sleep 2
  done
  git -C "$dir/registry" fsck --strict >/dev/null 2>"$base/fsck.err" ||
    { cat "$base/fsck.err" >&2; fail "image_packs_the_registry $variant: git fsck --strict failed"; }
  counts="$(git -C "$dir/registry" count-objects -v)"
  printf '%s\n' "$counts" | grep -qx 'count: 0' || fail "image_packs_the_registry $variant: loose objects left: $counts"
  [ "$(printf '%s\n' "$counts" | sed -n 's/^packs: //p')" -ge 1 ] || fail "image_packs_the_registry $variant: no pack: $counts"
  deadline=$(( $(date +%s) + 60 ))
  until code="$(curl -sS --noproxy '*' --resolve "sigillr.localhost:$port:127.0.0.1" --cacert "$dir/tls/public.crt" \
      -o /dev/null -w '%{http_code}' "https://sigillr.localhost:$port/v1/identities/$user_id" 2>/dev/null)" && [ "$code" = 200 ]; do
    [ "$(date +%s)" -lt "$deadline" ] || fail "image_packs_the_registry $variant: GET /v1/identities/$user_id answered ${code:-nothing}"
    sleep 2
  done
  env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
    GIT_SSL_CAINFO="$dir/tls/public.crt" GIT_TERMINAL_PROMPT=0 \
    git -c "http.curloptResolve=sigillr.localhost:$port:127.0.0.1" \
    clone -q "https://sigillr.localhost:$port/registry.git" "$base/clone" 2>"$base/clone.err" ||
    { cat "$base/clone.err" >&2; fail "image_packs_the_registry $variant: git clone of /registry.git failed"; }
  [ "$(git -C "$base/clone" rev-parse HEAD)" = "$(git -C "$dir/registry" rev-parse refs/heads/main)" ] ||
    fail "image_packs_the_registry $variant: the clone's head is not the registry's"
  echo "ok ${prefix}image_packs_the_registry $variant"

  # R-2: quickstart_stays_local — exactly the documented files, with their modes.
  if ! diff <(expected_listing | LC_ALL=C sort) <(state_listing "$dir") >"$base/listing.diff"; then
    cat "$base/listing.diff" >&2
    fail "quickstart_stays_local $variant: the state folder differs from the documented files"
  fi
  [ "$(ls -ld "$dir" | cut -c1-10)" = drwx------ ] || fail "quickstart_stays_local $variant: the state folder is not 0700"
  # Nothing written in the repository.
  [ "$(git_state)" = "$before" ] || fail "quickstart_stays_local $variant: the run changed the repository's git status"
  # The effective configuration: secrets only as files, loopback only, the database internal.
  QS_UID="$(id -u)"
  QS_GID="$(id -g)"
  export QS_DIR="$dir" QS_PORT="$port" QS_IMAGE="$image" QS_UID QS_GID
  QS_DB_PASSWORD="$(cat "$dir/secrets/db-password")"
  export QS_DB_PASSWORD
  config="$(docker compose -p "$project" -f "$compose" config --format json)"
  bad_env="$(printf '%s' "$config" | jq -r '.services.sigillr.environment | keys[]
    | select(test("^(OTEL_|SIGILLR_AUDIT_S3_|SIGILLR_ACCEPTED_ISSUERS)")
             or test("^SIGILLR_(.*_DATABASE_URL|CSRF_KEY|SEAL_KEY|TRANSIT_TOKEN)$"))')"
  [ -z "$bad_env" ] || fail "quickstart_stays_local $variant: sigillr's environment sets $bad_env"
  # DEF-027: the only Transit engine is the project's own development OpenBao, on the internal network.
  printf '%s' "$config" | jq -e '.services.sigillr.environment.SIGILLR_TRANSIT_ADDR == "https://openbao:8200"' >/dev/null ||
    fail "quickstart_stays_local $variant: sigillr's Transit engine is not the project's openbao"
  printf '%s' "$config" | jq -e '((.services.openbao.ports // []) | length == 0) and (.services.openbao.networks | keys) == ["db"]' >/dev/null ||
    fail "quickstart_stays_local $variant: openbao publishes a port or is not only on the internal network db"
  printf '%s' "$config" | jq -e '[.services.sigillr.ports[] | .host_ip] | length > 0 and all(. == "127.0.0.1")' >/dev/null ||
    fail "quickstart_stays_local $variant: sigillr publishes a port beyond 127.0.0.1"
  printf '%s' "$config" | jq -e '(.services.postgres.ports // []) | length == 0' >/dev/null ||
    fail "quickstart_stays_local $variant: postgres publishes a port"
  printf '%s' "$config" | jq -e '(.services.postgres.networks | keys) == ["db"] and .networks.db.internal == true' >/dev/null ||
    fail "quickstart_stays_local $variant: postgres is not only on the internal network db"
  # No secret value in the logs (B-031).
  docker compose -p "$project" -f "$compose" logs --no-color >"$base/logs.txt" 2>&1
  for secret in "$(cat "$dir/secrets/database-url")" "$(cat "$dir/secrets/csrf-key")" \
    "$(cat "$dir/secrets/seal-key")" "$(sed -n 2p "$dir/secrets/registry-signing-key")"; do
    if grep -qF -- "$secret" "$base/logs.txt"; then fail "quickstart_stays_local $variant: a secret value appears in the logs"; fi
  done
  # DEF-027 quickstart_second_factor_available: the development OpenBao seals TOTP secrets.
  grep -qF "two-factor available" "$base/logs.txt" ||
    fail "quickstart_second_factor_available $variant: sigillr's log does not say \"two-factor available\""
  if grep -qF "two-factor, recovery codes and passkeys are unavailable" "$base/logs.txt"; then
    fail "quickstart_second_factor_available $variant: sigillr's log says two-factor is unavailable"
  fi
  echo "ok ${prefix}quickstart_second_factor_available $variant"
  # --down removes the project's containers and volume, and the state folder.
  start=$(date +%s)
  run_quickstart "$variant" "$dir" "$port" "$project" "$down_arg" >/dev/null 2>"$base/down.err" ||
    { cat "$base/down.err" >&2; fail "quickstart_stays_local $variant: $down_arg failed"; }
  echo "quickstart-test: $variant $down_arg $(( $(date +%s) - start ))s (target 15s)"
  [ -z "$(docker ps -aq --filter "label=com.docker.compose.project=$project")" ] ||
    fail "quickstart_stays_local $variant: a container of $project is left"
  [ -z "$(docker volume ls -q --filter "label=com.docker.compose.project=$project")" ] ||
    fail "quickstart_stays_local $variant: a volume of $project is left"
  [ ! -e "$dir" ] || fail "quickstart_stays_local $variant: the state folder is left"
  echo "ok ${prefix}quickstart_stays_local $variant"
}

echo "quickstart-test: passed"
