#!/usr/bin/env bash
# Sigillr quickstart (FTR-003): a local development aid, not for production.
# One command starts a local Sigillr with its database (deploy/quickstart/compose.yaml), makes a
# self-signed client certificate, registers a user_id with it over mTLS and looks its key up.
# Every certificate, key and secret it makes stays in the state folder; it contacts no host but the
# local instance.
#
#   scripts/quickstart.sh [--user-id ID] [--yes] [--down] [--help]
#
# Needs: docker with Compose v2.20+ (Docker Engine 24+ or Docker Desktop), openssl (OpenSSL 1.1.1+
# or LibreSSL 3.3+), ssh-keygen (OpenSSH) and curl 7.68+.
#
# Environment:
#   SIGILLR_QUICKSTART_DIR      the state folder (default <repo>/deploy/quickstart/state)
#   SIGILLR_QUICKSTART_PORT     the loopback port, fixed at the first run (default 8443)
#   SIGILLR_QUICKSTART_IMAGE    the sigillr image (default ghcr.io/startr-trade/sigillr:<workspace version>)
#   SIGILLR_QUICKSTART_PROJECT  the Compose project name (default sigillr-quickstart)
#   SIGILLR_QUICKSTART_TIMEOUT  seconds to wait for the service's health check (default 120)
#
# Exit codes: 0 done; 1 a step failed; 2 usage, a refused user_id, the notice not acknowledged, or a
# port or user_id differing from the stored one; 69 a required tool or the container runtime is missing.
# Compatible with bash 3.2 (macOS).
set -euo pipefail
umask 077

root="$(cd "$(dirname "$0")/.." && pwd)"

usage() {
  cat <<'EOF'
usage: scripts/quickstart.sh [--user-id ID] [--yes] [--down] [--help]

Starts a local Sigillr (a development aid, not for production), registers an identity with a
newly made self-signed certificate and looks its key up. A rerun reuses everything.

  --user-id ID   the user_id to register on the first run (default qs-<8 random letters>)
  --yes          acknowledge the permanence notice without a prompt (needed without a terminal)
  --down         remove the quickstart's containers, networks, volume and state folder
  --help         this text

Environment:
  SIGILLR_QUICKSTART_DIR      the state folder (default <repo>/deploy/quickstart/state)
  SIGILLR_QUICKSTART_PORT     the loopback port, fixed at the first run (default 8443)
  SIGILLR_QUICKSTART_IMAGE    the sigillr image (default ghcr.io/startr-trade/sigillr:<workspace version>)
  SIGILLR_QUICKSTART_PROJECT  the Compose project name (default sigillr-quickstart)
  SIGILLR_QUICKSTART_TIMEOUT  seconds to wait for the service's health check (default 120)
EOF
}

user_id_arg=""
yes=""
down=""
while [ $# -gt 0 ]; do
  case "$1" in
    --user-id)
      if [ $# -lt 2 ]; then echo "quickstart: --user-id needs a value" >&2; exit 2; fi
      user_id_arg="$2"; shift 2 ;;
    --yes) yes=1; shift ;;
    --down) down=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "quickstart: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

version="$(cd "$root" && sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)"
dir="${SIGILLR_QUICKSTART_DIR:-$root/deploy/quickstart/state}"
case "$dir" in
  /*) ;;
  *) dir="$PWD/$dir" ;;
esac
dir="${dir%/}"
port="${SIGILLR_QUICKSTART_PORT:-8443}"
project="${SIGILLR_QUICKSTART_PROJECT:-sigillr-quickstart}"
compose="$root/deploy/quickstart/compose.yaml"
image="${SIGILLR_QUICKSTART_IMAGE:-ghcr.io/startr-trade/sigillr:$version}"
timeout="${SIGILLR_QUICKSTART_TIMEOUT:-120}"
public="sigillr.localhost"
login="login.sigillr.localhost"
step="start-up"

QS_DIR="$dir"
QS_PORT="$port"
QS_IMAGE="$image"
QS_UID="$(id -u)"
QS_GID="$(id -g)"
export QS_DIR QS_PORT QS_IMAGE QS_UID QS_GID

say() { step="$1"; echo "quickstart: $1"; }

# A step failure: print the step, the service's last log lines (they hold no secret value) and a hint.
show_failure() {
  echo "quickstart: FAILED at $step" >&2
  docker compose -p "$project" -f "$compose" logs --tail 50 sigillr >&2 2>/dev/null || true
  case "$step" in
    registry|migrations|start)
      if ! docker image inspect "$image" >/dev/null 2>&1; then
        echo "quickstart: the image $image is not here; set SIGILLR_QUICKSTART_IMAGE, for example make image and SIGILLR_QUICKSTART_IMAGE=sigillr:dev" >&2
      fi ;;
  esac
  echo "quickstart: fix the cause and run the script again, or run scripts/quickstart.sh --down to start over" >&2
}
# shellcheck disable=SC2329 # run by the ERR trap
on_err() {
  trap - ERR
  show_failure
  exit 1
}
fail() { # <code> <message>
  trap - ERR
  echo "quickstart: $2" >&2
  if [ "$1" = 1 ]; then show_failure; fi
  exit "$1"
}


# The set-up and run; --down (the teardown) is at the end.
if [ -z "$down" ]; then
trap on_err ERR

# 1. Tools and runtime.
say "tools"
for tool in docker openssl ssh-keygen curl; do
  command -v "$tool" >/dev/null 2>&1 || fail 69 "$tool is required and was not found"
done
compose_version="$(docker compose version --short 2>/dev/null || true)"
[ -n "$compose_version" ] || fail 69 "docker compose (Compose v2.20 or later) is required and was not found"
compose_major="$(printf '%s' "${compose_version#v}" | cut -d. -f1)"
compose_minor="$(printf '%s' "${compose_version#v}" | cut -d. -f2)"
if [ "$compose_major" -lt 2 ] || { [ "$compose_major" -eq 2 ] && [ "$compose_minor" -lt 20 ]; }; then
  fail 69 "docker compose $compose_version is too old; Compose v2.20 or later is required"
fi
docker info >/dev/null 2>&1 || fail 69 "the container runtime is not running"
case "$(docker info --format '{{.SecurityOptions}}' 2>/dev/null)" in
  *rootless*) QS_UID=0; QS_GID=0; export QS_UID QS_GID ;;
esac

# 2. Folder.
say "folder"
mkdir -p "$dir" "$dir/tls" "$dir/secrets" "$dir/client" "$dir/registry"
chmod 700 "$dir" "$dir/tls" "$dir/secrets" "$dir/client" "$dir/registry"
if [ -f "$dir/port" ]; then
  stored_port="$(head -n1 "$dir/port")"
  if [ "$stored_port" != "$port" ]; then
    fail 2 "this quickstart was set up on port $stored_port; use that port or run \`scripts/quickstart.sh --down\`"
  fi
else
  printf '%s\n' "$port" > "$dir/port"
fi
cat > "$dir/openssl.cnf" <<'EOF'
[ req ]
distinguished_name = dn
prompt = no

[ dn ]

[ server_public ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:sigillr.localhost

[ server_login ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:login.sigillr.localhost

[ client ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
EOF

# 3. Material: each file is made only when it is missing, so a rerun never changes one.
say "material"
if [ -f "$dir/client/user-id" ]; then
  user_id="$(head -n1 "$dir/client/user-id")"
  if [ -n "$user_id_arg" ] && [ "$user_id_arg" != "$user_id" ]; then
    fail 2 "this quickstart registered $user_id; use that user_id or run \`scripts/quickstart.sh --down\`"
  fi
else
  if [ -n "$user_id_arg" ]; then
    user_id="$user_id_arg"
  else
    user_id="qs-$(openssl rand -hex 4 | tr 0-9 g-p)"
  fi
  if ! printf '%s' "$user_id" | grep -Eq '^[a-z0-9]+(-[a-z0-9]+)*$' || [ "${#user_id}" -lt 3 ] || [ "${#user_id}" -gt 32 ]; then
    fail 2 "the user_id $user_id is refused: 3 to 32 lower-case letters, digits and single hyphens"
  fi
fi
if [ ! -f "$dir/tls/public.key" ]; then
  # doc: public key
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/tls/public.key"
fi
if [ ! -f "$dir/tls/public.crt" ]; then
  # doc: public certificate
  openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/tls/public.key" -subj "/CN=sigillr.localhost" -extensions server_public -days 30 -sha256 -out "$dir/tls/public.crt"
fi
if [ ! -f "$dir/tls/login.key" ]; then
  # doc: login key
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/tls/login.key"
fi
if [ ! -f "$dir/tls/login.crt" ]; then
  # doc: login certificate
  openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/tls/login.key" -subj "/CN=login.sigillr.localhost" -extensions server_login -days 30 -sha256 -out "$dir/tls/login.crt"
fi
if [ ! -f "$dir/secrets/registry-signing-key" ]; then
  # doc: registry signing key
  ssh-keygen -q -t ed25519 -N '' -C sigillr-quickstart -f "$dir/secrets/registry-signing-key"
fi
if [ ! -f "$dir/secrets/db-password" ]; then
  # doc: database password
  openssl rand -hex 24 | tr -d '\n' > "$dir/secrets/db-password"
fi
if [ ! -f "$dir/secrets/database-url" ]; then
  # doc: database URL
  printf 'postgres://sigillr:%s@postgres:5432/sigillr' "$(cat "$dir/secrets/db-password")" > "$dir/secrets/database-url"
fi
if [ ! -f "$dir/secrets/csrf-key" ]; then
  # doc: form token key
  openssl rand -base64 32 | tr -d '\n' > "$dir/secrets/csrf-key"
fi
if [ ! -f "$dir/secrets/seal-key" ]; then
  # doc: sealing key
  openssl rand -base64 32 | tr -d '\n' > "$dir/secrets/seal-key"
fi
if [ ! -f "$dir/client/client.key" ]; then
  # doc: client key
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/client/client.key"
fi
if [ ! -f "$dir/client/client.crt" ]; then
  # doc: client certificate
  openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/client/client.key" -subj "/CN=sigillr quickstart - local development only" -extensions client -days 30 -sha256 -out "$dir/client/client.crt"
fi
if [ ! -f "$dir/client/user-id" ]; then
  printf '%s\n' "$user_id" > "$dir/client/user-id"
fi
chmod 600 "$dir"/secrets/* "$dir"/tls/*.key "$dir/client/client.key"
chmod 644 "$dir"/tls/*.crt "$dir/client/client.crt" "$dir/secrets/registry-signing-key.pub"
QS_DB_PASSWORD="$(cat "$dir/secrets/db-password")"
export QS_DB_PASSWORD

# 4. Port free, unless the service is already running.
say "port"
if [ -z "$(docker compose -p "$project" -f "$compose" ps --status running -q sigillr)" ]; then
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    fail 1 "port $port is in use; set SIGILLR_QUICKSTART_PORT"
  fi
fi

# 5. Registry.
say "registry"
if [ ! -f "$dir/registry/HEAD" ]; then
  # doc: registry init, and records its first head
  docker compose -p "$project" -f "$compose" run --rm sigillr registry init --if-absent
fi

# 6. Migrations, safe to repeat.
say "migrations"
# doc: migrations
docker compose -p "$project" -f "$compose" run --rm sigillr migrate

# 7. Start.
say "start"
# doc: start
docker compose -p "$project" -f "$compose" up -d --wait --wait-timeout "$timeout" sigillr

# 8. Notice.
say "notice"
# doc: notice
curl -sS --noproxy '*' --resolve "$login:$port:127.0.0.1" --cacert "$dir/tls/login.crt" --cert "$dir/client/client.crt" --key "$dir/client/client.key" -H 'Accept: application/json' -o "$dir/client/notice.json" "https://$login:$port/notice/permanence"
notice_version="$(grep -o '"version":[0-9]*' "$dir/client/notice.json" | head -n1 | cut -d: -f2)"
notice_sha256="$(grep -o '"sha256":"[0-9a-f]\{64\}"' "$dir/client/notice.json" | head -n1 | cut -d'"' -f4)"
notice_line="$(grep -o '"line":"[^"]*"' "$dir/client/notice.json" | head -n1 | cut -d'"' -f4)"
[ -n "$notice_version" ] && [ -n "$notice_sha256" ] || fail 1 "the permanence notice has no version or sha256"
echo "$notice_line"
echo "This registry is local: nothing leaves this machine. On a public instance the same sign-up is published permanently. Full text: https://login.sigillr.localhost:$port/notice/permanence"
if [ -z "$yes" ]; then
  if [ -t 0 ]; then
    printf 'Register %s in this local registry? [y/N] ' "$user_id"
    answer=""
    read -r answer || true
    case "$answer" in
      y|Y|yes|YES|Yes) ;;
      *) fail 2 "not acknowledged; nothing was sent" ;;
    esac
  else
    fail 2 "pass --yes to acknowledge the notice"
  fi
fi

# 9. Sign-up, the body sent from a file so both scripts send the same bytes.
say "sign-up"
printf '{"user_id":"%s","notice_version":%s,"notice_sha256":"%s"}' "$user_id" "$notice_version" "$notice_sha256" > "$dir/client/signup-request.json"
# doc: sign-up
code="$(curl -sS --noproxy '*' --resolve "$login:$port:127.0.0.1" --cacert "$dir/tls/login.crt" --cert "$dir/client/client.crt" --key "$dir/client/client.key" -H 'Content-Type: application/json' -H 'Accept: application/json' --data "@$dir/client/signup-request.json" -o "$dir/client/signup.json" -w '%{http_code}' "https://$login:$port/signup")"
case "$code" in
  201) echo "registered $user_id" ;;
  409)
    if grep -q '"already_registered"' "$dir/client/signup.json"; then
      echo "already registered (a rerun)"
    else
      message="$(grep -o '"message":"[^"]*"' "$dir/client/signup.json" | head -n1 | cut -d'"' -f4 || true)"
      [ -n "$message" ] || message="$(cat "$dir/client/signup.json")"
      fail 2 "sign-up refused ($code): $message"
    fi ;;
  *)
    message="$(grep -o '"message":"[^"]*"' "$dir/client/signup.json" 2>/dev/null | head -n1 | cut -d'"' -f4 || true)"
    [ -n "$message" ] || message="$(cat "$dir/client/signup.json" 2>/dev/null || true)"
    case "$code" in
      4*) fail 2 "sign-up refused ($code): $message" ;;
      *) fail 1 "sign-up failed ($code): $message" ;;
    esac ;;
esac

# 9b. A second login publishes the provisional sign-up (SIGILLR_PROVISIONAL_CONFIRM_AFTER=0s).
curl -sS --noproxy '*' --resolve "$login:$port:127.0.0.1" --cacert "$dir/tls/login.crt" --cert "$dir/client/client.crt" --key "$dir/client/client.key" -H 'Accept: application/json' -o /dev/null "https://$login:$port/v1/me/keys" || fail 1 "the login that publishes the sign-up failed"

# 10. Fingerprint: the SHA-256 of the certificate's SubjectPublicKeyInfo DER, through files.
say "fingerprint"
# doc: client public key
openssl x509 -in "$dir/client/client.crt" -pubkey -noout -out "$dir/client/client.pub.pem"
# doc: client key DER
openssl pkey -pubin -in "$dir/client/client.pub.pem" -outform DER -out "$dir/client/client.spki.der"
# doc: fingerprint
openssl dgst -sha256 -r "$dir/client/client.spki.der" | cut -d' ' -f1 > "$dir/client/fingerprint"
fp="$(head -n1 "$dir/client/fingerprint")"

# 11. Lookup, retried while the index catches up.
say "lookup"
tries=0
while :; do
  # doc: lookup
  code="$(curl -sS --noproxy '*' --resolve "$public:$port:127.0.0.1" --cacert "$dir/tls/public.crt" -o "$dir/client/lookup.json" -w '%{http_code}' "https://$public:$port/v1/keys/sha256-$fp")"
  if [ "$code" = 503 ] && [ "$tries" -lt 10 ]; then
    tries=$((tries + 1))
    sleep 1
    continue
  fi
  break
done
[ "$code" = 200 ] || fail 1 "the lookup answered $code"
grep -qF "\"user_id\":\"$user_id\"" "$dir/client/lookup.json" || fail 1 "the lookup answer does not name $user_id"

# 12. Summary.
step="summary"
case "$dir/" in
  "$PWD"/*) shown="${dir#"$PWD"/}" ;;
  *) shown="$dir" ;;
esac
printf '\n'
printf 'Sigillr quickstart is running on this machine only (local development aid, not for production).\n'
printf '\n'
printf '  Lookup API       https://%s:%s/v1/keys/{fingerprint}   API docs: https://%s:%s/docs\n' "$public" "$port" "$public" "$port"
printf '  Sign-in host     https://%s:%s   (asks for your certificate)\n' "$login" "$port"
printf '  user_id          %s\n' "$user_id"
printf '  Certificate      %s/client/client.crt   key: %s/client/client.key\n' "$shown" "$shown"
printf '  Fingerprint      sha256-%s\n' "$fp"
printf '\n'
printf 'The lookup answer for your key:\n'
cat "$dir/client/lookup.json"
printf '\n\n'
printf 'Look it up yourself:\n'
printf '  curl --resolve %s:%s:127.0.0.1 --cacert %s/tls/public.crt \\\n' "$public" "$port" "$shown"
printf '    https://%s:%s/v1/keys/sha256-%s\n' "$public" "$port" "$fp"
printf '  curl --resolve %s:%s:127.0.0.1 --cacert %s/tls/public.crt \\\n' "$public" "$port" "$shown"
printf '    https://%s:%s/v1/identities/%s\n' "$public" "$port" "$user_id"
printf '\n'
printf 'Stop and remove everything: scripts/quickstart.sh --down\n'
exit 0
fi

# --down: the teardown.
say "teardown"
if [ -d "$dir" ]; then
  case "$dir" in
    */state) ;;
    *) [ -f "$dir/port" ] || fail 2 "refusing to remove $dir: it does not end in /state and holds no file port" ;;
  esac
fi
if [ -f "$dir/secrets/db-password" ]; then
  QS_DB_PASSWORD="$(cat "$dir/secrets/db-password")"
else
  QS_DB_PASSWORD="placeholder"
fi
export QS_DB_PASSWORD
# doc: teardown
docker compose -p "$project" -f "$compose" down -v --remove-orphans
rm -rf "$dir"
echo "removed the quickstart containers, volume and $dir"
exit 0
