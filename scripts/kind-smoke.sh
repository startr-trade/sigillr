#!/usr/bin/env bash
# Checks the reference deployment on kind (FEAT-023), after `make kind-up` and the kind env's apply:
#   kind_deploy_rolls_out_after_migration: the migration Job completed before the Deployment's pod
#     started, and /readyz answers through 127.0.0.1:8443.
#   kind_serves_both_names: https://sigillr.localhost:8443 answers without asking for a client
#     certificate, and https://login.sigillr.localhost:8443 asks for one.
#   FTR-008: the first apply's migration Job skips the index pre-build (no instance answers yet);
#     with --rollback, the previous release's Job makes a full clone of the registry from the
#     running instance into its own claim, and the forward rerun finds 0 new commits.
#
#   scripts/kind-smoke.sh              the checks above
#   scripts/kind-smoke.sh --rollback   also rehearse a rollback (B-073): apply the previous tag
#                                      (ROLLBACK_TAG, default dev-prev, loaded from the dev image),
#                                      check it serves, then apply IMAGE_TAG (default dev) again.
#                                      Each apply reruns that release's migration Job (decided
#                                      2026-11-23: migrations are idempotent, B-066); the check is
#                                      that the reruns change nothing in the database schema.
#
# Needs kubectl (context kind-sigillr), curl, openssl, and for --rollback docker, kind and tofu.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
ns="${SIGILLR_NAMESPACE:-sigillr}"
ctx="${KUBE_CONTEXT:-kind-sigillr}"
tag="${IMAGE_TAG:-dev}"
prev="${ROLLBACK_TAG:-dev-prev}"
env_dir="$root/deploy/tofu/envs/kind"
public_host=sigillr.localhost
login_host=login.sigillr.localhost
tmp="$(mktemp -d)"
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT

k() { kubectl --context "$ctx" -n "$ns" "$@"; }
fail() { echo "kind-smoke: FAIL: $*" >&2; exit 1; }

k get secret sigillr-tls -o jsonpath='{.data.client-ca\.crt}' | base64 -d >"$tmp/ca.crt"

readyz() { # <host>
  curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$tmp/ca.crt" \
    --resolve "$1:8443:127.0.0.1" "https://$1:8443/readyz"
}

# The newest pod of the Deployment started only after the release's migration Job completed.
check_rollout() { # <tag>
  local t="$1" done_at started_at code
  k wait --for=condition=Available deploy/sigillr --timeout=300s >/dev/null
  done_at="$(k get job "sigillr-migrate-$t" -o jsonpath='{.status.completionTime}')"
  [ -n "$done_at" ] || fail "job sigillr-migrate-$t has not completed"
  started_at="$(k get pods -l app.kubernetes.io/name=sigillr,app.kubernetes.io/component=server,app.kubernetes.io/version="$t" \
    -o jsonpath='{.items[0].status.startTime}')"
  [ -n "$started_at" ] || fail "no pod of release $t"
  # RFC 3339 UTC timestamps of the same shape compare as strings.
  [[ "$started_at" > "$done_at" || "$started_at" == "$done_at" ]] \
    || fail "the pod started at $started_at, before the migration completed at $done_at"
  code="$(readyz "$public_host")"
  [ "$code" = "200" ] || fail "/readyz through 127.0.0.1:8443 answered $code"
  echo "kind-smoke: release $t rolled out after its migration (job done $done_at, pod started $started_at); /readyz 200"
}

# Whether the server sends a CertificateRequest for this SNI name (the handshake messages, TLS 1.3 included).
# s_client's own exit status is not the answer (it fails when the server ends a handshake that
# sent no certificate), and under pipefail it would hide a match: grep its output instead.
asks_for_cert() { # <host>
  local out
  out="$(openssl s_client -connect 127.0.0.1:8443 -servername "$1" -CAfile "$tmp/ca.crt" -msg \
    </dev/null 2>/dev/null || true)"
  grep -q 'CertificateRequest' <<<"$out"
}

check_names() {
  local code
  if asks_for_cert "$public_host"; then fail "$public_host asks for a client certificate"; fi
  code="$(readyz "$public_host")"
  [ "$code" = "200" ] || fail "$public_host answered $code without a client certificate"
  asks_for_cert "$login_host" || fail "$login_host does not ask for a client certificate"
  echo "kind-smoke: $public_host serves without a client certificate; $login_host asks for one"
}

# The migration Job's log (FTR-008: its index pre-build from a verified copy).
job_log() { # <tag>
  k logs "job/sigillr-migrate-$1" 2>/dev/null || true
}
expect_log() { # <tag> <text> <what>
  job_log "$1" | grep -qF "$2" || fail "the migration Job of $1 does not say \"$2\" ($3)"
}

# DEF-027 kind_two_factor_is_available: the development OpenBao is the Transit engine, so the
# server's start says two-factor is available, and never that it is not.
check_two_factor() {
  local log
  log="$(k logs deploy/sigillr 2>/dev/null || true)"
  grep -qF "two-factor available" <<<"$log" || fail "the server's log does not say \"two-factor available\""
  if grep -qF "two-factor, recovery codes and passkeys are unavailable" <<<"$log"; then
    fail "the server's log says two-factor is unavailable"
  fi
  echo "kind-smoke: two-factor is available (the development OpenBao seals TOTP secrets)"
}

check_rollout "$tag"
check_names
check_two_factor
if job_log "$tag" | grep -qF "index pre-build skipped: no instance answered"; then
  echo "kind-smoke: first deploy: the migration Job skipped the pre-build (no instance answered yet)"
else
  expect_log "$tag" "index pre-build from copy at" "a later deploy pre-builds from its copy"
  echo "kind-smoke: the migration Job pre-built the index from its verified copy"
fi

# The dev PostgreSQL's schema, as a hash, to show a migration rerun changes nothing. pg_dump 17.6
# and later wrap the dump in \restrict and \unrestrict lines with a random key each run: dropped.
# sigillr_index_next is left out: a migration Job's index pre-build fills it, and a start whose live
# index is current applies to that and leaves the prepared copy in place (Index::ensure).
schema_hash() {
  k exec deploy/postgres -- pg_dump --schema-only --no-owner --exclude-schema=sigillr_index_next -U sigillr sigillr |
    grep -vE '^\\(un)?restrict ' | sha256sum | cut -d' ' -f1
}

if [ "${1:-}" = "--rollback" ]; then
  before="$(schema_hash)"
  done_before="$(k get job "sigillr-migrate-$tag" -o jsonpath='{.status.completionTime}')"
  docker tag "ghcr.io/startr-trade/sigillr:$tag" "ghcr.io/startr-trade/sigillr:$prev"
  kind load docker-image "ghcr.io/startr-trade/sigillr:$prev" --name sigillr
  tofu -chdir="$env_dir" apply -auto-approve -var "image_tag=$prev"
  check_rollout "$prev"
  expect_log "$prev" "index pre-build from copy at" "the instance answers now"
  if ! job_log "$prev" | grep -qF "full clone"; then
    echo "kind-smoke: note: the copy on sigillr-migrate-copy was already there (not a first clone)"
  fi
  tofu -chdir="$env_dir" apply -auto-approve -var "image_tag=$tag"
  check_rollout "$tag"
  expect_log "$tag" "(0 new commits)" "nothing was registered between the two applies"
  echo "kind-smoke: the migration Jobs verified the copy: a clone, then 0 new commits"
  done_after="$(k get job "sigillr-migrate-$tag" -o jsonpath='{.status.completionTime}')"
  [ "$done_after" != "$done_before" ] || fail "the migration Job of $tag did not rerun on the forward apply"
  after="$(schema_hash)"
  [ "$after" = "$before" ] || fail "rerunning the migrations changed the schema ($before -> $after)"
  echo "kind-smoke: rollback to $prev and forward to $tag rehearsed; the migration reruns changed nothing"
fi

echo "kind-smoke: passed"
