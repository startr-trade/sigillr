#!/usr/bin/env bash
# Checks the reference deployment on kind (FEAT-023), after `make kind-up` and the kind env's apply:
#   kind_deploy_rolls_out_after_migration: the migration Job completed before the Deployment's pod
#     started, and /readyz answers through 127.0.0.1:8443.
#
#   scripts/kind-smoke.sh              the checks above
#   scripts/kind-smoke.sh --rollback   also rehearse a rollback (B-073): apply the previous tag
#                                      (ROLLBACK_TAG, default dev-prev, loaded from the dev image),
#                                      check it serves, then apply IMAGE_TAG (default dev) again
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

check_rollout "$tag"

if [ "${1:-}" = "--rollback" ]; then
  docker tag "ghcr.io/startr-trade/sigillr:$tag" "ghcr.io/startr-trade/sigillr:$prev"
  kind load docker-image "ghcr.io/startr-trade/sigillr:$prev" --name sigillr
  tofu -chdir="$env_dir" apply -auto-approve -var "image_tag=$prev"
  check_rollout "$prev"
  tofu -chdir="$env_dir" apply -auto-approve -var "image_tag=$tag"
  check_rollout "$tag"
  echo "kind-smoke: rollback to $prev and forward to $tag rehearsed"
fi

echo "kind-smoke: passed"
