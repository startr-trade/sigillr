#!/usr/bin/env bash
# Names Sigillr as an OIDC issuer of the local Fulcio (FEAT-025): one entry in the fulcio-config
# ConfigMap (type username, subject domain sigillr.localhost, the kind CA inline), and a hostAlias
# so Fulcio reaches https://sigillr.localhost:8443 at the ClusterIP of sigillr/sigillr-nodeport.
# Fulcio reads its config only at start, so this rolls a new revision and waits for it.
#   configure-fulcio.sh <client_id>    the OIDC client cosign signs in as
# up.sh runs it with `sigstore`, the client of the stack's clients file (DEF-046): Fulcio checks
# aud against client-id.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

client_id="${1:?usage: configure-fulcio.sh <client_id>}"
[[ "$client_id" =~ ^[A-Za-z0-9._~-]+$ ]] || fail "configure-fulcio: unexpected client id"
[ -s "$state/ca.pem" ] || fail "configure-fulcio: no .sigstore/ca.pem (run make sigstore-up)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

k -n fulcio-system get cm fulcio-config -o jsonpath='{.data.config\.yaml}' >"$work/current.yaml"
grep -q '^oidc-issuers:$' "$work/current.yaml" || fail "configure-fulcio: no oidc-issuers in fulcio-config"
{
  echo "  # sigillr-begin"
  echo "  https://sigillr.localhost:8443:"
  echo "    issuer-url: https://sigillr.localhost:8443"
  echo "    client-id: $client_id"
  echo "    type: username"
  echo "    subject-domain: sigillr.localhost"
  echo "    ca-cert: |"
  sed 's/^/      /' "$state/ca.pem"
  echo "  # sigillr-end"
} >"$work/entry.yaml"
sed '/^  # sigillr-begin$/,/^  # sigillr-end$/d' "$work/current.yaml" |
  sed "/^oidc-issuers:\$/r $work/entry.yaml" >"$work/config.yaml"
k -n fulcio-system create configmap fulcio-config \
  --from-file=config.yaml="$work/config.yaml" --dry-run=client -o yaml >"$work/cm.yaml"
run fulcio-config k apply -f "$work/cm.yaml"

ip="$(k -n sigillr get svc sigillr-nodeport -o jsonpath='{.spec.clusterIP}')"
[ -n "$ip" ] || fail "configure-fulcio: no ClusterIP for sigillr/sigillr-nodeport"
sum="$(sha256sum "$work/config.yaml" | cut -c1-64)"
patch="$(jq -cn --arg ip "$ip" --arg sum "$sum" '{spec: {template: {
  metadata: {annotations: {"sigillr.dev/config-sha256": $sum}},
  spec: {hostAliases: [{ip: $ip, hostnames: ["sigillr.localhost"]}]}}}}')"
run fulcio-config k -n fulcio-system patch ksvc fulcio --type merge -p "$patch"

rolled() {
  local s
  s="$(k -n fulcio-system get ksvc fulcio -o json)"
  jq -e '.status.observedGeneration == .metadata.generation and
    .status.latestReadyRevisionName == .status.latestCreatedRevisionName' <<<"$s" >/dev/null
}
retry 90 2 rolled || fail "configure-fulcio: Fulcio's new revision did not become ready in 3 min"
run fulcio-config k -n fulcio-system wait --for=condition=Ready ksvc/fulcio --timeout=3m
retry 30 2 revision_pod fulcio-system fulcio >/dev/null || fail "configure-fulcio: no running Fulcio pod"
forward fulcio fulcio-system fulcio 5555 5555
answers 5555 /api/v2/configuration || fail "configure-fulcio: Fulcio does not answer on $host_ip:5555"
ok "Fulcio trusts https://sigillr.localhost:8443 for client $client_id (revision $(k -n fulcio-system get ksvc fulcio -o jsonpath='{.status.latestReadyRevisionName}'))"
