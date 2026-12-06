#!/usr/bin/env bash
# Starts the local Sigstore stack and Sigillr on kind (FEAT-025):
#   Knative Serving + Kourier, Sigstore's scaffolding (Rekor v2, Fulcio, CT log, TSA, TUF) and the
#   Sigillr kind env of FEAT-023, then port-forwards on loopback (SIGSTORE_HOST_IP, default 127.0.0.1) and a cosign home of its own.
# Idempotent: a rerun reuses a running cluster and only redoes the image load, Sigillr, the
# port-forwards, cosign and .sigstore/env. One OK:/FAIL: line per step; logs in .sigstore/<step>.log.
# Needs docker, kubectl, tofu, openssl, jq and curl; `make image` first.
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

image=ghcr.io/startr-trade/sigillr:dev
kind_env="$root/deploy/tofu/envs/kind"
# $host_ip (lib.sh): the kind mapping keeps port 8443, which is part of the issuer URL.

# 1. Preflight.
for tool in docker kubectl tofu openssl jq curl sha256sum base64; do
  command -v "$tool" >/dev/null 2>&1 || fail "preflight: $tool is not on PATH"
done
docker image inspect "$image" >/dev/null 2>&1 || fail "preflight: no image $image: run make image first"
free_kb="$(df -Pk "$root" | awk 'NR==2 {print $4}')"
[ "$free_kb" -ge $((8 * 1024 * 1024)) ] || fail "preflight: under 8 GB free on $(df -P "$root" | awk 'NR==2 {print $6}')"
if docker ps --format '{{.Names}} {{.Ports}}' | grep -E "($host_ip|0\.0\.0\.0):8443->" | grep -vq "^$cluster-control-plane "; then
  fail "preflight: $host_ip:8443 is taken by another container (make kind-down, or SIGSTORE_HOST_IP=127.0.0.2)"
fi
"$here/fetch.sh" >>"$state/fetch.log" 2>&1 || { tail -n 5 "$state/fetch.log"; fail "fetch (see .sigstore/fetch.log)"; }
ok "preflight and pinned downloads"

# 2. Cluster.
if ! "$KIND_BIN" get clusters 2>/dev/null | grep -qx "$cluster"; then
  rm -f "$kc"
  sed "s/listenAddress: \"127.0.0.1\"/listenAddress: \"$host_ip\"/" "$here/kind.yaml" >"$state/kind.yaml"
  run cluster "$KIND_BIN" create cluster --name "$cluster" --config "$state/kind.yaml" \
    --image "$KIND_NODE_IMAGE" --kubeconfig "$kc" --wait 5m
  run cluster kubectl --kubeconfig "$kc" config rename-context "kind-$cluster" kind-sigillr
fi
[ -f "$kc" ] || run cluster "$KIND_BIN" export kubeconfig --name "$cluster" --kubeconfig "$kc"
if kubectl --kubeconfig "$kc" config get-contexts -o name | grep -qx "kind-$cluster"; then
  run cluster kubectl --kubeconfig "$kc" config rename-context "kind-$cluster" kind-sigillr
fi
versions="$(k version -o json)"
cmin="$(jq -r '.clientVersion.minor' <<<"$versions" | tr -dc 0-9)"
smin="$(jq -r '.serverVersion.minor' <<<"$versions" | tr -dc 0-9)"
[ $((cmin - smin)) -le 1 ] && [ $((smin - cmin)) -le 1 ] ||
  fail "cluster: kubectl 1.$cmin is more than one minor from the server's 1.$smin"
ok "cluster $cluster (Kubernetes 1.$smin, kubectl 1.$cmin)"

# 3. The image under test.
run load "$KIND_BIN" load docker-image "$image" --name "$cluster"
ok "loaded $image"

# Whether every scaffolding Knative Service is Ready (a running stack: skip steps 4 to 10).
stack_ready() {
  local want=6 got
  got="$(k get ksvc -A -o json 2>/dev/null | jq '[.items[] | select(.status.conditions // [] |
    any(.type == "Ready" and .status == "True"))] | length')" || return 1
  [ "${got:-0}" -ge "$want" ]
}

# wait_jobs <ns> <timeout>: the namespace's Jobs complete, if it has any left.
wait_jobs() {
  if k -n "$1" get job -o name 2>/dev/null | grep -q .; then
    k -n "$1" wait --for=condition=Complete job --all --timeout="$2"
  fi
}

# subst <file> <placeholder=value>…: the manifest with each <placeholder> replaced.
subst() {
  local file="$1" args=() pair
  shift
  for pair in "$@"; do args+=(-e "s|<${pair%%=*}>|${pair#*=}|g"); done
  sed "${args[@]}" "$file"
}

if stack_ready; then
  ok "Knative and scaffolding already running"
else
  dl="$state/dl"
  # 4. Knative Serving and Kourier.
  run knative k apply -f "$dl/serving-crds.yaml"
  run knative k wait --for=condition=Established crd --all --timeout=2m
  run knative k apply -f "$dl/serving-core.yaml"
  run knative k apply -f "$dl/kourier.yaml"
  run knative retry 60 2 k -n knative-serving patch configmap/config-network --type merge \
    -p '{"data":{"ingress.class":"kourier.ingress.networking.knative.dev"}}'
  for ns in knative-serving kourier-system; do
    for d in $(k -n "$ns" get deploy -o name); do
      run knative k -n "$ns" rollout status --timeout 5m "$d"
    done
  done
  run knative retry 60 2 k -n knative-serving patch configmap/config-features --type merge \
    -p '{"data":{"kubernetes.podspec-fieldref":"enabled","kubernetes.podspec-volumes-emptydir":"enabled","multicontainer":"enabled","kubernetes.podspec-persistent-volume-claim":"enabled","kubernetes.podspec-persistent-volume-write":"enabled","kubernetes.podspec-hostaliases":"enabled"}}'
  run knative retry 60 2 k -n knative-serving patch configmap/config-autoscaler --type merge \
    -p '{"data":{"min-scale":"1","max-scale":"1"}}'
  ok "Knative Serving and Kourier $KNATIVE_VERSION"

  # 5. Keys, as scaffolding's setup-scaffolding-from-release.sh makes them; deleted on exit.
  mkdir -p "$state/keys"
  chmod 0700 "$state/keys"
  keys="$(mktemp -d "$state/keys/XXXXXX")"
  trap 'rm -rf "$keys"' EXIT
  b64() { base64 -w0 <"$1"; }
  rekor_pw="$(openssl rand -hex 16)"
  run keys openssl genpkey -algorithm ed25519 -out "$keys/rekor.pem"
  run keys openssl pkey -in "$keys/rekor.pem" -out "$keys/rekor.pub" -pubout
  fulcio_pw="$(openssl rand -hex 16)"
  openssl ecparam -name prime256v1 -genkey 2>>"$state/keys.log" |
    openssl pkcs8 -topk8 -passout "pass:$fulcio_pw" -out "$keys/fulcio.pem" 2>>"$state/keys.log" ||
    fail "keys: fulcio key"
  run keys openssl req -x509 -new -key "$keys/fulcio.pem" -out "$keys/fulcio.crt" -sha256 -days 10 \
    -subj "/O=test/CN=fulcio.scaffolding.test" -passin "pass:$fulcio_pw"
  run keys openssl ecparam -name prime256v1 -genkey -noout -out "$keys/ctlog.pem"
  run keys openssl ec -in "$keys/ctlog.pem" -pubout -out "$keys/ctlog.pub"
  ok "keys for Rekor, Fulcio and the CT log"

  # 6. Rekor v2.
  subst "$dl/release-rekor-tiles.yaml" "private-placeholder=$(b64 "$keys/rekor.pem")" \
    "public-placeholder=$(b64 "$keys/rekor.pub")" \
    "password-placeholder=$(printf '%s' "$rekor_pw" | base64 -w0)" >"$keys/rekor.yaml"
  run rekor k apply -f "$keys/rekor.yaml"
  run rekor wait_jobs rekor-system 5m
  run rekor k -n rekor-system wait --for=condition=Ready ksvc/rekor --timeout=5m
  ok "Rekor v2"

  # 7. Fulcio.
  subst "$dl/release-fulcio.yaml" "private-placeholder=$(b64 "$keys/fulcio.pem")" \
    "cert-placeholder=$(b64 "$keys/fulcio.crt")" \
    "password-placeholder=$(printf '%s' "$fulcio_pw" | base64 -w0)" >"$keys/fulcio.yaml"
  run fulcio k apply -f "$keys/fulcio.yaml"
  run fulcio wait_jobs fulcio-system 5m
  run fulcio k -n fulcio-system wait --for=condition=Ready ksvc/fulcio --timeout=5m
  run fulcio k -n fulcio-system wait --for=condition=Ready ksvc/fulcio-grpc --timeout=5m
  ok "Fulcio"

  # 8. The CT log.
  subst "$dl/release-ctlog.yaml" "private-placeholder=$(b64 "$keys/ctlog.pem")" \
    "public-placeholder=$(b64 "$keys/ctlog.pub")" "cert-placeholder=$(b64 "$keys/fulcio.crt")" \
    >"$keys/ctlog.yaml"
  run ctlog k apply -f "$keys/ctlog.yaml"
  run ctlog wait_jobs ctlog-system 5m
  run ctlog k -n ctlog-system wait --for=condition=Ready ksvc/ctlog --timeout=2m
  ok "CT log"

  # 9. The timestamp authority.
  run tsa k apply -f "$dl/release-tsa.yaml"
  run tsa wait_jobs tsa-system 5m
  run tsa k -n tsa-system wait --for=condition=Ready ksvc/tsa --timeout=2m
  ok "TSA"

  # 10. TUF, from the components' public parts.
  run tuf k apply -f "$dl/release-tuf.yaml"
  for pair in ctlog-system/ctlog-public-key fulcio-system/fulcio-pub-key rekor-system/rekor-pub-key \
    tsa-system/tsa-cert-chain; do
    k -n "${pair%%/*}" get secret "${pair#*/}" -o yaml |
      sed -e '/creationTimestamp:/d' -e '/uid:/d' -e '/resourceVersion:/d' \
        -e 's/namespace: .*/namespace: tuf-system/' >"$keys/copy.yaml"
    run tuf k apply -f "$keys/copy.yaml"
  done
  run tuf wait_jobs tuf-system 4m
  run tuf k -n tuf-system wait --for=condition=Ready ksvc/tuf --timeout=2m
  ok "TUF"
fi
k -n tuf-system get secret tuf-root -o jsonpath='{.data.root}' | base64 -d >"$state/root.json"
[ -s "$state/root.json" ] || fail "tuf: no root in secret tuf-system/tuf-root"

# 11. Sigillr, through FEAT-023's kind env with this cluster's kubeconfig and its own state.
run sigillr tofu -chdir="$kind_env" init -input=false
# The registration-token hash is set on the Deployment after the apply (below); take it off first,
# or the provider finds an env entry it did not write and fails the apply on a rerun.
if k -n sigillr get deploy sigillr >/dev/null 2>&1 &&
  k -n sigillr set env deploy/sigillr --list | grep -q '^SIGILLR_DCR_INITIAL_TOKEN_HASHES='; then
  run sigillr k -n sigillr set env deploy/sigillr SIGILLR_DCR_INITIAL_TOKEN_HASHES-
fi
# DEF-046 and DEF-048: likewise the clients file's and the Sigstore roots' env entries, volumes and
# mounts (added below).
if k -n sigillr get deploy sigillr >/dev/null 2>&1; then
  for var in SIGILLR_CLIENTS_FILE SIGILLR_SIGSTORE_ROOTS; do
    if k -n sigillr set env deploy/sigillr --list | grep -q "^$var="; then
      run sigillr k -n sigillr set env deploy/sigillr "$var-"
    fi
  done
  unpatch="$(k -n sigillr get deploy sigillr -o json | jq -c '.spec.template.spec as $s | [
    ($s.containers[0].volumeMounts // [] | to_entries | map(select(.value.name | IN("sigillr-clients", "sigillr-sigstore-roots"))) | reverse[] |
      {op: "remove", path: "/spec/template/spec/containers/0/volumeMounts/\(.key)"}),
    ($s.volumes // [] | to_entries | map(select(.value.name | IN("sigillr-clients", "sigillr-sigstore-roots"))) | reverse[] |
      {op: "remove", path: "/spec/template/spec/volumes/\(.key)"})]')"
  if [ "$unpatch" != "[]" ]; then
    run sigillr k -n sigillr patch deploy sigillr --type json -p "$unpatch"
  fi
fi
run sigillr tofu -chdir="$kind_env" apply -auto-approve -input=false -state="$state/tofu.tfstate" \
  -var image_tag=dev -var kubeconfig_path="$kc"
run sigillr k -n sigillr wait --for=condition=Available deploy/sigillr --timeout=300s
umask 077
if [ ! -s "$state/dcr-token" ]; then
  printf 'sgr_iat_%s' "$(openssl rand 32 | base64 -w0 | tr '+/' '-_' | tr -d '=')" >"$state/dcr-token"
fi
umask 022
dcr_hash="$(tr -d '\n' <"$state/dcr-token" | sha256sum | cut -c1-64)"
# DEF-046: the operator's clients file, with cosign's public client `sigstore`: a loopback
# redirect on any port, the code grant only, and exempt from DPoP (ADR-0047), since cosign's
# sign-in sends no proof. Mounted read-only at /etc/sigillr/clients.yaml.
cat >"$state/clients.yaml" <<'YAML'
clients:
  - client_id: sigstore
    client_name: Sigstore
    client_type: public
    token_endpoint_auth_method: none
    redirect_uris: [http://127.0.0.1/auth/callback]
    grant_types: [authorization_code]
    dpop_exempt: true
YAML
k -n sigillr create configmap sigillr-clients --from-file=clients.yaml="$state/clients.yaml" \
  --dry-run=client -o yaml >"$state/clients-cm.yaml"
run sigillr k apply -f "$state/clients-cm.yaml"
run sigillr k -n sigillr patch deploy sigillr --type json -p '[
  {"op": "add", "path": "/spec/template/spec/volumes/-",
   "value": {"name": "sigillr-clients", "configMap": {"name": "sigillr-clients"}}},
  {"op": "add", "path": "/spec/template/spec/containers/0/volumeMounts/-",
   "value": {"name": "sigillr-clients", "mountPath": "/etc/sigillr", "readOnly": true}}]'
run sigillr k -n sigillr set env deploy/sigillr "SIGILLR_DCR_INITIAL_TOKEN_HASHES=$dcr_hash" \
  SIGILLR_CLIENTS_FILE=/etc/sigillr/clients.yaml
run sigillr k -n sigillr rollout status deploy/sigillr --timeout=5m
k -n sigillr get secret sigillr-tls -o jsonpath='{.data.client-ca\.crt}' | base64 -d >"$state/ca.pem"
[ -s "$state/ca.pem" ] || fail "sigillr: no client-ca.crt in secret sigillr/sigillr-tls"
ok "Sigillr at https://sigillr.localhost:8443 via $host_ip (client registration enabled, client sigstore)"

# 12. Port-forwards on $host_ip, to the pods of the latest ready revisions.
forward fulcio fulcio-system fulcio 5555 5555
forward rekor rekor-system rekor 3000 3000
forward tsa tsa-system tsa 3001 3000
forward tuf tuf-system tuf 8081 8080
answers 5555 /api/v2/configuration || fail "port-forward: Fulcio does not answer on $host_ip:5555"
answers 3000 / || fail "port-forward: Rekor does not answer on $host_ip:3000"
answers 3001 / || fail "port-forward: the TSA does not answer on $host_ip:3001"
answers 8081 /root.json || fail "port-forward: TUF does not answer on $host_ip:8081"
ok "port-forwards: Fulcio 5555, Rekor 3000, TSA 3001, TUF 8081"

# 13. DEF-048: Sigillr trusts the local Fulcio's chain, so POST /v1/sigstore/resolve answers for the
# certificates it issues.
curl -fsS "http://$host_ip:5555/api/v2/trustBundle" | jq -r '.chains[].certificates[]' \
  >"$state/fulcio-roots.pem" || fail "fulcio: no trust bundle on $host_ip:5555"
grep -q 'BEGIN CERTIFICATE' "$state/fulcio-roots.pem" || fail "fulcio: the trust bundle holds no certificate"
k -n sigillr create configmap sigillr-sigstore-roots --from-file=roots.pem="$state/fulcio-roots.pem" \
  --dry-run=client -o yaml >"$state/sigstore-roots-cm.yaml"
run sigillr k apply -f "$state/sigstore-roots-cm.yaml"
run sigillr k -n sigillr patch deploy sigillr --type json -p '[
  {"op": "add", "path": "/spec/template/spec/volumes/-",
   "value": {"name": "sigillr-sigstore-roots", "configMap": {"name": "sigillr-sigstore-roots"}}},
  {"op": "add", "path": "/spec/template/spec/containers/0/volumeMounts/-",
   "value": {"name": "sigillr-sigstore-roots", "mountPath": "/etc/sigillr-sigstore", "readOnly": true}}]'
run sigillr k -n sigillr set env deploy/sigillr SIGILLR_SIGSTORE_ROOTS=/etc/sigillr-sigstore/roots.pem
run sigillr k -n sigillr rollout status deploy/sigillr --timeout=5m
ok "Sigillr resolves certificates of the local Fulcio (.sigstore/fulcio-roots.pem)"

# 14. Fulcio trusts Sigillr as an OIDC issuer for the client sigstore (DEF-046).
"$here/configure-fulcio.sh" sigstore

# 15. cosign's own home, signing config (naming Sigillr as the OIDC provider) and trusted root.
"$here/cosign.sh"

# 16. The test's environment. Keys avoid cosign's own variable names (TUF_ROOT, TUF_MIRROR).
umask 077
cat >"$state/env" <<EOF
SIGILLR_ISSUER=https://sigillr.localhost:8443
SIGSTORE_HOST_IP=$host_ip
SIGILLR_HOST_ADDR=$host_ip:8443
LOCAL_FULCIO_URL=http://$host_ip:5555
LOCAL_REKOR_URL=http://$host_ip:3000
LOCAL_TSA_URL=http://$host_ip:3001/api/v1/timestamp
LOCAL_TUF_MIRROR=http://$host_ip:8081
LOCAL_TUF_ROOT_JSON=$state/root.json
COSIGN_BIN=$COSIGN_BIN
COSIGN_HOME=$state/home
SIGNING_CONFIG=$state/signing_config.json
OIDC_CLIENT_ID=sigstore
CA_PEM=$state/ca.pem
DCR_TOKEN_FILE=$state/dcr-token
KUBECONFIG_FILE=$kc
EOF
umask 022
ok "stack up; environment in .sigstore/env"
