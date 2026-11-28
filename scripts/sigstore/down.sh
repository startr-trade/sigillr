#!/usr/bin/env bash
# Stops the local Sigstore test's port-forwards and deletes its kind cluster (FEAT-025), with the
# pinned kind (.sigstore/bin/kind, else kind on PATH) and the test's own kubeconfig.
# Safe when nothing is running. Keeps .sigstore/bin, .sigstore/dl and the logs.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
state="$root/.sigstore"
cluster=sigillr-sigstore
mkdir -p "$state"

kind="$state/bin/kind"
[ -x "$kind" ] || kind=kind

if [ -f "$state/pids" ]; then
  while read -r _ pid; do
    if [ -n "$pid" ]; then
      pkill -TERM -P "$pid" 2>/dev/null || true
      kill -- "-$pid" 2>/dev/null || true
      kill "$pid" 2>/dev/null || true
    fi
  done <"$state/pids"
  rm -f "$state/pids"
fi
echo "OK: port-forwards stopped"

if command -v "$kind" >/dev/null 2>&1 && "$kind" get clusters 2>/dev/null | grep -qx "$cluster"; then
  "$kind" delete cluster --name "$cluster" --kubeconfig "$state/kubeconfig" >"$state/down.log" 2>&1 || {
    echo "FAIL: kind delete cluster $cluster (see .sigstore/down.log)"
    exit 1
  }
fi
rm -rf "${state:?}/env" "$state/kubeconfig" "$state"/tofu.tfstate* "$state/dcr-token" "$state/ca.pem" \
  "$state/signing_config.json" "$state/root.json" "${state:?}/home" "${state:?}/keys"
echo "OK: cluster $cluster deleted"
