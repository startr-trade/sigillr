#!/usr/bin/env bash
# Stops the local Sigstore test's port-forwards and deletes its kind cluster (FEAT-025).
# Safe when nothing is running. Leaves .sigstore/bin (the pinned cosign) and the logs.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
state="$root/.sigstore"
cluster=sigillr-sigstore
mkdir -p "$state"

if [ -f "$state/pids" ]; then
  while read -r pid; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done <"$state/pids"
  rm -f "$state/pids"
fi
echo "OK: port-forwards stopped"

if kind get clusters 2>/dev/null | grep -qx "$cluster"; then
  kind delete cluster --name "$cluster" >"$state/down.log" 2>&1 || {
    echo "FAIL: kind delete cluster $cluster (see .sigstore/down.log)"
    exit 1
  }
fi
rm -f "$state/env" "$state/kubeconfig" "$state"/tofu.tfstate*
echo "OK: cluster $cluster deleted"
