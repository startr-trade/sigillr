# Shared by the local Sigstore test's scripts (FEAT-025); sourced, not run.
# shellcheck shell=bash
# shellcheck disable=SC2034 # used by the scripts that source this file

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
here="$root/scripts/sigstore"
state="$root/.sigstore"
cluster=sigillr-sigstore
kc="$state/kubeconfig"
mkdir -p "$state"
# shellcheck source=versions.env
. "$here/versions.env"

# The loopback address the kind port mapping and the port-forwards listen on: 127.0.0.1 unless
# another process holds one of their ports there (any 127.x keeps them on the machine, B-070).
# A later script (configure-fulcio.sh, run by the test) keeps the address up.sh chose.
if [ -z "${SIGSTORE_HOST_IP:-}" ] && [ -f "$state/env" ]; then
  SIGSTORE_HOST_IP="$(sed -n 's/^SIGSTORE_HOST_IP=//p' "$state/env")"
fi
host_ip="${SIGSTORE_HOST_IP:-127.0.0.1}"
[[ "$host_ip" =~ ^127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || {
  echo "FAIL: SIGSTORE_HOST_IP must be a 127.x loopback address"
  exit 1
}

KIND_BIN="$state/bin/kind"
COSIGN_BIN="$state/bin/cosign"

ok() { echo "OK: $*"; }
fail() {
  echo "FAIL: $*"
  exit 1
}

# kubectl against the test cluster only (its own kubeconfig; the context renamed to kind-sigillr).
k() { kubectl --kubeconfig "$kc" --context kind-sigillr "$@"; }

# run <step> <cmd…>: the command's output goes to .sigstore/<step>.log; on failure the last 20
# lines are shown with the FAIL line.
run() {
  local step="$1"
  shift
  if ! "$@" >>"$state/$step.log" 2>&1; then
    tail -n 20 "$state/$step.log" | sed 's/eyJ[A-Za-z0-9._-]*/<redacted>/g'
    fail "$step: $* (see .sigstore/$step.log)"
  fi
}

# retry <tries> <seconds> <cmd…>
retry() {
  local n="$1" s="$2" i
  shift 2
  for ((i = 1; i <= n; i++)); do
    if "$@"; then return 0; fi
    sleep "$s"
  done
  return 1
}

# The name of the pod serving the latest ready revision of Knative Service <ns>/<svc>.
revision_pod() {
  local ns="$1" svc="$2" rev
  rev="$(k -n "$ns" get ksvc "$svc" -o jsonpath='{.status.latestReadyRevisionName}')"
  [ -n "$rev" ] || return 1
  k -n "$ns" get pod -l "serving.knative.dev/revision=$rev" \
    --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}'
}

# Stops the port-forward recorded as <name> in .sigstore/pids (lines "<name> <pid>").
stop_forward() {
  local name="$1" n p rest=""
  [ -f "$state/pids" ] || return 0
  while read -r n p; do
    if [ "$n" = "$name" ]; then
      # The recorded process may be a wrapper (bgjob run) whose child kubectl has its own
      # process group: stop the children first, then the group and the process.
      pkill -TERM -P "$p" 2>/dev/null || true
      kill -- "-$p" 2>/dev/null || true
      kill "$p" 2>/dev/null || true
    else
      rest+="$n $p"$'\n'
    fi
  done <"$state/pids"
  printf '%s' "$rest" >"$state/pids"
}

# forward <name> <ns> <svc> <local port> <pod port>: a port-forward on $host_ip to the pod of the
# latest ready revision, in its own process group (under `bgjob run $SIGSTORE_BGJOB` when set).
forward() {
  local name="$1" ns="$2" svc="$3" lport="$4" pport="$5" pod
  stop_forward "$name"
  # A forward left over from an earlier run would keep answering for the old pod.
  retry 20 0.5 port_free "$lport" || fail "port-forward: $host_ip:$lport is still in use (an old forward? make sigstore-down)"
  pod="$(revision_pod "$ns" "$svc")" || fail "no running pod for ksvc $ns/$svc"
  local cmd=(kubectl --kubeconfig "$kc" --context kind-sigillr -n "$ns" port-forward
    --address "$host_ip" "pod/$pod" "$lport:$pport")
  if [ -n "${SIGSTORE_BGJOB:-}" ] && command -v bgjob >/dev/null 2>&1; then
    cmd=(bgjob run "$SIGSTORE_BGJOB" "${cmd[@]}")
  fi
  # The port-forward outlives this script, so it must not inherit any descriptor but the three
  # standard ones: a wrapper's lock (heavy, flock, a CI runner's) held open by it would stay held
  # for as long as the forward runs.
  (
    for fd in /proc/"$BASHPID"/fd/*; do
      fd="${fd##*/}"
      if [ "$fd" -gt 2 ] 2>/dev/null; then eval "exec $fd>&-"; fi
    done
    exec setsid "${cmd[@]}"
  ) >"$state/pf-$name.log" 2>&1 </dev/null &
  echo "$name $!" >>"$state/pids"
}

# Whether nothing listens on $host_ip:<port>.
port_free() {
  ! ss -Hltn "sport = :$1" 2>/dev/null | awk '{print $4}' | grep -qE "^($host_ip|0\.0\.0\.0|\*|\[::\]):$1\$"
}

# Waits up to 30 s for http://$host_ip:<port><path> to answer (any HTTP status).
answers() {
  local port="$1" path="${2:-/}"
  retry 30 1 curl -s -o /dev/null --max-time 2 "http://$host_ip:$port$path"
}
