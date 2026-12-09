#!/usr/bin/env bash
# Measures Sigillr on a cluster: the measurement plan of docs/guide/sizing.md (F-01 to F-22) and
# the cluster checks of docs/guide/running.md, "Checking the cluster" (C-1 to C-6).
#
#   SIGILLR_MEASURE_NAMESPACE=sigillr-test scripts/measure-cluster.sh <step> [options]
#
# Needs kubectl and jq, KUBECONFIG from the environment, and a namespace labelled
# sigillr.dev/measure=allowed (never `default`). Each step appends its figures to
# $SIGILLR_MEASURE_OUT/results.tsv (default ./measure-results/<UTC date>-<image tag>) and keeps
# the raw samples beside it, so a figure can be recomputed. Nothing is created outside the
# namespace; `clean` removes what `deploy` applied and leaves the service, PostgreSQL and their
# volumes. `selftest` runs no kubectl: it renders scripts/measure-fixtures/results.tsv and
# compares the report with scripts/measure-fixtures/report.md.
#
# Steps, in the order of a run: check, deploy, start, def-026, lookups, registrations,
# second-factor, handshakes, benches, ftr-025, storage, waits, report, clean (benches-large alone, on its
# own go-ahead: about 1.5 h). One step at a time, with no other heavy job on the node.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"

# judge, bench_ms and figures_from_log (MNT-012: shared with scripts/bench-x86.sh).
# shellcheck source=bench-figures.sh
. "$here/bench-figures.sh"

die() {
	echo "measure-cluster: $*" >&2
	exit 1
}

# ---------------------------------------------------------------------------------------------
# Results file and report (pure: used by every step and by selftest)

# The plan's thresholds and kinds: id, threshold (as the guide states it), gate|record. The
# guide's table is the one statement; this list only lets the script judge a value, and the
# archtest measure_script_covers_every_planned_figure checks the ids against the guide.
COLUMNS_TSV="id	value	unit	threshold	verdict	place	measured_at	commit	note"

# emit ID VALUE UNIT THRESHOLD KIND [NOTE]: one line of results.tsv. KIND gate judges the value;
# KIND record writes `record` and says in the note whether the budget was met.
emit() {
	local id="$1" value="$2" unit="$3" threshold="$4" kind="$5" note="${6:-}" verdict
	if [ "$value" = "" ] || [ "$value" = "-" ]; then
		verdict=fail
		value=-
		note="${note:-no value computed}"
	elif [ "$threshold" = "-" ]; then
		verdict=record
	elif [ "$kind" = gate ]; then
		verdict="$(judge "$value" "$threshold")"
	else
		verdict=record
		if [ "$(judge "$value" "$threshold")" = pass ]; then
			note="${note:+$note; }within budget"
		else
			note="${note:+$note; }over budget"
		fi
	fi
	results_header
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$value" "$unit" "$threshold" \
		"$verdict" "$(place)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(source_commit)" "$note" \
		>>"$out/results.tsv"
	echo "$id $value$unit ($verdict${note:+: $note})"
}

# fail_figure ID REASON: a figure that could not be computed still gets its line.
fail_figure() {
	emit "$1" - - - gate "$2"
}

results_header() {
	mkdir -p "$out"
	[ -s "$out/results.tsv" ] || printf '%s\n' "$COLUMNS_TSV" >"$out/results.tsv"
}

# render RESULTS_TSV: the report as markdown on stdout (selftest compares it byte for byte).
render() {
	awk -F '\t' '
	NR == 1 { next }
	{
		id[NR] = $1; val[NR] = $2; unit[NR] = $3; thr[NR] = $4; ver[NR] = $5
		pl[NR] = $6; at[NR] = $7; com[NR] = $8; note[NR] = $9; n = NR
		if ($5 == "fail") fails++
		if ($5 == "pass") passes++
		if ($5 == "record") records++
		if (first == "" || $7 < first) first = $7
		if ($7 > last) last = $7
	}
	END {
		print "# Sigillr cluster measurements"
		print ""
		printf "Figures from %s to %s. Passed %d, failed %d, recorded %d.\n", first, last, passes + 0, fails + 0, records + 0
		print ""
		print "| Id | Value | Threshold | Verdict | Measured on | Date | Commit | Note |"
		print "|---|---|---|---|---|---|---|---|"
		for (i = 2; i <= n; i++) {
			v = (val[i] == "-") ? "-" : val[i] " " unit[i]
			printf "| %s | %s | %s | %s | %s | %s | %s | %s |\n", id[i], v, thr[i], ver[i], pl[i], substr(at[i], 1, 10), com[i], note[i]
		}
	}' "$1"
}

# ---------------------------------------------------------------------------------------------
# Cluster helpers

ns() {
	printf '%s' "${SIGILLR_MEASURE_NAMESPACE:?set SIGILLR_MEASURE_NAMESPACE}"
}

k() {
	kubectl -n "$(ns)" "$@"
}

# The namespace must be named, not `default`, and labelled for measurement.
guard() {
	command -v kubectl >/dev/null || die "kubectl not found"
	command -v jq >/dev/null || die "jq not found"
	local n label
	n="$(ns)"
	[ "$n" != default ] || die "refusing the default namespace"
	label="$(kubectl get namespace "$n" -o jsonpath='{.metadata.labels.sigillr\.dev/measure}')" ||
		die "namespace $n not found"
	[ "$label" = allowed ] || die "namespace $n lacks the label sigillr.dev/measure=allowed"
}

server_pod() {
	k get pod -l app.kubernetes.io/name=sigillr,app.kubernetes.io/component=server \
		-o jsonpath='{.items[0].metadata.name}'
}

node_name() {
	k get pod "$(server_pod)" -o jsonpath='{.spec.nodeName}'
}

image_tag() {
	k get deploy sigillr -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null |
		sed 's/.*://'
}

# The image's source commit (its OCI revision label is not readable from the cluster; the
# Deployment's version label carries the tag, and the tag names the commit for test builds).
source_commit() {
	if [ -n "${SIGILLR_MEASURE_COMMIT:-}" ]; then
		printf '%s' "$SIGILLR_MEASURE_COMMIT"
	else
		printf '%s' "${cached_tag:=$(image_tag || echo unknown)}"
	fi
}

# `arm64 <node shape> <storage class> pg17-in-namespace`
place() {
	if [ -n "${SIGILLR_MEASURE_PLACE:-}" ]; then
		printf '%s' "$SIGILLR_MEASURE_PLACE"
		return
	fi
	if [ -z "${cached_place:-}" ]; then
		local node arch shape class
		node="$(node_name)"
		arch="$(kubectl get node "$node" -o jsonpath='{.status.nodeInfo.architecture}')"
		shape="$(kubectl get node "$node" -o jsonpath='{.metadata.labels.node\.kubernetes\.io/instance-type}')"
		class="$(k get pvc sigillr-registry -o jsonpath='{.spec.storageClassName}')"
		cached_place="$arch ${shape:-unknown} ${class:-default} pg17-in-namespace"
	fi
	printf '%s' "$cached_place"
}

origin_host() {
	k get configmap sigillr -o jsonpath="{.data.$1}" | sed -E 's#^https://##; s#[:/].*$##'
}

# Runs a command in the load pod.
load() {
	k exec load -c load -- "$@"
}

# The PostgreSQL pod (the operator's, in the namespace) and psql in it.
pg_target() {
	printf '%s' "${SIGILLR_MEASURE_PG:-deploy/postgres}"
}

psql_q() {
	k exec "$(pg_target)" -- psql -U "${SIGILLR_MEASURE_PG_USER:-sigillr}" \
		-d "${SIGILLR_MEASURE_PG_DB:-sigillr}" -At -c "$1"
}

# Cumulative CPU seconds of a pod, from the kubelet summary API (kubectl top is absent).
pod_cpu_seconds() {
	local pod="$1" node
	node="$(k get pod "$pod" -o jsonpath='{.spec.nodeName}')"
	kubectl get --raw "/api/v1/nodes/$node/proxy/stats/summary" >"$out/raw/summary-$(date -u +%s).json"
	kubectl get --raw "/api/v1/nodes/$node/proxy/stats/summary" |
		jq -r --arg ns "$(ns)" --arg pod "$pod" \
			'[.pods[] | select(.podRef.namespace == $ns and .podRef.name == $pod) | .cpu.usageCoreNanoSeconds][0] / 1e9'
}

pod_memory_bytes() {
	local pod="$1" node
	node="$(k get pod "$pod" -o jsonpath='{.spec.nodeName}')"
	kubectl get --raw "/api/v1/nodes/$node/proxy/stats/summary" |
		jq -r --arg ns "$(ns)" --arg pod "$pod" \
			'[.pods[] | select(.podRef.namespace == $ns and .podRef.name == $pod) | .memory.workingSetBytes][0]'
}

# Samples a pod's working set every 10 s into a file until stopped.
sample_memory() {
	local pod="$1" file="$2"
	while :; do
		printf '%s\t%s\n' "$(date -u +%s)" "$(pod_memory_bytes "$pod")" >>"$file"
		sleep 10
	done
}

# percentile P FILE: the P-th percentile of the numbers in FILE (one per line).
percentile() {
	sort -g "$2" | awk -v p="$1" '{ v[NR] = $1 } END {
		if (NR == 0) { print ""; exit }
		i = int((p / 100) * NR + 0.999999); if (i < 1) i = 1; if (i > NR) i = NR
		print v[i]
	}'
}

ms() {
	awk '{ printf "%.1f\n", $1 * 1000 }'
}

# Prometheus queries against the measurement metrics stack, over a port-forward.
prom_up() {
	if [ -z "${prom_pid:-}" ]; then
		k port-forward svc/sigillr-measure-metrics 19090:9090 >"$out/raw/port-forward.log" 2>&1 &
		prom_pid=$!
		trap 'kill "$prom_pid" 2>/dev/null || true' EXIT
		for _ in $(seq 1 30); do
			curl -fsS http://127.0.0.1:19090/-/ready >/dev/null 2>&1 && return 0
			sleep 1
		done
		die "the metrics stack's Prometheus did not answer"
	fi
}

# prom QUERY [TIME]: the first value of an instant query, or empty.
prom() {
	prom_up
	local args=(--data-urlencode "query=$1")
	[ -z "${2:-}" ] || args+=(--data-urlencode "time=$2")
	curl -fsS -G http://127.0.0.1:19090/api/v1/query "${args[@]}" |
		tee -a "$out/raw/prometheus.jsonl" | jq -r '.data.result[0].value[1] // empty'
}

# The window a step ran in, kept for `waits`.
window() {
	printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$out/raw/windows.tsv"
}

# hey_run NAME ARGS…: hey in the load pod, its CSV kept; prints the CSV path.
hey_run() {
	local name="$1"
	shift
	load hey -o csv "$@" >"$out/raw/hey-$name.csv"
	printf '%s' "$out/raw/hey-$name.csv"
}

# p95 in ms of a hey CSV (response-time is column 1, in seconds; status column 7).
hey_p95_ms() {
	tail -n +2 "$1" | cut -d, -f1 >"$1.times"
	percentile 95 "$1.times" | ms
}

hey_errors() {
	tail -n +2 "$1" | awk -F, '$7 !~ /^(200|404)$/ { e++ } END { print e + 0 }'
}

# ---------------------------------------------------------------------------------------------
# Steps

step_check() {
	local through="" audit="" node arch cpu mem
	while [ $# -gt 0 ]; do
		case "$1" in
		--through) through="$2"; shift 2 ;;
		--audit-bucket) audit="$2"; shift 2 ;;
		*) die "check: unknown option $1" ;;
		esac
	done
	node="$(node_name)"
	kubectl describe node "$node" >"$out/raw/node.txt"
	arch="$(kubectl get node "$node" -o jsonpath='{.status.nodeInfo.architecture}')"
	cpu="$(kubectl get node "$node" -o jsonpath='{.status.allocatable.cpu}')"
	mem="$(kubectl get node "$node" -o jsonpath='{.status.allocatable.memory}')"

	# C-1: the load balancer passes mutual TLS with the client's address kept.
	if [ -n "$through" ]; then
		local cert_host code
		cert_host="$(origin_host SIGILLR_CERT_ORIGIN)"
		code="$(load curl -s -o /dev/null -w '%{http_code}' --resolve "$cert_host:443:$through" \
			--cert /work/client.pem --key /work/client.key "https://$cert_host/me" || echo 000)"
		if [ "$code" = 200 ] || [ "$code" = 303 ]; then
			emit C-1 1 ok - record "sign-in through $through answered $code; read the client's address in the service's debug log"
		else
			emit C-1 0 ok =1 gate "sign-in through $through answered $code"
		fi
	else
		emit C-1 - - - record "skipped: no --through <balancer address>"
	fi

	# C-2: does the network plugin enforce NetworkPolicy? Two throwaway pods and a deny-all.
	local before after
	k run sigillr-measure-np-server --image="$(load_image)" --restart=Never \
		--labels=sigillr.dev/measure=np-server --overrides='{"spec":{"enableServiceLinks":false}}' \
		-- sh -c 'mkdir -p /w && echo ok >/w/index.html && httpd -f -p 8080 -h /w' >/dev/null
	k wait --for=condition=Ready pod/sigillr-measure-np-server --timeout=120s >/dev/null
	local ip
	ip="$(k get pod sigillr-measure-np-server -o jsonpath='{.status.podIP}')"
	before="$(load curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$ip:8080/" || echo 000)"
	k apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: sigillr-measure-deny, namespace: $(ns) }
spec:
  podSelector: { matchLabels: { sigillr.dev/measure: np-server } }
  policyTypes: ["Ingress"]
EOF
	sleep 10
	after="$(load curl -s -m 5 -o /dev/null -w '%{http_code}' "http://$ip:8080/" || echo 000)"
	k delete networkpolicy sigillr-measure-deny --ignore-not-found >/dev/null
	k delete pod sigillr-measure-np-server --ignore-not-found --wait=false >/dev/null
	if [ "$before" = 200 ] && [ "$after" != 200 ]; then
		emit C-2 1 enforced - record "NetworkPolicy enforced: database_tls off is allowed with database_pod_labels"
	else
		emit C-2 0 enforced - record "NetworkPolicy not enforced (before $before, after $after): use verify-full"
	fi

	# C-3: the object store accepts compliance-mode object lock (only with a bucket given).
	if [ -n "$audit" ]; then
		check_audit_bucket "$audit"
	else
		emit C-3 - - - record "skipped: no --audit-bucket <url>"
	fi

	# C-4: the node's architecture.
	if [ "$arch" = arm64 ]; then
		emit C-4 1 arm64 - record "$arch, allocatable $cpu CPU, $mem"
	else
		emit C-4 0 arm64 - record "node is $arch, the image is built for arm64"
	fi

	# C-5: requests already placed on the node (kubectl describe node, Allocated resources).
	local alloc
	alloc="$(awk '/Allocated resources:/,/Events:/' "$out/raw/node.txt" | grep -E '^\s+(cpu|memory)' | tr -s ' ' | tr '\n' ';')"
	emit C-5 - - - record "allocatable $cpu CPU, $mem; placed: $alloc"

	# C-6: no LimitRange imposes a CPU limit; ResourceQuota noted.
	local lr rq
	lr="$(k get limitrange -o json | jq -r '[.items[].spec.limits[] | select(.default.cpu or .max.cpu)] | length')"
	rq="$(k get resourcequota -o name | tr '\n' ' ')"
	if [ "$lr" = 0 ]; then
		emit C-6 1 ok - record "no LimitRange CPU limit${rq:+; quotas: $rq}"
	else
		emit C-6 0 ok - record "a LimitRange sets a CPU limit: it brings back throttling${rq:+; quotas: $rq}"
	fi

	# The service answers.
	local ready
	ready="$(load curl -s -o /dev/null -w '%{http_code}' "https://$(origin_host SIGILLR_PUBLIC_ORIGIN)/readyz" -k || echo 000)"
	echo "readyz: $ready"
}

# C-3 against an S3 bucket URL with the writer's credentials in AWS_ACCESS_KEY_ID,
# AWS_SECRET_ACCESS_KEY and AWS_REGION: a locked PutObject, the same again (412), and
# GetObjectRetention.
check_audit_bucket() {
	local url="$1" key until body sum first second retention
	: "${AWS_ACCESS_KEY_ID:?set AWS_ACCESS_KEY_ID (the audit writer key)}"
	: "${AWS_SECRET_ACCESS_KEY:?set AWS_SECRET_ACCESS_KEY}"
	: "${AWS_REGION:?set AWS_REGION}"
	key="sigillr-measure/$(date -u +%Y%m%dT%H%M%SZ)"
	until="$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)"
	body="sigillr measure-cluster object lock check"
	sum="$(printf '%s' "$body" | openssl dgst -sha256 -binary | base64)"
	put() {
		printf '%s' "$body" | curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary @- \
			--aws-sigv4 "aws:amz:$AWS_REGION:s3" --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
			-H 'x-amz-object-lock-mode: COMPLIANCE' -H "x-amz-object-lock-retain-until-date: $until" \
			-H "x-amz-checksum-sha256: $sum" -H 'If-None-Match: *' "$url/$key"
	}
	first="$(put)"
	second="$(put)"
	retention="$(curl -s --aws-sigv4 "aws:amz:$AWS_REGION:s3" \
		--user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" "$url/$key?retention")"
	printf '%s\n' "$retention" >"$out/raw/retention.xml"
	if [ "$first" = 200 ] && [ "$second" = 412 ] && grep -q COMPLIANCE <<<"$retention"; then
		emit C-3 1 ok =1 gate "PutObject $first, repeat $second, retention COMPLIANCE"
	else
		emit C-3 0 ok =1 gate "PutObject $first, repeat $second, retention: $(tr -d '\n' <<<"$retention" | head -c 120)"
	fi
}

load_image() {
	sed -n 's/^ *image: *//p' "$repo/deploy/measure/load.yaml" | head -n 1
}

# Applies deploy/measure with the namespace and the bench image filled in.
manifest() {
	sed -e "s/SIGILLR_MEASURE_NAMESPACE/$(ns)/g" \
		-e "s#BENCH_IMAGE#${SIGILLR_MEASURE_BENCH_IMAGE:-BENCH_IMAGE}#g" \
		-e "s#BENCH_DIGEST#${SIGILLR_MEASURE_BENCH_DIGEST:-BENCH_DIGEST}#g" "$1"
}

step_deploy() {
	local f
	for f in load metrics bench-scratch-pvc; do
		manifest "$repo/deploy/measure/$f.yaml" | k apply -f -
	done
	k wait --for=condition=Ready pod/load --timeout=300s
	until load test -f /tmp/ready; do sleep 2; done
	k rollout status deploy/sigillr-measure-metrics --timeout=300s
	# Both host names resolve to the service's address inside the load pod.
	local ip
	ip="$(k get svc sigillr -o jsonpath='{.spec.clusterIP}')"
	load sh -c "printf '%s %s %s\n' '$ip' '$(origin_host SIGILLR_PUBLIC_ORIGIN)' '$(origin_host SIGILLR_CERT_ORIGIN)' >>/etc/hosts"
	# One client certificate for handshakes and C-1.
	load sh -c 'cd /work && [ -f client.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout client.key -out client.pem -days 2 -subj "/CN=sigillr-measure" 2>/dev/null'
	echo "Point the service at the metrics stack for the run:"
	echo "  kubectl -n $(ns) set env deploy/sigillr OTEL_EXPORTER_OTLP_ENDPOINT=http://sigillr-measure-metrics:4317"
}

# A sample of present keys and user_ids from the index, and absent fingerprints.
lookup_targets() {
	psql_q "SELECT fingerprint FROM sigillr_index.keys ORDER BY fingerprint LIMIT 1" >"$out/raw/fingerprint.txt"
	psql_q "SELECT user_id FROM sigillr_index.identities ORDER BY user_id LIMIT 1" >"$out/raw/user_id.txt"
}

step_lookups() {
	lookup_targets
	local pub fp uid csv p95 started ended before after n rps errors pg
	pub="https://$(origin_host SIGILLR_PUBLIC_ORIGIN)"
	fp="$(head -n 1 "$out/raw/fingerprint.txt")"
	uid="$(head -n 1 "$out/raw/user_id.txt")"
	[ -n "$fp" ] || {
		fail_figure F-01 "no key in the index"
		return
	}
	started="$(date -u +%s)"
	csv="$(hey_run f01 -z 60s -c 20 -q 10 "$pub/v1/keys/$fp")"
	emit F-01 "$(hey_p95_ms "$csv")" ms "<=25" gate "paced 200/s, $(hey_errors "$csv") errors"
	csv="$(hey_run f02 -z 60s -c 20 -q 10 "$pub/v1/identities/$uid")"
	emit F-02 "$(hey_p95_ms "$csv")" ms "<=30" gate "paced 200/s, $(hey_errors "$csv") errors"
	csv="$(hey_run f03 -z 60s -c 20 -q 10 "$pub/v1/keys/SHA256:sigillrMeasureAbsentFingerprint0000000000000")"
	emit F-03 "$(hey_p95_ms "$csv")" ms "<=25" gate "absent fingerprint, $(hey_errors "$csv") errors"
	pg="$(k get pod -l app.kubernetes.io/name=postgres -o jsonpath='{.items[0].metadata.name}')"
	before="$(pod_cpu_seconds "$pg")"
	csv="$(hey_run f04 -z 60s -c 32 "$pub/v1/keys/$fp")"
	after="$(pod_cpu_seconds "$pg")"
	ended="$(date -u +%s)"
	n="$(($(wc -l <"$csv") - 1))"
	errors="$(hey_errors "$csv")"
	rps="$(awk -v n="$n" 'BEGIN { printf "%.0f\n", n / 60 }')"
	if [ "$errors" = 0 ]; then
		emit F-04 "$rps" "/s" ">=600" gate "unpaced, 32 connections"
	else
		emit F-04 0 "/s" ">=600" gate "$errors errors at $rps/s"
	fi
	emit F-05 "$(awk -v a="$after" -v b="$before" -v n="$n" 'BEGIN { if (n > 0) printf "%.3f\n", (a - b) * 1000 / n }')" ms "<=1" record "PostgreSQL CPU per lookup during F-04"
	window lookups "$started" "$ended"
}

# The sign-up client: a new P-256 certificate, GET /signup for the csrf and the notice, POST.
# Prints the POST's total time in seconds.
# shellcheck disable=SC2016 # run by sh in the load pod, which expands it
SIGNUP_SH='set -eu
h="$1"; i="$2"; d="/work/su-$i"; mkdir -p "$d"; cd "$d"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem -days 2 -subj "/CN=m$i" 2>/dev/null
c="--cert c.pem --key k.pem -k -s -b jar -c jar"
page=$(curl $c "https://$h/signup")
csrf=$(printf "%s" "$page" | sed -n "s/.*name=\"csrf\" value=\"\([^\"]*\)\".*/\1/p" | head -n 1)
ver=$(printf "%s" "$page" | sed -n "s/.*name=\"notice_version\" value=\"\([^\"]*\)\".*/\1/p" | head -n 1)
sum=$(printf "%s" "$page" | sed -n "s/.*name=\"notice_sha256\" value=\"\([^\"]*\)\".*/\1/p" | head -n 1)
curl $c -o /dev/null -w "%{http_code} %{time_total}\n" -H "Origin: https://$h" -H "Sec-Fetch-Site: same-origin" \
  --data-urlencode "user_id=m$(date +%s)x$i" --data-urlencode "csrf=$csrf" --data-urlencode "notice_ack=on" \
  --data-urlencode "notice_version=$ver" --data-urlencode "notice_sha256=$sum" "https://$h/signup"
cd /work; rm -rf "$d"'

step_registrations() {
	local cert started ended p95 total t0 t1 rate busy commit
	cert="$(origin_host SIGILLR_CERT_ORIGIN)"
	printf '%s\n' "$SIGNUP_SH" | load sh -c 'cat >/work/signup.sh'
	started="$(date -u +%s)"
	: >"$out/raw/f06.txt"
	for i in $(seq 1 150); do
		load sh /work/signup.sh "$cert" "a$i" >>"$out/raw/f06.txt"
	done
	awk '$1 ~ /^(200|201|303)$/ { print $2 }' "$out/raw/f06.txt" >"$out/raw/f06.times"
	emit F-06 "$(percentile 95 "$out/raw/f06.times" | ms)" ms "<=250" gate \
		"$(wc -l <"$out/raw/f06.times") of 150 accepted"
	t0="$(date -u +%s.%N)"
	load sh -c "seq 1 300 | xargs -P 4 -I{} sh /work/signup.sh '$cert' b{}" >"$out/raw/f07.txt"
	t1="$(date -u +%s.%N)"
	ended="$(date -u +%s)"
	awk '$1 ~ /^(200|201|303)$/ { print $2 }' "$out/raw/f07.txt" >"$out/raw/f07.times"
	total="$(wc -l <"$out/raw/f07.times")"
	rate="$(awk -v n="$total" -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f\n", n / (b - a) }')"
	p95="$(percentile 95 "$out/raw/f07.times" | ms)"
	if [ "$(judge "$p95" "<=250")" = pass ]; then
		emit F-07 "$rate" "/s" ">=15" gate "4 in flight, p95 $p95 ms, $total of 300 accepted"
	else
		emit F-07 0 "/s" ">=15" gate "p95 $p95 ms over 250 ms at $rate/s"
	fi
	window registrations "$started" "$ended"
	local span=$((ended - started))
	commit="$(prom "histogram_quantile(0.95, sum by (le) (increase(sigillr_registry_commit_duration_seconds_bucket[${span}s])))" "$ended")"
	local p50 sync
	p50="$(prom "histogram_quantile(0.5, sum by (le) (increase(sigillr_registry_commit_duration_seconds_bucket[${span}s])))" "$ended")"
	sync="$(prom "sum(increase(sigillr_registry_commit_sync_duration_seconds_sum[${span}s])) / sum(increase(sigillr_registry_commit_duration_seconds_sum[${span}s]))" "$ended")"
	emit F-08 "$(printf '%s' "$commit" | ms)" ms "<=100" gate \
		"p50 $(printf '%s' "${p50:-0}" | ms) ms; share syncing ${sync:-unknown}"
	busy="$(prom "max_over_time(sum(rate(sigillr_registry_commit_duration_seconds_sum[1m]))[${span}s:15s])" "$ended")"
	emit F-09 "${busy:+$(printf '%.3f' "$busy")}" ratio - record "peak writer busy ratio during F-07"
}

# The second-factor flow of the first run: enrol, oathtool, confirm (10 recovery-code hashes);
# then recovery with a code. Needs the development OpenBao (deploy/k8s/dev/openbao.yaml).
# shellcheck disable=SC2016 # run by sh in the load pod, which expands it
SECOND_FACTOR_SH='set -eu
h="$1"; i="$2"; d="/work/tf-$i"; mkdir -p "$d"; cd "$d"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem -days 2 -subj "/CN=t$i" 2>/dev/null
c="--cert c.pem --key k.pem -k -s -b jar -c jar -H Origin:https://$h -H Sec-Fetch-Site:same-origin"
f() { sed -n "s/.*name=\"$1\" value=\"\([^\"]*\)\".*/\1/p" | head -n 1; }
p=$(curl $c "https://$h/signup")
curl $c -o /dev/null --data-urlencode "user_id=t$(date +%s)x$i" --data-urlencode "csrf=$(printf "%s" "$p" | f csrf)" \
  --data-urlencode notice_ack=on --data-urlencode "notice_version=$(printf "%s" "$p" | f notice_version)" \
  --data-urlencode "notice_sha256=$(printf "%s" "$p" | f notice_sha256)" "https://$h/signup"
p=$(curl $c "https://$h/me/2fa")
p=$(curl $c --data-urlencode "csrf=$(printf "%s" "$p" | f csrf)" "https://$h/me/2fa/enrol")
secret=$(printf "%s" "$p" | sed -n "s/.*data-secret=\"\([A-Z2-7]*\)\".*/\1/p" | head -n 1)
code=$(oathtool --totp -b "$secret")
curl $c -o confirm.html -w "%{http_code} %{time_total}\n" --data-urlencode "csrf=$(printf "%s" "$p" | f csrf)" \
  --data-urlencode "code=$code" "https://$h/me/2fa/confirm"'

step_second_factor() {
	local cert pod mem
	cert="$(origin_host SIGILLR_CERT_ORIGIN)"
	k get deploy openbao >/dev/null 2>&1 || {
		fail_figure F-13 "no development OpenBao in the namespace (deploy/k8s/dev/openbao.yaml)"
		fail_figure F-15 "no development OpenBao in the namespace"
		return
	}
	printf '%s\n' "$SECOND_FACTOR_SH" | load sh -c 'cat >/work/second-factor.sh'
	: >"$out/raw/f13-seq.txt"
	for i in $(seq 1 10); do
		load sh /work/second-factor.sh "$cert" "s$i" >>"$out/raw/f13-seq.txt"
	done
	awk '$1 ~ /^(200|303)$/ { print $2 }' "$out/raw/f13-seq.txt" >"$out/raw/f13-seq.times"
	pod="$(server_pod)"
	sample_memory "$pod" "$out/raw/f13-memory.tsv" &
	local sampler=$!
	load sh -c "seq 1 4 | xargs -P 4 -I{} sh /work/second-factor.sh '$cert' p{}" >"$out/raw/f13-par.txt"
	sleep 10
	kill "$sampler" 2>/dev/null || true
	awk '$1 ~ /^(200|303)$/ { print $2 }' "$out/raw/f13-par.txt" >"$out/raw/f13-par.times"
	local seq_p95 par_max
	seq_p95="$(percentile 95 "$out/raw/f13-seq.times" | ms)"
	par_max="$(percentile 100 "$out/raw/f13-par.times" | ms)"
	mem="$(cut -f2 "$out/raw/f13-memory.tsv" | sort -g | tail -n 1 | awk '{ printf "%.0f\n", $1 / 1048576 }')"
	if [ "$(judge "$par_max" "<=2000")" = pass ] && [ "$(judge "${mem:-99999}" "<=512")" = pass ]; then
		emit F-13 "$seq_p95" ms "<=1000" gate "4 at once: max $par_max ms, peak working set $mem MiB"
	else
		emit F-13 "$seq_p95" ms "=-1" gate "4 at once: max $par_max ms (<=2000), peak working set $mem MiB (<=512)"
	fi
	# F-15: recovery with a code, read from the confirm page of each sequential enrolment.
	fail_figure F-15 "run by hand: 10 POST /recover with a code (the flow of the first run); write the p95 here"
}

step_handshakes() {
	local cert pod before after n
	cert="$(origin_host SIGILLR_CERT_ORIGIN)"
	pod="$(server_pod)"
	load sh -c "cd /work && for i in \$(seq 1 3000); do echo \"url = https://$cert/healthz\"; done >urls.cfg"
	load sh -c "cd /work && head -n 1000 urls.cfg >urls1000.cfg"
	load sh -c "cd /work && curl -k -s --http1.1 --no-sessionid -H 'Connection: close' --cert client.pem --key client.key \
		--parallel --parallel-max 1 -K urls1000.cfg -o /dev/null -w '%{time_appconnect}\n'" >"$out/raw/f16-1.times"
	emit F-16 "$(percentile 95 "$out/raw/f16-1.times" | ms)" ms "<=10" gate \
		"TLS handshake with a client certificate, 1 in flight"
	before="$(pod_cpu_seconds "$pod")"
	load sh -c "cd /work && curl -k -s --http1.1 --no-sessionid -H 'Connection: close' --cert client.pem --key client.key \
		--parallel --parallel-max 16 -K urls.cfg -o /dev/null -w '%{time_appconnect}\n'" >"$out/raw/f16-16.times"
	after="$(pod_cpu_seconds "$pod")"
	n="$(wc -l <"$out/raw/f16-16.times")"
	echo "F-16 server CPU per handshake: $(awk -v a="$after" -v b="$before" -v n="$n" 'BEGIN { printf "%.3f", (a - b) * 1000 / n }') ms (budget 2 ms)" |
		tee -a "$out/raw/f16-cpu.txt"
}

step_start() {
	local pod created ready
	# F-10: drop the index schema, restart, read the rebuild gauge.
	psql_q "DROP SCHEMA IF EXISTS sigillr_index CASCADE" >/dev/null
	k delete pod "$(server_pod)" --wait=true >/dev/null
	k rollout status deploy/sigillr --timeout=900s >/dev/null
	sleep 60
	local took ids
	took="$(prom 'max(sigillr_index_rebuild_duration_seconds)')"
	ids="$(psql_q 'SELECT count(*) FROM sigillr_index.identities')"
	emit F-10 "$(awk -v t="${took:-0}" -v n="${ids:-0}" 'BEGIN { if (n > 0) printf "%.3f\n", t * 1000 / n }')" "ms/identity" "<=0.6" record "$ids identities in ${took:-?} s"
	# F-18: restart with the volume attached, then scale from zero.
	k delete pod "$(server_pod)" --wait=false >/dev/null
	sleep 2
	k wait --for=condition=Ready pod -l app.kubernetes.io/component=server --timeout=300s >/dev/null
	pod="$(server_pod)"
	created="$(k get pod "$pod" -o json | jq -r '.metadata.creationTimestamp')"
	ready="$(k get pod "$pod" -o json | jq -r '.status.conditions[] | select(.type == "Ready") | .lastTransitionTime')"
	emit F-18 "$(($(date -u -d "$ready" +%s) - $(date -u -d "$created" +%s)))" s "<=10" gate "restart, volume attached"
	k scale deploy/sigillr --replicas=0 >/dev/null
	k wait --for=delete pod -l app.kubernetes.io/component=server --timeout=300s >/dev/null || true
	sleep 30
	k scale deploy/sigillr --replicas=1 >/dev/null
	k wait --for=condition=Ready pod -l app.kubernetes.io/component=server --timeout=600s >/dev/null
	pod="$(server_pod)"
	created="$(k get pod "$pod" -o json | jq -r '.metadata.creationTimestamp')"
	ready="$(k get pod "$pod" -o json | jq -r '.status.conditions[] | select(.type == "Ready") | .lastTransitionTime')"
	echo "scale from zero: $(($(date -u -d "$ready" +%s) - $(date -u -d "$created" +%s))) s (volume attach)" |
		tee -a "$out/raw/f18-scale.txt"
}

run_bench_job() {
	local sizes="$1" name="${2:-sigillr-measure-bench}"
	psql_q "SELECT 1 FROM pg_database WHERE datname = 'sigillr_bench'" | grep -q 1 ||
		psql_q "CREATE DATABASE sigillr_bench" >/dev/null
	k get secret sigillr-measure-db >/dev/null 2>&1 ||
		die "create Secret sigillr-measure-db (key url: postgres://…/sigillr_bench) first"
	[ -n "${SIGILLR_MEASURE_BENCH_IMAGE:-}" ] && [ -n "${SIGILLR_MEASURE_BENCH_DIGEST:-}" ] ||
		die "set SIGILLR_MEASURE_BENCH_IMAGE (the pushed sigillr-bench repository) and SIGILLR_MEASURE_BENCH_DIGEST (its sha256 hex)"
	k delete job "$name" --ignore-not-found >/dev/null
	job_doc "$name" | manifest /dev/stdin | sed "s/value: \"1000,10000\"/value: \"$sizes\"/" | k apply -f -
	k wait --for=condition=complete "job/$name" --timeout=10800s
	local c
	for c in commit rebuild recovery_hash token rotate; do
		k logs "job/$name" -c "$c" >"$out/raw/bench-$c-$sizes.log" 2>&1 || true
	done
}

# job_doc NAME: the document of deploy/measure/bench-job.yaml that defines Job NAME.
job_doc() {
	awk -v want="  name: $1" '
		/^---$/ { if (keep) printf "%s", buf; buf = ""; keep = 0; next }
		{ buf = buf $0 "\n"; if ($0 == want) keep = 1 }
		END { if (keep) printf "%s", buf }
	' "$repo/deploy/measure/bench-job.yaml"
}

# run_pack_job SIZES REGISTRY: FTR-025's pack bench Job at SIZES; with REGISTRY (/registry) it
# measures the filled registry on the claim sigillr-measure-registry instead of filling one.
run_pack_job() {
	local sizes="$1" registry="$2" name=sigillr-measure-bench-pack
	[ -n "${SIGILLR_MEASURE_BENCH_IMAGE:-}" ] && [ -n "${SIGILLR_MEASURE_BENCH_DIGEST:-}" ] ||
		die "set SIGILLR_MEASURE_BENCH_IMAGE (the pushed sigillr-bench repository) and SIGILLR_MEASURE_BENCH_DIGEST (its sha256 hex)"
	k delete job "$name" --ignore-not-found >/dev/null
	job_doc "$name" | manifest /dev/stdin |
		sed -e "s/value: \"PACK_SIZES\"/value: \"$sizes\"/" \
			-e "s#value: \"PACK_REGISTRY\"#value: \"$registry\"#" |
		if [ -n "$registry" ]; then
			sed 's#emptyDir: {} \# REGISTRY_CLAIM#persistentVolumeClaim: { claimName: sigillr-measure-registry }#'
		else
			cat
		fi | k apply -f -
	k wait --for=condition=complete "job/$name" --timeout=21600s
	k logs "job/$name" -c pack >"$out/raw/bench-pack-$sizes.log" 2>&1 || true
}

# pack_field LOG BENCH N KEY: KEY's value on the line `bench BENCH n=N …` of LOG.
pack_field() {
	grep -E "^bench $2 n=$3 " "$1" 2>/dev/null | head -n 1 | tr ' ' '\n' | sed -n "s/^$4=//p"
}

# ---------------------------------------------------------------------------------------------
# MNT-012: the bench set, every bench of deploy/measure/bench-set.txt in one Job per class.

BENCH_SET_FILE="$repo/deploy/measure/bench-set.txt"

# set_rows CLASS: the set rows of a class (quick, pg, sized: the default runs; large: the large
# runs of every class), in file order.
set_rows() {
	grep -v '^#' "$BENCH_SET_FILE" | tail -n +2 | awk -F '\t' -v c="$1" -v skip=" ${SIGILLR_MEASURE_BENCH_SKIP:-} " '
		index(skip, " " $2 " ") > 0 && ENVIRON["BENCH_ALL"] == "" { next }
		c == "large" { if ($5 ~ /^large:/) print; next }
		$3 == c && $5 !~ /^large:/ { print }'
}

# bench_skipped BENCH: a bench the run leaves out (SIGILLR_MEASURE_BENCH_SKIP, space separated).
# Its rows are written as failed figures, never dropped. Since DEF-044 the image holds the fixture
# files the login, sigstore and revocation benches read, so none needs leaving out by default.
bench_skipped() {
	case " ${SIGILLR_MEASURE_BENCH_SKIP:-} " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

# render_bench_container BENCH ENV PG REGISTRY: the template with one bench's placeholders filled.
# ENV is the row's env field; `{REG:n}` is the registry claim's mount (/registry).
render_bench_container() {
	local bench="$1" env="$2" pg="$3" registry="$4" line kv name value
	while IFS= read -r line; do
		case "$line" in
		BENCH_ENV)
			while IFS= read -r kv; do
				[ -n "$kv" ] || continue
				name="${kv%%=*}"
				value="${kv#*=}"
				value="$(sed 's#{REG:[0-9]*}#/registry#' <<<"$value")"
				printf '            - { name: %s, value: "%s" }\n' "$name" "$value"
			done < <(tr ';' '\n' <<<"${env#large:}" | grep '=' || true)
			;;
		BENCH_PG)
			if [ "$pg" = yes ]; then
				printf '            - name: SIGILLR_TEST_DATABASE_URL\n              valueFrom:\n                secretKeyRef: { name: sigillr-measure-db, key: url }\n'
			fi
			;;
		BENCH_MOUNT)
			if [ "$registry" = yes ]; then
				printf '            - { name: registry, mountPath: /registry }\n'
			fi
			;;
		*) printf '%s\n' "$line" ;;
		esac
	done <"$repo/deploy/measure/bench-container.tpl" |
		sed -e "s/BENCH_CONTAINER/${bench//_/-}/" -e "s#BENCH_NAME#$bench#"
}

# bench_set_doc CLASS: the Job document with one container per bench of the class.
bench_set_doc() {
	local class="$1" rows b env pg reg registry="no" containers="" seen=" " row
	rows="$(set_rows "$class")"
	[ -n "$rows" ] || die "no rows of class $class in the set"
	while IFS= read -r row; do
		b="$(cut -f2 <<<"$row")"
		case "$seen" in *" $b "*) continue ;; esac
		seen="$seen$b "
		env="$(cut -f5 <<<"$row")"
		pg="$(cut -f4 <<<"$row")"
		# bash 3.2 (macOS) cannot parse a case pattern's ')' inside $( ): the flag is set here.
		reg=no
		case "$env" in *'{REG:'*) registry=yes reg=yes ;; esac
		containers+="$(render_bench_container "$b" "$env" "$pg" "$reg")"$'\n'
	done <<<"$rows"
	# The list spans lines: BSD awk (macOS) refuses a newline in a -v value, so it goes by the environment.
	job_doc sigillr-measure-bench-set | BENCH_C="$containers" awk -v reg="$registry" '
		$0 == "BENCH_CONTAINERS" { printf "%s", ENVIRON["BENCH_C"]; next }
		$0 == "BENCH_VOLUMES" {
			if (reg == "yes") {
				print "        - name: registry"
				print "          persistentVolumeClaim: { claimName: sigillr-measure-registry }"
			}
			next
		}
		{ print }'
}

# place_of_job JOB: `arm64 <shape> <storage class> pg17-in-namespace` from the node the Job ran on.
place_of_job() {
	local node arch shape
	node="$(k get pod -l "job-name=$1" -o jsonpath='{.items[0].spec.nodeName}')"
	arch="$(kubectl get node "$node" -o jsonpath='{.status.nodeInfo.architecture}')"
	shape="$(kubectl get node "$node" -o jsonpath='{.metadata.labels.node\.kubernetes\.io/instance-type}')"
	printf '%s %s %s pg17-in-namespace' "$arch" "${shape:-unknown}" "$(k get pvc sigillr-measure-scratch -o jsonpath='{.spec.storageClassName}')"
}

# emit_bench_set CLASS: one emit line per set row of the class, from the logs in raw/.
emit_bench_set() {
	local class="$1" row b log suffix="" n fig value unit dir lim verdict note kind thr
	[ "$class" != large ] || suffix=-large
	while IFS= read -r row; do
		b="$(cut -f2 <<<"$row")"
		log="$out/raw/bench-set-$b$suffix.log"
		n="$(env_size "$(cut -f5 <<<"$row")")"
		IFS=$'\t' read -r fig value unit dir lim verdict note <<<"$(figures_from_log "$log" "$row" "$n")"
		case "$dir" in le) thr="<=$lim" ;; ge) thr=">=$lim" ;; *) thr=- ;; esac
		kind=gate
		[ "$dir" != record ] && ! grep -qE 'below|extrapolated' <<<"$(cut -f5 <<<"$row")" || kind=record
		[ "$value" != - ] || value=""
		if bench_skipped "$b"; then
			fail_figure "$b/$fig" "not run: left out by SIGILLR_MEASURE_BENCH_SKIP (owner $(cut -f10 <<<"$row"))"
			continue
		fi
		emit "$b/$fig" "$value" "$unit" "$thr" "$kind" "${note:+$note; }owner $(cut -f10 <<<"$row"), doc $(cut -f11 <<<"$row")"
	done < <(BENCH_ALL=1 set_rows "$class")
}

# step_bench_set CLASS: quick, pg, sized or large: one Job, then its figures.
step_bench_set() {
	local class="${1:?usage: measure-cluster.sh bench-set <quick|pg|sized|large>}" name=sigillr-measure-bench-set row b suffix="" timeout=3600s
	case "$class" in quick | pg | sized | large) ;; *) die "bench-set class: quick, pg, sized or large" ;; esac
	case "$class" in pg) timeout=7200s ;; sized) timeout=10800s ;; large) timeout=21600s ;; esac
	[ "$class" != large ] || suffix=-large
	[ -n "${SIGILLR_MEASURE_BENCH_IMAGE:-}" ] && [ -n "${SIGILLR_MEASURE_BENCH_DIGEST:-}" ] ||
		die "set SIGILLR_MEASURE_BENCH_IMAGE (the pushed sigillr-bench repository) and SIGILLR_MEASURE_BENCH_DIGEST (its sha256 hex)"
	k get secret sigillr-measure-db >/dev/null 2>&1 ||
		die "create Secret sigillr-measure-db (key url: postgres://…/sigillr_bench) first"
	k delete job "$name" --ignore-not-found >/dev/null
	bench_set_doc "$class" | manifest /dev/stdin | k apply -f -
	k wait --for=condition=complete "job/$name" --timeout="$timeout"
	while IFS= read -r b; do
		k logs "job/$name" -c "${b//_/-}" >"$out/raw/bench-set-$b$suffix.log" 2>&1 || true
	done < <(set_rows "$class" | cut -f2 | awk '!seen[$0]++')
	SIGILLR_MEASURE_PLACE="${SIGILLR_MEASURE_PLACE:-$(place_of_job "$name")}"
	SIGILLR_MEASURE_COMMIT="${SIGILLR_MEASURE_COMMIT:-$(git -C "$repo" rev-parse --short=8 HEAD)}"
	export SIGILLR_MEASURE_PLACE SIGILLR_MEASURE_COMMIT
	emit_bench_set "$class"
}

step_benches() {
	run_bench_job "1000,10000"
	local d="$out/raw"
	emit F-11 "$(bench_ms "$d/bench-rebuild-1000,10000.log" 'apply_one_commit.*10000')" ms "<=50" gate \
		"apply_one_commit at 10000; rebuild_at_size in raw/bench-rebuild-1000,10000.log"
	emit F-12 "$(bench_ms "$d/bench-commit-1000,10000.log" 'register_one_at_size.*10000')" ms "<=250" gate \
		"register_one_at_size at 10000; chain and rehash in raw/bench-commit-1000,10000.log"
	emit F-14 "$(bench_ms "$d/bench-recovery_hash-1000,10000.log" 'recovery_hash')" ms "<=100" gate ""
	emit F-17 "$(bench_ms "$d/bench-rotate-1000,10000.log" 'rotate')" ms "<=20" gate \
		"rotate_p95; token CPU parts in raw/bench-token-1000,10000.log"
}

step_benches_large() {
	run_bench_job "100000"
	echo "F-11 and F-12 at 100000: raw/bench-rebuild-100000.log and raw/bench-commit-100000.log"
	if k get pvc sigillr-measure-registry >/dev/null 2>&1; then
		run_rebuild_job
	else
		echo "F-11 at 1000000: skipped, no claim sigillr-measure-registry with a filled registry"
	fi
}

# run_rebuild_job: FTR-024's one full index build of the filled registry on the claim
# sigillr-measure-registry (the registry `fill_registry <dir> 1000000 --merge-cap 100000` made),
# read into F-11: the rebuild at 1000000 identities against 10 minutes.
run_rebuild_job() {
	local name=sigillr-measure-bench-rebuild log="$out/raw/bench-rebuild-1000000.log" line secs
	psql_q "SELECT 1 FROM pg_database WHERE datname = 'sigillr_bench'" | grep -q 1 ||
		psql_q "CREATE DATABASE sigillr_bench" >/dev/null
	k get secret sigillr-measure-db >/dev/null 2>&1 ||
		die "create Secret sigillr-measure-db (key url: postgres://…/sigillr_bench) first"
	[ -n "${SIGILLR_MEASURE_BENCH_IMAGE:-}" ] && [ -n "${SIGILLR_MEASURE_BENCH_DIGEST:-}" ] ||
		die "set SIGILLR_MEASURE_BENCH_IMAGE (the pushed sigillr-bench repository) and SIGILLR_MEASURE_BENCH_DIGEST (its sha256 hex)"
	k delete job "$name" --ignore-not-found >/dev/null
	job_doc "$name" | manifest /dev/stdin | k apply -f -
	k wait --for=condition=complete "job/$name" --timeout=21600s
	k logs "job/$name" -c rebuild >"$log" 2>&1 || true
	line="$(grep -E '^bench rebuild_at_size n=1000000 ' "$log" | head -n 1 || true)"
	secs="$(pack_field "$log" rebuild_at_size 1000000 seconds)"
	emit F-11 "$secs" s "<=600" record "rebuild at 1000000 identities from the filled registry: ${line#bench rebuild_at_size }"
}

# FTR-025: registry space with deltas (F-21) and the merge of 500,000 objects (F-22). The bench
# fills 10,000 and 100,000 identities in the Job; the 1,000,000 run reads a registry filled on
# x86 with `fill_registry <dir> 1000000 --merge-cap 100000` and copied to the claim
# sigillr-measure-registry, because filling it through the cluster's volume takes hours.
step_ftr_025() {
	local d="$out/raw" log big="" n
	run_pack_job "10000,100000" ""
	if k get pvc sigillr-measure-registry >/dev/null 2>&1; then
		run_pack_job "1000000" /registry
		big="$d/bench-pack-1000000.log"
	fi
	log="$d/bench-pack-10000,100000.log"
	local bpi gib
	if [ -n "$big" ] && [ -n "$(pack_field "$big" pack_space_at_size 1000000 objects_bytes)" ]; then
		gib="$(awk -v b="$(pack_field "$big" pack_space_at_size 1000000 objects_bytes)" 'BEGIN { printf "%.2f\n", b / 1073741824 }')"
		emit F-21 "$gib" GiB "<=4" record "objects/ at 1000000 identities (filled on x86, packed here); 10^4 and 10^5 in raw/bench-pack-10000,100000.log"
	else
		bpi="$(pack_field "$log" pack_space_at_size 100000 bytes_per_identity)"
		gib="$([ -n "$bpi" ] && awk -v b="$bpi" 'BEGIN { printf "%.2f\n", b * 1e6 / 1073741824 }')"
		emit F-21 "$gib" GiB "<=4" record "extrapolated from 100000 identities ($bpi bytes each): no claim sigillr-measure-registry with a filled registry"
	fi
	n=100000
	[ -n "$big" ] && [ -n "$(pack_field "$big" pack_merge_at_size 1000000 seconds)" ] && log="$big" && n=1000000
	local secs rss objs
	secs="$(pack_field "$log" pack_merge_at_size "$n" seconds)"
	rss="$(pack_field "$log" pack_merge_at_size "$n" peak_rss_growth_mib)"
	objs="$(pack_field "$log" pack_merge_at_size "$n" objects)"
	emit F-22 "$secs" s "<=300" record "merge of $objs objects at $n identities; peak memory above the process ${rss:-?} MiB (budget 256)"
}

step_storage() {
	local pod ids line
	pod="$(server_pod)"
	ids="$(psql_q 'SELECT count(*) FROM sigillr_index.identities')"
	k exec "$pod" -- df -B1 /var/lib/sigillr >"$out/raw/df-registry.txt" 2>&1 || true
	k exec "$pod" -- df -i /var/lib/sigillr >"$out/raw/df-i-registry.txt" 2>&1 || true
	line="$(tail -n 1 "$out/raw/df-i-registry.txt")"
	local used free
	used="$(awk '{ print $3 }' <<<"$line")"
	free="$(awk '{ print $4 }' <<<"$line")"
	if [ -n "$used" ] && [ "${ids:-0}" -gt 0 ]; then
		emit F-19 "$(awk -v f="$free" -v n="$ids" 'BEGIN { printf "%.0f\n", f / n }')" "x identities" ">=10" record \
			"$ids identities, $used inodes used ($(awk -v u="$used" -v n="$ids" 'BEGIN { printf "%.1f", u / n }') per identity), bytes in raw/df-registry.txt"
	else
		fail_figure F-19 "df -i of the registry volume failed (see raw/df-i-registry.txt)"
	fi
}

# DEF-026's second-run steps 1, 3 and 5 (packing at upgrade, commits during prune chunks, the
# dumb-HTTP clone): their figures are DEF-026's own lines.
step_def_026() {
	local pub pod
	pub="https://$(origin_host SIGILLR_PUBLIC_ORIGIN)"
	pod="$(server_pod)"
	k logs "$pod" --since=24h | grep -iE 'pack' >"$out/raw/def-026-pack.log" || true
	emit DEF-026-1 "$(prom 'max(sigillr_registry_pack_duration_seconds)')" s - record "the packing pass at upgrade"
	emit DEF-026-3 "$(prom 'histogram_quantile(0.95, sum by (le) (rate(sigillr_registry_commit_duration_seconds_bucket[10m])))' | ms)" ms - record "commits during prune chunks"
	local t0 t1
	t0="$(date -u +%s.%N)"
	load sh -c "cd /work && rm -rf clone && git clone -q '$pub/registry.git' clone 2>/dev/null || (apk add --no-cache -q git >/dev/null && git -c http.sslVerify=false clone -q '$pub/registry.git' clone)"
	t1="$(date -u +%s.%N)"
	emit DEF-026-5 "$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f\n", b - a }')" s - record "dumb-HTTP clone of the registry"
}

step_waits() {
	[ -s "$out/raw/windows.tsv" ] || {
		fail_figure F-20 "no step windows recorded: run lookups first"
		return
	}
	local start end span waiting
	read -r _ start end < <(grep '^lookups' "$out/raw/windows.tsv" | tail -n 1)
	span=$((end - start))
	waiting="$(prom "max_over_time(sigillr_db_pool_waiting{database=\"index\"}[${span}s])" "$end")"
	local hashes
	hashes="$(prom "max_over_time(sigillr_slow_hash_in_use[1d])")"
	emit F-20 "${waiting:-}" callers "<=0" gate "index pool waiting, max over the lookups; slow hashes in use max ${hashes:-?}"
}

step_report() {
	[ -s "$out/results.tsv" ] || die "no results in $out"
	render "$out/results.tsv" >"$out/report.md"
	echo "$out/report.md"
}

step_clean() {
	local f
	k delete job sigillr-measure-bench sigillr-measure-bench-rebuild sigillr-measure-bench-pack sigillr-measure-bench-set --ignore-not-found
	for f in bench-scratch-pvc metrics load; do
		manifest "$repo/deploy/measure/$f.yaml" | k delete --ignore-not-found -f -
	done
	k delete pod sigillr-measure-np-server --ignore-not-found
	k delete networkpolicy sigillr-measure-deny --ignore-not-found
}

step_selftest() {
	local fixtures="$here/measure-fixtures" got
	got="$(mktemp)"
	render "$fixtures/results.tsv" >"$got"
	if diff -u "$fixtures/report.md" "$got"; then
		rm -f "$got"
		# judge and emit's verdicts on fixed values.
		[ "$(judge 24.9 '<=25')" = pass ] || die "selftest: judge <=25"
		[ "$(judge 25.1 '<=25')" = fail ] || die "selftest: judge <=25 fail"
		[ "$(judge 600 '>=600')" = pass ] || die "selftest: judge >=600"
		[ "$(judge 0 '<=0')" = pass ] || die "selftest: judge <=0"
		# MNT-012: the bench figures of the three output shapes (criterion, printed p95, key=value).
		figures_selftest "$fixtures" || die "selftest: bench figures differ from $fixtures/bench/figures.expected"
		# MNT-012: the bench set Job renders one container per bench of each class, named as a DNS label.
		local c d want have names
		export SIGILLR_MEASURE_NAMESPACE=selftest SIGILLR_MEASURE_BENCH_IMAGE=registry.test/sigillr-bench SIGILLR_MEASURE_BENCH_DIGEST=0123
		for c in quick pg sized large; do
			d="$(bench_set_doc "$c" | manifest /dev/stdin)" ||
				die "selftest: bench set doc of class $c"
			# BSD wc (macOS) pads its count with spaces: arithmetic reads it as a number.
			want="$(($(set_rows "$c" | cut -f2 | sort -u | wc -l)))"
			have="$(grep -c '^          command: \["/bench/[a-z_0-9]*", "--bench"\]' <<<"$d" || true)"
			[ "$want" = "$have" ] || die "selftest: class $c renders $have containers for $want benches"
			names="$(sed -n 's/^        - name: //p' <<<"$d" | grep -v '^done$' || true)"
			[ -z "$(grep -vE '^[a-z0-9]([-a-z0-9]*[a-z0-9])?$' <<<"$names" || true)" ] ||
				die "selftest: a container name of class $c is not a DNS label"
			! grep -qE 'BENCH_(CONTAINER|NAME|ENV|PG|MOUNT|IMAGE|DIGEST|VOLUMES|CONTAINERS)|SIGILLR_MEASURE_NAMESPACE' <<<"$d" || die "selftest: placeholder left in class $c"
			grep -q 'namespace: selftest$' <<<"$d" || die "selftest: class $c not in the namespace"
			grep -q 'claimName: sigillr-measure-registry' <<<"$d" && [ "$c" != large ] && die "selftest: class $c holds the registry claim"
		done
		local tmp
		tmp="$(mktemp -d)"
		out="$tmp" SIGILLR_MEASURE_PLACE="arm64 test oci-bv pg17-in-namespace" SIGILLR_MEASURE_COMMIT=0000000 \
			emit F-01 30 ms '<=25' gate >/dev/null
		out="$tmp" SIGILLR_MEASURE_PLACE="arm64 test oci-bv pg17-in-namespace" SIGILLR_MEASURE_COMMIT=0000000 \
			emit F-05 2 ms '<=1' record >/dev/null
		out="$tmp" SIGILLR_MEASURE_PLACE="arm64 test oci-bv pg17-in-namespace" SIGILLR_MEASURE_COMMIT=0000000 \
			fail_figure F-15 "not run" >/dev/null
		[ "$(cut -f1,5 "$tmp/results.tsv" | tail -n +2 | tr '\t\n' ': ')" = "F-01:fail F-05:record F-15:fail " ] ||
			die "selftest: emit verdicts: $(cut -f1,5 "$tmp/results.tsv" | tr '\n' ' ')"
		grep -q 'over budget' "$tmp/results.tsv" || die "selftest: record note"
		rm -rf "$tmp"
		echo "selftest: ok"
	else
		rm -f "$got"
		die "selftest: report differs from $fixtures/report.md"
	fi
}

main() {
	local step="${1:-}"
	[ -n "$step" ] || die "usage: measure-cluster.sh <check|deploy|lookups|registrations|second-factor|handshakes|start|benches|bench-set|benches-large|ftr-025|storage|def-026|waits|report|clean|selftest>"
	shift
	if [ "$step" = selftest ]; then
		step_selftest
		return
	fi
	guard
	out="${SIGILLR_MEASURE_OUT:-./measure-results/$(date -u +%Y-%m-%d)-$(image_tag || echo unknown)}"
	mkdir -p "$out/raw"
	case "$step" in
	check) step_check "$@" ;;
	deploy) step_deploy ;;
	lookups) step_lookups ;;
	registrations) step_registrations ;;
	second-factor) step_second_factor ;;
	handshakes) step_handshakes ;;
	start) step_start ;;
	benches) step_benches ;;
	bench-set) step_bench_set "$@" ;;
	benches-large) step_benches_large ;;
	ftr-025) step_ftr_025 ;;
	storage) step_storage ;;
	def-026) step_def_026 ;;
	waits) step_waits ;;
	report) step_report ;;
	clean) step_clean ;;
	*) die "unknown step $step" ;;
	esac
}

main "$@"
