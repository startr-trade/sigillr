#!/usr/bin/env bash
# MNT-012: runs every bench of deploy/measure/bench-set.txt on this machine (x86_64).
#
#   scripts/bench-x86.sh build <rev>                    # one build, under the lock, via sbuild
#   scripts/bench-x86.sh run <bench>|class:<class> [large]   # outside the lock, one bench at a time
#   scripts/bench-x86.sh fill <n>                       # the registry fill for the large runs
#   scripts/bench-x86.sh table                          # results.tsv and results.md from the figures
#   scripts/bench-x86.sh selftest                       # canned logs, no build
#   scripts/bench-x86.sh clean                          # removes the run's folder and the fill
#
# Only `build` compiles (through sbuild, which takes the build lock itself). `run` calls no sbuild,
# heavy-holding command, cargo or docker: it runs one built bench executable under
# `nice -n 19` within a time limit (timeout(1), or a stand-in where coreutils is missing), and
# only when no other job holds the compile slot (exit 75 otherwise, or it waits up to
# BENCH_WAIT_SECS). Figures are parsed by scripts/bench-figures.sh.
#
# BENCH_OUT        the run's folder (default ~/.local/state/sigillr-bench/<rev8>-x86_64; `current`
#                  names the last build's)
# BENCH_SET        the set file (default deploy/measure/bench-set.txt)
# BENCH_PG_URL     PostgreSQL for `pg` rows (default: the shared test server's URL)
# BENCH_PG_LABEL   what that server is, printed with every pg figure
#                  (default "shared memory-backed server")
# BENCH_JOB        the job whose status file gets a heartbeat per step
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"
# shellcheck source=bench-figures.sh
. "$here/bench-figures.sh"

STATE="${BENCH_STATE:-$HOME/.local/state/sigillr-bench}"
SET="${BENCH_SET:-$repo/deploy/measure/bench-set.txt}"
JOB="${BENCH_JOB:-sigillr-bench}"
STATUS="${BENCH_STATUS:-$HOME/.local/state/jobwatch/$JOB.status}"
LIMIT_QUICK="${BENCH_LIMIT_QUICK:-10m}"
LIMIT_PG="${BENCH_LIMIT_PG:-30m}"
LIMIT_SIZED="${BENCH_LIMIT_SIZED:-2h}"
LIMIT_LARGE="${BENCH_LIMIT_LARGE:-6h}"

die() {
	echo "bench-x86: $*" >&2
	exit 1
}

# status LINE: one line to the job's status file.
status() {
	mkdir -p "$(dirname "$STATUS")"
	printf '%s %s\n' "$(date -Is)" "$*" >>"$STATUS"
}

# rows: the data rows of the set file (comments and the header line dropped).
rows() {
	grep -v '^#' "$SET" | grep -v '^[[:space:]]*$' | tail -n +2
}

# The shared build worktree (read only here): where the benches' crate directories are.
build_tree() {
	if [ -n "${BENCH_TREE:-}" ]; then
		echo "$BENCH_TREE"
	else
		echo "$(dirname "$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir)")/.claude/worktrees/build"
	fi
}

out_dir() {
	if [ -n "${BENCH_OUT:-}" ]; then
		echo "$BENCH_OUT"
	elif [ -e "$STATE/current" ]; then
		readlink -f "$STATE/current"
	else
		die "no run folder: run build first, or set BENCH_OUT"
	fi
}

# bench_rows BENCH large|default: the set rows of one run of one bench.
bench_rows() {
	local bench="$1" which="$2"
	rows | awk -F '\t' -v b="$bench" -v w="$which" '
		$2 == b { large = ($5 ~ /^large:/); if ((w == "large") == large) print }'
}

# run_limit CLASS WHICH: the time limit of one run.
run_limit() {
	if [ "$2" = large ]; then
		echo "$LIMIT_LARGE"
		return
	fi
	case "$1" in quick) echo "$LIMIT_QUICK" ;; pg) echo "$LIMIT_PG" ;; *) echo "$LIMIT_SIZED" ;; esac
}

# wait_for_compile_slot: no measurement while a build holds the compile slot (R-6).
wait_for_compile_slot() {
	[ -z "${BENCH_SKIP_HEAVY:-}" ] || return 0
	local waited=0 max="${BENCH_WAIT_SECS:-0}"
	while heavy --status 2>/dev/null | grep -q '^slot c: [0-9]'; do
		if [ "$waited" -ge "$max" ]; then
			echo "bench-x86: a build holds the compile slot (heavy --status); rerun when it ends" >&2
			exit 75
		fi
		sleep 30
		waited=$((waited + 30))
	done
}

cpu_model() {
	if [ -r /proc/cpuinfo ]; then
		sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -n 1
	else
		sysctl -n machdep.cpu.brand_string 2>/dev/null || true
	fi
}

# ncpu: the online processors; nproc is GNU only (macOS has getconf and sysctl).
ncpu() {
	nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1
}

# loadavg1: the one-minute load average; /proc is Linux only, uptime prints it everywhere
# ("load average: 0.50, ..." on Linux, "load averages: 0.50 ..." on macOS).
loadavg1() {
	if [ -r /proc/loadavg ]; then
		cut -d' ' -f1 /proc/loadavg
	else
		uptime | sed -e 's/.*load average[s]*: *//' -e 's/[, ].*//'
	fi
}

# to_secs DURATION: a timeout(1) duration (N, Ns, Nm, Nh) in seconds.
to_secs() {
	case "$1" in
	*s) echo "${1%s}" ;;
	*m) echo $((${1%m} * 60)) ;;
	*h) echo $((${1%h} * 3600)) ;;
	*) echo "$1" ;;
	esac
}

# with_timeout DURATION CMD...: CMD, stopped after DURATION with exit 124 as timeout(1) does.
# timeout(1) is GNU coreutils; macOS has none, so a one-second watch loop stands in for it.
with_timeout() {
	local limit="$1" pid n=0 max
	shift
	if command -v timeout >/dev/null 2>&1; then
		timeout "$limit" "$@"
		return
	fi
	max="$(to_secs "$limit")"
	"$@" &
	pid=$!
	while kill -0 "$pid" 2>/dev/null; do
		if [ "$n" -ge "$max" ]; then
			kill -TERM "$pid" 2>/dev/null
			wait "$pid" 2>/dev/null
			return 124
		fi
		sleep 1
		n=$((n + 1))
	done
	wait "$pid"
}

step_build() {
	local rev="${1:?usage: bench-x86.sh build <rev>}" full rev8 out crates
	full="$(git -C "$repo" rev-parse --verify "$rev^{commit}")"
	rev8="${full:0:8}"
	out="${BENCH_OUT:-$STATE/$rev8-x86_64}"
	mkdir -p "$out"/{raw,figures,tmp,criterion,bin}
	ln -sfn "$out" "$STATE/current"
	echo "$full" >"$out/rev"
	crates="$(rows | cut -f1 | sort -u | sed 's/^/-p /' | tr '\n' ' ')"
	status "HB MNT-012 build | $rev8 | doing: sbuild bench --no-run | next: run quick | waiting: the build lock"
	# The only compiling step: one build of every bench, and the fill example, under the lock.
	# shellcheck disable=SC2086
	sbuild "$full" cargo bench --no-run --locked --message-format=json $crates >"$out/build.json" 2>"$out/build.err" ||
		{ status "FAILED: build of $rev8, see $out/build.err"; die "build failed: tail -n 30 $out/build.err"; }
	# The executables are copied beside the run, so a prune of the shared target cannot lose them.
	: >"$out/exes.tsv"
	jq -r 'select(.reason == "compiler-artifact" and (.target.kind | index("bench")) and .executable != null)
		| "\(.target.name)\t\(.executable)"' "$out/build.json" | while IFS=$'\t' read -r name exe; do
		cp "$exe" "$out/bin/$name"
		printf '%s\t%s\n' "$name" "$out/bin/$name" >>"$out/exes.tsv"
	done
	sbuild "$full" cargo build --release --locked --message-format=json --example fill_registry -p sigillr-testkit \
		>"$out/build-fill.json" 2>>"$out/build.err" ||
		{ status "FAILED: build of fill_registry, see $out/build.err"; die "fill build failed"; }
	jq -r 'select(.reason == "compiler-artifact" and (.target.kind | index("example")) and .executable != null)
		| .executable' "$out/build-fill.json" | head -n 1 | while read -r exe; do
		cp "$exe" "$out/bin/fill_registry"
	done
	[ -s "$out/exes.tsv" ] || die "cargo built no bench executable"
	status "HB MNT-012 build | $rev8 | doing: built $(wc -l <"$out/exes.tsv") benches | next: run quick | waiting: -"
	echo "built $(wc -l <"$out/exes.tsv") benches into $out"
}

# run_one BENCH [large]: one bench, one setting, outside the lock.
run_one() {
	local bench="$1" which="${2:-default}" out tree exe sel row crate cls env limit log n
	local set_env=() rc=0 pg_url pg_label="-" load0 load1 nproc t0 secs name noisy arch rev date
	out="$(out_dir)"
	sel="$(bench_rows "$bench" "$which")"
	[ -n "$sel" ] || die "no $which rows for bench $bench in the set"
	row="$(head -n 1 <<<"$sel")"
	crate="$(row_field "$row" 1)"
	cls="$(row_field "$row" 3)"
	env="$(row_field "$row" 5)"
	exe="$(awk -F '\t' -v b="$bench" '$1 == b { print $2 }' "$out/exes.tsv")"
	[ -x "$exe" ] || die "no executable for $bench in $out/exes.tsv (run build)"
	tree="$(build_tree)"
	[ -d "$tree/crates/$crate" ] || die "no $tree/crates/$crate"
	wait_for_compile_slot
	limit="$(run_limit "$cls" "$which")"
	name="$bench"
	[ "$which" != large ] || name="$bench-large"
	log="$out/raw/$name.log"
	set_env=("TMPDIR=$out/tmp" "CRITERION_HOME=$out/criterion")
	local kv
	while IFS= read -r kv; do
		[ -n "$kv" ] || continue
		if [[ "$kv" =~ \{REG:([0-9]+)\} ]]; then
			kv="${kv//\{REG:${BASH_REMATCH[1]}\}/$out/tmp/registry-${BASH_REMATCH[1]}}"
		fi
		set_env+=("$kv")
	done < <(tr ';' '\n' <<<"${env#large:}" | grep '=' || true)
	if [ "$(row_field "$row" 4)" = yes ]; then
		pg_url="${BENCH_PG_URL:-}"
		if [ -z "$pg_url" ] && [ -r "$(build_tree)/../.sgpg.url" ]; then
			pg_url="$(cat "$(build_tree)/../.sgpg.url")"
		fi
		[ -n "$pg_url" ] || die "$bench needs PostgreSQL: set BENCH_PG_URL"
		set_env+=("SIGILLR_TEST_DATABASE_URL=$pg_url")
		pg_label="${BENCH_PG_LABEL:-shared memory-backed server}"
	fi
	n="$(env_size "$env")"
	nproc="$(ncpu)"
	load0="$(loadavg1)"
	status "HB MNT-012 run $name | $(cut -c1-8 "$out/rev") | doing: $name (limit $limit) | next: figures | waiting: -"
	t0="$(date +%s)"
	(cd "$tree/crates/$crate" && with_timeout "$limit" env ${set_env[@]+"${set_env[@]}"} nice -n 19 "$exe" --bench >"$log" 2>&1) || rc=$?
	secs=$(($(date +%s) - t0))
	load1="$(loadavg1)"
	noisy=no
	awk -v l="$load1" -v n="$nproc" 'BEGIN { exit !(l > n / 2) }' && noisy=yes
	arch="$(uname -m)"
	rev="$(cut -c1-8 "$out/rev")"
	date="$(date -u +%Y-%m-%d)"
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$arch" "$nproc" "$load0" "$load1" "$(cpu_model)" "$rev" "$date" "$secs" "$rc" >>"$out/meta.tsv"
	: >"$out/figures/$name.tsv"
	local line fig value unit dir lim verdict note
	while IFS= read -r row; do
		line="$(figures_from_log "$log" "$row" "$n")"
		IFS=$'\t' read -r fig value unit dir lim verdict note <<<"$line"
		if [ "$rc" -eq 124 ]; then
			value=-
			verdict=fail
			note="timeout after $limit"
		elif [ "$rc" -ne 0 ] && [ "$verdict" = fail ]; then
			note="the bench exited $rc; ${note:-}"
		fi
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$arch" "$rev" "$date" "$pg_label" "$bench" "$fig" "$value" "$unit" \
			"$lim" "$verdict" "$noisy" "$(row_field "$row" 10)" "$(row_field "$row" 11)" "$note" >>"$out/figures/$name.tsv"
	done <<<"$sel"
	if [ "$rc" -ne 0 ]; then
		status "FAILED: $name exited $rc after ${secs}s (tail -n 30 $log)"
		echo "bench-x86: $name exited $rc" >&2
		return 1
	fi
	status "HB MNT-012 run $name | $rev | doing: done in ${secs}s | next: next bench | waiting: -"
	echo "$name: $(wc -l <"$out/figures/$name.tsv") figures in ${secs}s"
}

step_run() {
	local what="${1:?usage: bench-x86.sh run <bench>|class:<class> [large]}" which="${2:-default}" b
	if [[ "$what" == class:* ]]; then
		local cls="${what#class:}"
		while IFS= read -r b; do
			[ -n "$(bench_rows "$b" "$which")" ] || continue
			run_one "$b" "$which" || exit 1
		done < <(rows | awk -F '\t' -v c="$cls" '$3 == c { if (!seen[$2]++) print $2 }')
	else
		run_one "$what" "$which"
	fi
}

# fill N: the registry of N identities the large runs read, built once, hours, outside the lock.
step_fill() {
	local n="${1:?usage: bench-x86.sh fill <n>}" out
	out="$(out_dir)"
	[ -x "$out/bin/fill_registry" ] || die "no fill_registry in $out/bin (run build)"
	wait_for_compile_slot
	status "HB MNT-012 fill $n | $(cut -c1-8 "$out/rev") | doing: fill_registry $n | next: large runs | waiting: -"
	TMPDIR="$out/tmp" with_timeout 21600 nice -n 19 "$out/bin/fill_registry" "$out/tmp/registry-$n" "$n" --merge-cap 100000 \
		>"$out/raw/fill-$n.log" 2>&1 || { status "FAILED: fill $n"; die "fill failed: tail -n 30 $out/raw/fill-$n.log"; }
	status "HB MNT-012 fill $n | $(cut -c1-8 "$out/rev") | doing: filled | next: large runs | waiting: -"
}

COLUMNS="arch	rev	date	pg	bench	figure	value	unit	limit	verdict	noisy	owner	doc	note"

# table: results.tsv and results.md from the figures of every run.
step_table() {
	local out
	out="$(out_dir)"
	{
		printf '%s\n' "$COLUMNS"
		cat "$out"/figures/*.tsv 2>/dev/null || true
	} >"$out/results.tsv"
	awk -F '\t' -v cpu="$(cpu_model)" -v nproc="$(ncpu)" '
	NR == 1 { next }
	{ arch = $1; rev = $2; date = $3; n++; v[$10]++; row[n] = $0 }
	END {
		print "# Bench figures, " arch
		print ""
		printf "Processor: %s, %s vCPUs. Commit %s, measured %s. %d figures: %d met, %d missed, %d record, %d fail.\n\n", cpu, nproc, rev, date, n, v["met"], v["missed"], v["record"], v["fail"]
		print "| Bench | Figure | Value | Limit | Verdict | PostgreSQL | Noisy | Owner | Doc | Note |"
		print "|---|---|---|---|---|---|---|---|---|---|"
		for (i = 1; i <= n; i++) {
			split(row[i], f, "\t")
			printf "| %s | `%s` | %s %s | %s | %s | %s | %s | %s | %s | %s |\n", f[5], f[6], f[7], f[8], f[9], f[10], f[4], f[11], f[12], f[13], f[14]
		}
		print ""
		print "## Misses"
		print ""
		m = 0
		for (i = 1; i <= n; i++) {
			split(row[i], f, "\t")
			if (f[10] == "missed") { printf "- `%s` %s: %s %s against %s %s, owned by %s\n", f[5], f[6], f[7], f[8], f[9], f[8], f[12]; m++ }
		}
		if (m == 0) print "None."
	}' "$out/results.tsv" >"$out/results.md"
	echo "$out/results.md"
}

step_clean() {
	local out
	out="$(out_dir)"
	[ -n "$out" ] && [ "$out" != / ] && [ "$out" != "$HOME" ] || die "refusing to remove $out"
	rm -rf "$out"
	[ ! -L "$STATE/current" ] || rm -f "$STATE/current"
	echo "removed $out"
}

step_selftest() {
	local fixtures="$here/measure-fixtures" tmp tree
	tmp="$(mktemp -d)"
	# shellcheck disable=SC2064
	trap "rm -rf '$tmp'" EXIT
	figures_selftest "$fixtures" || die "selftest: figures differ"
	# A fake run: every bench of the fixture set is a script that prints its canned log.
	tree="$tmp/tree"
	export BENCH_OUT="$tmp/out" BENCH_SET="$fixtures/bench/rows.txt" BENCH_TREE="$tree" BENCH_SKIP_HEAVY=1
	export BENCH_STATE="$tmp/state" BENCH_STATUS="$tmp/status" BENCH_PG_URL=postgres://selftest BENCH_PG_LABEL="selftest server"
	STATE="$tmp/state"
	STATUS="$tmp/status"
	SET="$BENCH_SET"
	mkdir -p "$BENCH_OUT"/{raw,figures,tmp,criterion,bin}
	echo 0123456789abcdef0123456789abcdef01234567 >"$BENCH_OUT/rev"
	: >"$BENCH_OUT/exes.tsv"
	local row b c
	while IFS= read -r row; do
		b="$(cut -f2 <<<"$row")"
		c="$(cut -f1 <<<"$row")"
		mkdir -p "$tree/crates/$c"
		if ! grep -q "^$b	" "$BENCH_OUT/exes.tsv"; then
			printf '#!/bin/sh\ncat %s\n' "$(fixture_log "$fixtures/bench" "$b")" >"$BENCH_OUT/bin/$b"
			chmod +x "$BENCH_OUT/bin/$b"
			printf '%s\t%s\n' "$b" "$BENCH_OUT/bin/$b" >>"$BENCH_OUT/exes.tsv"
		fi
	done < <(rows)
	local which
	for b in $(rows | cut -f2 | sort -u); do
		for which in default large; do
			[ -z "$(bench_rows "$b" "$which")" ] || run_one "$b" "$which" >/dev/null
		done
	done
	step_table >/dev/null
	local rows_n
	rows_n="$(tail -n +2 "$BENCH_OUT/results.tsv" | wc -l)"
	[ "$rows_n" -gt 10 ] || die "selftest: only $rows_n figures"
	# Every figure names its processor, commit, date and database.
	awk -F '\t' 'NR > 1 && ($1 == "" || $2 == "" || $3 == "" || $4 == "") { bad++ } END { exit bad > 0 }' "$BENCH_OUT/results.tsv" ||
		die "selftest: a figure lacks arch, rev, date or pg"
	echo "selftest: every figure names arch, rev, date and pg"
	[ "$(awk -F '\t' 'NR > 1 { print $1 }' "$BENCH_OUT/results.tsv" | sort -u)" = "$(uname -m)" ] || die "selftest: arch"
	grep -q "^selftest server$" <(awk -F '\t' 'NR > 1 && $5 == "logout_dispatch" { print $4 }' "$BENCH_OUT/results.tsv" | head -n 1) ||
		die "selftest: pg label"
	# A canned miss is listed under Misses with its owner, and no budget was touched.
	sed -n '/^## Misses/,$p' "$BENCH_OUT/results.md" | grep -q 'register_one_at_size/10000.*owned by FEAT-010' ||
		die "selftest: the miss of register_one_at_size is not listed with its owner"
	sed -n '/^## Misses/,$p' "$BENCH_OUT/results.md" | grep -q 'append_fsync.*owned by FTR-001' ||
		die "selftest: the miss of append_fsync is not listed with its owner"
	[ "$(sed -n '/^## Misses/,$p' "$BENCH_OUT/results.md" | grep -c '^- ')" = 3 ] ||
		die "selftest: expected three misses, got: $(sed -n '/^## Misses/,$p' "$BENCH_OUT/results.md")"
	echo "selftest: each miss is listed with its owner"
	grep -q 'HB MNT-012 run names' "$STATUS" || die "selftest: no heartbeat"
	# A bench that times out leaves a fail row, never an empty value.
	printf '#!/bin/sh\nsleep 5\n' >"$BENCH_OUT/bin/names"
	: >"$BENCH_OUT/figures/names.tsv"
	LIMIT_QUICK=1s run_one names default >/dev/null 2>&1 && die "selftest: a timeout was not an error"
	grep -q 'timeout after 1s' "$BENCH_OUT/figures/names.tsv" || die "selftest: no timeout row"
	echo "selftest: ok"
}

main() {
	local step="${1:-}"
	[ -n "$step" ] || die "usage: bench-x86.sh <build|run|fill|table|selftest|clean>"
	shift
	case "$step" in
	build) step_build "$@" ;;
	run) step_run "$@" ;;
	fill) step_fill "$@" ;;
	table) step_table ;;
	clean) step_clean ;;
	selftest) step_selftest ;;
	*) die "unknown step $step" ;;
	esac
}

main "$@"
