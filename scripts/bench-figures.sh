#!/usr/bin/env bash
# MNT-012: the parsing and judging of bench figures, sourced by scripts/measure-cluster.sh and
# scripts/bench-x86.sh (not run on its own). A set row is one line of deploy/measure/bench-set.txt;
# its `figure` field names one figure in a bench's output (see that file's header).

command -v die >/dev/null 2>&1 || die() {
	echo "${0##*/}: $*" >&2
	exit 1
}

# judge VALUE THRESHOLD -> pass|fail. THRESHOLD is `<=N`, `>=N` or `=N` in VALUE's unit.
judge() {
	local value="$1" threshold="$2" op num
	case "$threshold" in
	'<='*) op='<=' num="${threshold#<=}" ;;
	'>='*) op='>=' num="${threshold#>=}" ;;
	'='*) op='==' num="${threshold#=}" ;;
	*) die "threshold $threshold is not <=N, >=N or =N" ;;
	esac
	awk -v v="$value" -v n="$num" -v op="$op" 'BEGIN {
		ok = (op == "<=") ? (v + 0 <= n + 0) : (op == ">=") ? (v + 0 >= n + 0) : (v + 0 == n + 0)
		print ok ? "pass" : "fail"
	}'
}

# bench_ms LOG PATTERN: a bench's figure in ms: its printed p95 when it prints one, otherwise
# criterion's upper estimate of the mean.
bench_ms() {
	local log="$1" pattern="$2" line
	line="$(grep -E "$pattern" "$log" | grep -E 'p95|time:' | head -n 1 || true)"
	[ -n "$line" ] || return 0
	if grep -q 'p95' <<<"$line"; then
		sed -nE 's/.*: ([0-9.]+)(ns|µs|us|ms|s)\b.*/\1 \2/p' <<<"$line" | head -n 1
	else
		sed -nE 's/.*time: *\[[^]]* ([0-9.]+) (ns|µs|us|ms|s)\]/\1 \2/p' <<<"$line"
	fi | awk '{ f = ($2 == "ns") ? 1e-6 : ($2 == "s") ? 1000 : ($2 == "ms") ? 1 : 1e-3; printf "%.3f\n", $1 * f }'
}

# figure_value LOG FIGURE UNIT: the value of one figure of a bench's output, in UNIT (us, ms, s,
# MiB, GiB, bytes, per_s), or nothing when the log does not hold it.
#   `id`        a criterion id: the upper estimate of its `time:` line (on the id's line or the next)
#   `text`      a printed line holding `text`: the first number (with a time unit when UNIT is a
#               time) after it
#   `text@tok`  the first number after `tok` in that line; `tok` ending in `=` reads key=value
#               (a key naming bytes is divided into UNIT); `tok` = per_s reads the number before `/s`
figure_value() {
	local log="$1" fig="$2" unit="$3"
	[ -s "$log" ] || return 0
	awk -v fig="$fig" -v unit="$unit" '
	function secs(u) { return u == "ns" ? 1e-9 : (u == "µs" || u == "us") ? 1e-6 : u == "ms" ? 1e-3 : 1 }
	function istime(u) { return u == "us" || u == "ms" || u == "s" }
	function conv(n, u) { return n * secs(u) / secs(unit) }
	# first duration (number glued to a unit, or spaced when spaced=1) in s; sets val
	function firstdur(s, spaced,    pat, r, m, after) {
		pat = spaced ? "[0-9]+(\\.[0-9]+)? ?(ns|µs|us|ms|s)" : "[0-9]+(\\.[0-9]+)?(ns|µs|us|ms|s)"
		while (match(s, pat)) {
			m = substr(s, RSTART, RLENGTH)
			after = substr(s, RSTART + RLENGTH, 1)
			if (after !~ /[A-Za-z0-9_]/) {
				match(m, /[0-9.]+/); num = substr(m, RSTART, RLENGTH) + 0
				sub(/^[0-9.]+ ?/, "", m); u = m
				return 1
			}
			s = substr(s, RSTART + RLENGTH)
		}
		return 0
	}
	# index of text in l; a text ending in a digit must not run into more digits (n=1000, n=1000000)
	function findtext(l, text,    off, p, c) {
		off = 0
		while ((p = index(substr(l, off + 1), text)) > 0) {
			p += off
			c = substr(l, p + length(text), 1)
			if (!(text ~ /[0-9]$/ && c ~ /[0-9]/)) return p
			off = p
		}
		return 0
	}
	BEGIN {
		text = fig; tok = ""
		if (index(fig, "@")) { text = substr(fig, 1, index(fig, "@") - 1); tok = substr(fig, index(fig, "@") + 1) }
	}
	{ line[NR] = $0 }
	END {
		if (tok == "") {
			# criterion shape: the id at the start of a line, `time:` on it or the next line
			for (i = 1; i <= NR; i++) {
				l = line[i]
				if (l == text || index(l, text " ") == 1) {
					t = l
					if (t !~ /time: *\[/) t = line[i + 1]
					if (t ~ /time: *\[/) {
						sub(/^.*time: *\[/, "", t); sub(/\].*$/, "", t)
						n = split(t, f, " ")
						if (n >= 6) { printf "%.4f\n", conv(f[5] + 0, f[6]); exit }
					}
				}
			}
		}
		for (i = 1; i <= NR; i++) {
			l = line[i]
			if (l ~ /^Benchmarking /) continue
			p = findtext(l, text)
			if (p == 0) continue
			rest = substr(l, p + length(text))
			if (tok == "per_s") {
				best = ""
				s = rest
				while (match(s, /[0-9.]+\/s/)) { best = substr(s, RSTART, RLENGTH - 2); s = substr(s, RSTART + RLENGTH) }
				if (best != "") { print best + 0; exit }
				continue
			}
			kv = 0
			if (tok != "") {
				q = index(rest, tok)
				if (q == 0) continue
				rest = substr(rest, q + length(tok))
				kv = (substr(tok, length(tok)) == "=")
			}
			if (istime(unit) && firstdur(rest, kv)) { printf "%.4f\n", conv(num, u); exit }
			if (match(rest, /[0-9]+(\.[0-9]+)?/)) {
				v = substr(rest, RSTART, RLENGTH) + 0
				if (kv && tok ~ /bytes=$/ && unit == "GiB") v = v / 1073741824
				else if (kv && tok ~ /bytes=$/ && unit == "MiB") v = v / 1048576
				printf "%s\n", v
				exit
			}
		}
	}' "$log"
}

# row_field ROW N: field N (1-based) of a tab-separated set row.
row_field() {
	cut -f"$2" <<<"$1"
}

# row_flags ROW: the flags of the row's env field (words without `=`), one per line.
row_flags() {
	row_field "$1" 5 | tr ';' '\n' | grep -v '=' | grep -v '^$' | sed 's/^large://' || true
}

# row_verdict VALUE ROW -> met|missed|record|fail
row_verdict() {
	local value="$1" row="$2" dir limit flags
	dir="$(row_field "$row" 7)"
	limit="$(row_field "$row" 8)"
	if [ -z "$value" ] || [ "$value" = "-" ]; then
		echo fail
		return
	fi
	flags="$(row_flags "$row")"
	if [ "$dir" = record ] || grep -qx -e below -e extrapolated <<<"$flags"; then
		echo record
		return
	fi
	case "$dir" in
	le) [ "$(judge "$value" "<=$limit")" = pass ] && echo met || echo missed ;;
	ge) [ "$(judge "$value" ">=$limit")" = pass ] && echo met || echo missed ;;
	*) die "direction $dir of row: $row" ;;
	esac
}

# figures_from_log LOG ROW N: one line `figure<TAB>value<TAB>unit<TAB>direction<TAB>limit<TAB>
# verdict<TAB>note` for a set row; `{N}` in the figure is replaced by N (the run's size). A figure
# the log does not hold has value `-` and verdict `fail`.
figures_from_log() {
	local log="$1" row="$2" n="${3:-}" fig unit value verdict note=""
	fig="$(row_field "$row" 6)"
	fig="${fig//\{N\}/$n}"
	unit="$(row_field "$row" 9)"
	value="$(figure_value "$log" "$fig" "$unit")"
	verdict="$(row_verdict "$value" "$row")"
	[ "$verdict" != fail ] || { value=-; note="no value in the output"; }
	row_flags "$row" | grep -qx below && note="${note:+$note; }below the size the budget is stated at"
	row_flags "$row" | grep -qx extrapolated && note="${note:+$note; }extrapolated, not measured at the budget's size"
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$fig" "${value:--}" "$unit" "$(row_field "$row" 7)" \
		"$(row_field "$row" 8)" "$verdict" "$note"
}

# env_size ENV: the size a run's figures are named after (`{N}`): the n of a `{REG:n}` registry,
# else the last of SIGILLR_BENCH_SIZES, else SIGILLR_BENCH_KEYS or SIGILLR_BENCH_IDENTITIES.
env_size() {
	local env="${1#large:}" v
	v="$(grep -o '{REG:[0-9]*}' <<<"$env" | head -n 1 | tr -dc '0-9' || true)"
	[ -z "$v" ] || { echo "$v"; return; }
	v="$(tr ';' '\n' <<<"$env" | sed -n 's/^SIGILLR_BENCH_SIZES=//p' | head -n 1 | awk -F, '{ print $NF }')"
	[ -z "$v" ] || { echo "$v"; return; }
	tr ';' '\n' <<<"$env" | sed -n -e 's/^SIGILLR_BENCH_KEYS=//p' -e 's/^SIGILLR_BENCH_IDENTITIES=//p' | head -n 1
}

# fixture_log DIR BENCH: the canned log standing for a bench's output in the selftests.
fixture_log() {
	case "$2" in
	names | commit) echo "$1/criterion.log" ;;
	rebuild | pack) echo "$1/kv.log" ;;
	*) echo "$1/printed.log" ;;
	esac
}

# figures_selftest FIXTURES: the canned logs of FIXTURES/bench give the figures of
# FIXTURES/bench/figures.expected (the three output shapes: criterion, printed p95 and key=value
# lines). Prints the differences and returns 1 on any.
figures_selftest() {
	local f="$1/bench" row got
	got="$(mktemp)"
	tail -n +2 "$f/rows.txt" | while IFS= read -r row; do
		figures_from_log "$(fixture_log "$f" "$(cut -f2 <<<"$row")")" "$row" "$(env_size "$(cut -f5 <<<"$row")")"
	done >"$got"
	if ! diff -u "$f/figures.expected" "$got"; then
		rm -f "$got"
		return 1
	fi
	rm -f "$got"
}
