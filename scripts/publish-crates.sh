#!/usr/bin/env bash
# Publish the workspace crates of PUBLISH_ORDER to crates.io, or dry-run the ones not yet there.
# Usage: scripts/publish-crates.sh dry-run|publish
#
# `cargo publish` is never piped, so its exit status is the one that decides. Only crates.io's limit
# for new crate names and a dependency not yet in the index are waited out; every other refusal stops
# the run, and a re-run resumes at the first crate that is not in the index. After the loop every crate
# must be in the index at its version, or the run fails.
set -euo pipefail

mode="${1:-}"
case "$mode" in
  dry-run | publish) ;;
  *)
    echo "usage: $0 dry-run|publish" >&2
    exit 2
    ;;
esac

: "${PUBLISH_ORDER:?PUBLISH_ORDER is required}"
CARGO="${CARGO:-cargo}"
CURL="${CURL:-curl}"
INDEX_URL="${INDEX_URL:-https://index.crates.io}"
LIMIT_WAIT_SECONDS="${LIMIT_WAIT_SECONDS:-600}"
LIMIT_WAIT_MAX="${LIMIT_WAIT_MAX:-3}"
UNINDEXED_WAIT_SECONDS="${UNINDEXED_WAIT_SECONDS:-60}"
UNINDEXED_WAIT_MAX="${UNINDEXED_WAIT_MAX:-10}"
VERIFY_WAIT_SECONDS="${VERIFY_WAIT_SECONDS:-30}"
VERIFY_WAIT_MAX="${VERIFY_WAIT_MAX:-20}"
# MNT-007: with SKIP_VERIFY=1 `publish` passes --no-verify, because the dry run of this commit has
# already packaged and checked every crate; `dry-run` ignores it.
SKIP_VERIFY="${SKIP_VERIFY:-}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

meta="$("$CARGO" metadata --no-deps --format-version 1 --locked)"

version_of() {
  local v
  v="$(jq -r --arg n "$1" '.packages[] | select(.name == $n) | .version' <<<"$meta")"
  if [ -z "$v" ]; then
    echo "$1: not a workspace crate" >&2
    exit 1
  fi
  printf '%s\n' "$v"
}

# 0: the crate is in the index at the version; 1: it is not. An unreadable index stops the script.
index_has() {
  local crate="$1" version="$2" code tries=0
  while :; do
    if code="$("$CURL" -sS -o "$tmp/index" -w '%{http_code}' "$INDEX_URL/${crate:0:2}/${crate:2:2}/${crate}")"; then
      case "$code" in
        200)
          if jq -e --arg v "$version" 'select(.vers == $v)' "$tmp/index" >/dev/null 2>&1; then
            return 0
          fi
          return 1
          ;;
        404) return 1 ;;
      esac
    fi
    tries=$((tries + 1))
    if [ "$tries" -ge 3 ]; then
      echo "index unreadable for $crate" >&2
      exit 1
    fi
    sleep 10
  done
}

no_verify=()
if [ "$mode" = publish ] && [ "$SKIP_VERIFY" = 1 ]; then
  no_verify=(--no-verify)
fi

publish_one() {
  local crate="$1" version="$2" limit=0 unindexed=0 rc log="$tmp/publish.log"
  while :; do
    rc=0
    "$CARGO" publish -p "$crate" --locked ${no_verify[@]+"${no_verify[@]}"} >"$log" 2>&1 || rc=$?
    cat "$log"
    if [ "$rc" -eq 0 ]; then
      echo "$crate $version: published"
      return 0
    elif grep -q -e "already exists on crates.io index" -e "already uploaded" "$log"; then
      echo "$crate $version: skipped, already on crates.io"
      return 0
    elif grep -q -e "too many new crates" -e "429 Too Many Requests" "$log"; then
      if [ "$limit" -ge "$LIMIT_WAIT_MAX" ]; then
        echo "$crate $version: still refused by crates.io's limit for new crate names after $limit waits; stopping here, a re-run resumes at this crate"
        exit 1
      fi
      limit=$((limit + 1))
      echo "$crate $version: waited $limit x $((LIMIT_WAIT_SECONDS / 60)) minutes on crates.io's limit for new crate names"
      sleep "$LIMIT_WAIT_SECONDS"
    elif grep -q -e "failed to select a version" -e "no matching package named" "$log"; then
      if [ "$unindexed" -ge "$UNINDEXED_WAIT_MAX" ]; then
        echo "$crate $version: a dependency is still not indexed after $unindexed waits; stopping here, a re-run resumes at this crate"
        exit 1
      fi
      unindexed=$((unindexed + 1))
      echo "$crate $version: waited for crates.io to index a dependency"
      sleep "$UNINDEXED_WAIT_SECONDS"
    else
      echo "$crate $version: failed; stopping here, a re-run resumes at this crate"
      exit 1
    fi
  done
}

verify() {
  local crate version n=0 missing=0 tries
  for crate in $PUBLISH_ORDER; do
    version="$(version_of "$crate")"
    tries=0
    until index_has "$crate" "$version"; do
      tries=$((tries + 1))
      if [ "$tries" -ge "$VERIFY_WAIT_MAX" ]; then
        echo "$crate $version is not on crates.io"
        missing=$((missing + 1))
        continue 2
      fi
      sleep "$VERIFY_WAIT_SECONDS"
    done
    n=$((n + 1))
  done
  if [ "$missing" -gt 0 ]; then
    exit 1
  fi
  echo "all $n crates are on crates.io at their versions"
}

case "$mode" in
  dry-run)
    args=()
    for crate in $PUBLISH_ORDER; do
      if ! index_has "$crate" "$(version_of "$crate")"; then
        args+=(-p "$crate")
      fi
    done
    if [ "${#args[@]}" -eq 0 ]; then
      echo "nothing to publish: every crate is already on crates.io"
      exit 0
    fi
    # Package and dry-upload without building the packages, then check each crate's library and
    # binaries alone in one target directory (MNT-010).
    "$CARGO" publish --dry-run --no-verify --locked "${args[@]}"
    for crate in $PUBLISH_ORDER; do
      for ((i = 1; i < ${#args[@]}; i += 2)); do
        if [ "${args[i]}" = "$crate" ]; then
          if ! "$CARGO" check --lib --bins --locked -p "$crate"; then
            echo "$crate: the check of its library and binaries failed"
            exit 1
          fi
        fi
      done
    done
    ;;
  publish)
    if [ "${#no_verify[@]}" -gt 0 ]; then
      echo "verification skipped: the dry run of this commit packaged the crates and checked each one's library and binaries"
    fi
    for crate in $PUBLISH_ORDER; do
      version="$(version_of "$crate")"
      if index_has "$crate" "$version"; then
        echo "$crate $version: skipped, already on crates.io"
        continue
      fi
      publish_one "$crate" "$version"
    done
    verify
    ;;
esac
