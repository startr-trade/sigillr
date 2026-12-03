#!/usr/bin/env bash
# SPK-003 E2: no-C proof of one probe crate per candidate: `cargo check` with the C and C++ compilers
# and cmake made to fail, so any build script that needs a compiler fails the build.
# Usage (from the repository root, through the shared build worktree):
#   sbuild <commit> spikes/spk003/e2/noc.sh <probe> ...
# Prints one line per probe: "<probe> NO-C-OK" or "<probe> NEEDS-C".
set -u
cd "$(dirname "$0")"
for p in "$@"; do
  if CC=/bin/false CXX=/bin/false CMAKE=/bin/false AR=/bin/false \
     cargo check -q --locked --manifest-path "$p/Cargo.toml" >"/tmp/sigillr-022-spk003-noc-$p.log" 2>&1; then
    echo "$p NO-C-OK"
  else
    echo "$p NEEDS-C ($(grep -c -E 'failed to run custom build command' "/tmp/sigillr-022-spk003-noc-$p.log") build scripts failed; log /tmp/sigillr-022-spk003-noc-$p.log)"
  fi
done
