#!/usr/bin/env bash
# Print the id of the newest successful release dry run of a commit on main, or nothing (MNT-007).
# Usage: scripts/find-dry-run.sh <sha>
#
# A dry run is titled `release dry run <sha>` (release.yml's run-name). The tag run uses the id to
# take that run's archives instead of building them again. Prints nothing, and exits 0, when no run
# of that title succeeded on main for the commit. Env: GH (default gh) lets a test use a stand-in;
# GITHUB_REPOSITORY is <owner>/<repo>.
set -euo pipefail

sha="${1:?usage: find-dry-run.sh <sha>}"
GH="${GH:-gh}"
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
title="release dry run ${sha}"

"$GH" api "repos/${repo}/actions/workflows/release.yml/runs?head_sha=${sha}&event=workflow_dispatch&status=success&per_page=30" \
  | jq -r --arg title "$title" '
      [.workflow_runs[] | select(.display_title == $title and .head_branch == "main")]
      | sort_by(.created_at) | last | .id // empty'
