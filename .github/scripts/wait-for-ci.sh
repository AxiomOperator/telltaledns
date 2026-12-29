#!/bin/sh
# REQ: OPS-004, NFR-005 (ADR-336) — waits until the CI workflow has finished on a commit; succeeds only if it
# passed. Edge builds are published after it.
#
#   GH_TOKEN=... .github/scripts/wait-for-ci.sh <commit>
#
# WAIT_TRIES looks (default 100), WAIT_SECS apart (default 60). A commit without a run counts as not
# finished: the run may not have been listed yet.
set -eu
sha=${1:?usage: wait-for-ci.sh <commit>}
tries=${WAIT_TRIES:-100}
state=missing
while [ "$tries" -gt 0 ]; do
  state=$(gh run list --workflow ci.yml --commit "$sha" --limit 1 --json status,conclusion \
    --jq '.[0] // empty | "\(.status) \(.conclusion)"' 2>/dev/null) || state=
  case "$state" in
    "completed success") echo "CI passed on $sha"; exit 0 ;;
    completed*) break ;;
  esac
  tries=$((tries - 1))
  [ "$tries" -eq 0 ] || sleep "${WAIT_SECS:-60}"
done
echo "::error title=edge not published::CI on $sha is '${state:-missing}', not a success" >&2
exit 1
