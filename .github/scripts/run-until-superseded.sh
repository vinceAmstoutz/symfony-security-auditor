#!/bin/sh
#
# Runs a command of a push run until a newer commit lands on the branch, so the
# run of a commit that is no longer the branch's head ends early instead of
# being cancelled, which would mark that commit as failed.
#
# Exits with the command's status when the command ends first. Once the branch
# points at another commit, before the command starts or while it runs, the
# command is left out or stopped, "superseded=true" is written to
# $GITHUB_OUTPUT and the script exits 0.
#
#   BRANCH_REF=refs/heads/1.x RUN_SHA=<sha> sh .github/scripts/run-until-superseded.sh <command> [<argument>...]

set -eu

remote=${BRANCH_REMOTE:-origin}
poll_seconds=${POLL_SECONDS:-60}

superseding_commit() {
  head=$(git ls-remote "$remote" "$BRANCH_REF" | cut -f1)
  if [ "$head" != "$RUN_SHA" ]; then
    printf '%s' "$head"
  fi
}

report_superseded() {
  echo "::notice::$BRANCH_REF moved on to $1, whose own run covers this commit: stopped here."
  echo "superseded=true" >>"${GITHUB_OUTPUT:-/dev/null}"
}

newer=$(superseding_commit)
if [ -n "$newer" ]; then
  report_superseded "$newer"
  exit 0
fi

"$@" &
command_pid=$!

waited=0
while kill -0 "$command_pid" 2>/dev/null; do
  sleep 1
  waited=$((waited + 1))
  if [ "$waited" -lt "$poll_seconds" ]; then
    continue
  fi
  waited=0
  newer=$(superseding_commit)
  if [ -n "$newer" ]; then
    kill "$command_pid" 2>/dev/null || true
    wait "$command_pid" 2>/dev/null || true
    report_superseded "$newer"
    exit 0
  fi
done

status=0
wait "$command_pid" || status=$?
exit "$status"
