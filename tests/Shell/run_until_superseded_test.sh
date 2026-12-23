#!/bin/sh
#
# POSIX tests for .github/scripts/run-until-superseded.sh, which stops a
# command of a push run once a newer commit lands on its branch.
#
# Run with any POSIX shell: sh tests/Shell/run_until_superseded_test.sh

set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
runner="$script_dir/.github/scripts/run-until-superseded.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
this_commit=1111111111111111111111111111111111111111
newer_commit=2222222222222222222222222222222222222222

mkdir "$work/bin"
cat >"$work/bin/git" <<'GIT'
#!/bin/sh
[ "$1" = ls-remote ] || exit 64
[ -f "$FAKE_BRANCH/head" ] || exit 128
printf '%s\t%s\n' "$(cat "$FAKE_BRANCH/head")" "$3"
GIT
chmod +x "$work/bin/git"

new_branch() {
  FAKE_BRANCH="$work/branch-$1"
  mkdir "$FAKE_BRANCH"
  if [ -n "$2" ]; then
    printf '%s\n' "$2" >"$FAKE_BRANCH/head"
  fi
  : >"$FAKE_BRANCH/output"
  export FAKE_BRANCH
}

run_until_superseded() {
  status=0
  PATH="$work/bin:$PATH" BRANCH_REF=refs/heads/1.x RUN_SHA=$this_commit POLL_SECONDS=1 \
    GITHUB_OUTPUT="$FAKE_BRANCH/output" sh "$runner" "$@" >"$FAKE_BRANCH/log" 2>&1 || status=$?
}

expect() {
  if [ "$2" = "$3" ]; then
    echo "ok - $1"
  else
    echo "NOT OK - $1: expected [$2], got [$3]"
    failures=$((failures + 1))
  fi
}

new_branch unchanged "$this_commit"
run_until_superseded sh -c 'touch "$1"; exit 3' sh "$FAKE_BRANCH/ran"
expect 'a command ends with its own status while the branch still points at the commit' \
  "3 ran " "$status $(ls "$FAKE_BRANCH" | grep -x ran) $(cat "$FAKE_BRANCH/output")"

new_branch already-moved "$newer_commit"
run_until_superseded sh -c 'touch "$1"' sh "$FAKE_BRANCH/ran"
expect 'a command is not started once the branch points at a newer commit' \
  "0  superseded=true" "$status $(ls "$FAKE_BRANCH" | grep -x ran) $(cat "$FAKE_BRANCH/output")"

new_branch moved-meanwhile "$this_commit"
(sleep 2 && printf '%s\n' "$newer_commit" >"$FAKE_BRANCH/head") &
run_until_superseded sh -c 'sleep 8; touch "$1"' sh "$FAKE_BRANCH/finished"
wait
expect 'a running command is stopped once a newer commit lands on the branch' \
  "0  superseded=true" "$status $(ls "$FAKE_BRANCH" | grep -x finished) $(cat "$FAKE_BRANCH/output")"

new_branch unreadable ''
run_until_superseded sh -c 'sleep 2; touch "$1"; exit 4' sh "$FAKE_BRANCH/ran"
expect 'a branch that cannot be read counts as unchanged' \
  "4 ran " "$status $(ls "$FAKE_BRANCH" | grep -x ran) $(cat "$FAKE_BRANCH/output")"

if [ "$failures" -eq 0 ]; then
  echo "All superseded run tests passed."
  exit 0
fi

echo "$failures superseded run test(s) failed."
exit 1
