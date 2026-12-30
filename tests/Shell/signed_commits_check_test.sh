#!/bin/sh
#
# POSIX tests for .github/scripts/check-signed-commits.sh, which asks for
# verified commits in the pull requests of the maintainers only.
#
# Run with any POSIX shell: sh tests/Shell/signed_commits_check_test.sh

set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
check="$script_dir/.github/scripts/check-signed-commits.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
repository=owner/project
fork=someone/project
signed='{"sha":"aaa","commit":{"verification":{"verified":true,"reason":"valid"}}}'
unsigned='{"sha":"bbb","commit":{"verification":{"verified":false,"reason":"unsigned"}}}'

mkdir "$work/bin"
cat >"$work/bin/gh" <<'GH'
#!/bin/sh
case "$2" in
  repos/owner/project/pulls/7/commits*) printf '%s' "$FAKE_COMMITS" ;;
  repos/owner/project/pulls/7) echo "$FAKE_TOTAL" ;;
  *) exit 64 ;;
esac
GH
chmod +x "$work/bin/gh"

check_commits() {
  status=0
  log=$(PATH="$work/bin:$PATH" GH_REPO=$repository NUMBER=7 AUTHOR_ASSOCIATION="$1" HEAD_REPO="$2" \
    FAKE_TOTAL="$3" FAKE_COMMITS="$4" sh "$check" 2>&1) || status=$?
}

expect() {
  if [ "$2" = "$3" ]; then
    echo "ok - $1"
  else
    echo "NOT OK - $1: expected [$2], got [$3]"
    failures=$((failures + 1))
  fi
}

check_commits FIRST_TIME_CONTRIBUTOR "$fork" 2 "[[$signed],[$unsigned]]"
expect 'an unsigned commit of a contributor is only a warning' \
  '0 ::warning title=Unverified commit::bbb is not verified by GitHub (reason: unsigned)' "$status $log"

for association in OWNER MEMBER COLLABORATOR; do
  check_commits "$association" "$fork" 2 "[[$signed],[$unsigned]]"
  expect "an unsigned commit in a pull request of the $association fails" \
    '1 ::error title=Unverified commit::bbb is not verified by GitHub (reason: unsigned)' "$status $log"
done

check_commits CONTRIBUTOR "$repository" 1 "[[$unsigned]]"
expect 'an unsigned commit on a branch of this repository fails whoever opened the pull request' \
  '1 ::error title=Unverified commit::bbb is not verified by GitHub (reason: unsigned)' "$status $log"

check_commits OWNER "$repository" 1 "[[$signed]]"
expect 'a pull request whose commits are all verified passes' \
  '0 GitHub verified all 1 commits of this pull request.' "$status $log"

check_commits FIRST_TIME_CONTRIBUTOR "$fork" 251 "[[$signed]]"
expect 'a pull request whose commits GitHub does not all list fails' \
  '1 ::error::GitHub lists 1 of the 251 commits of this pull request, so the others cannot be checked. Keep it under 250 commits.' "$status $log"

if [ "$failures" -eq 0 ]; then
  echo "All signed commits check tests passed."
  exit 0
fi

echo "$failures signed commits check test(s) failed."
exit 1
