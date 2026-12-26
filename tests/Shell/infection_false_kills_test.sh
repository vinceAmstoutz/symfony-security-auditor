#!/bin/sh
#
# POSIX tests for .github/scripts/check-infection-false-kills.sh, which keeps a
# test that fails under Infection with no mutation from counting as a kill.
#
# Run with any POSIX shell: sh tests/Shell/infection_false_kills_test.sh

set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
check="$script_dir/.github/scripts/check-infection-false-kills.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0

cat >"$work/phpunit" <<'PHPUNIT'
#!/bin/sh
cp "$2" "$FAKE_RUN/bootstrap.php"
shift 2
printf '%s\n' "$*" >"$FAKE_RUN/arguments"
exit "$(cat "$FAKE_RUN/status")"
PHPUNIT
chmod +x "$work/phpunit"

new_run() {
  FAKE_RUN="$work/run-$1"
  mkdir "$FAKE_RUN"
  printf '%s\n' "$2" >"$FAKE_RUN/status"
  export FAKE_RUN
}

check_false_kills() {
  status=0
  (cd "$script_dir" && PHPUNIT_BIN="$work/phpunit" sh "$check") >"$FAKE_RUN/log" 2>&1 || status=$?
}

expect() {
  if [ "$2" = "$3" ]; then
    echo "ok - $1"
  else
    echo "NOT OK - $1: expected [$2], got [$3]"
    failures=$((failures + 1))
  fi
}

new_run clean 0
check_false_kills
expect 'the check passes when no test outside the group fails under the interceptor' \
  "0" "$status"
expect 'the suite runs under the interceptor of Infection, without the group and without the extensions' \
  "1 --no-extensions --exclude-group fails-under-infection" \
  "$(grep -c 'IncludeInterceptor::enable();' "$FAKE_RUN/bootstrap.php") $(cat "$FAKE_RUN/arguments")"

new_run ungrouped-failure 2
check_false_kills
expect 'a test outside the group that fails under the interceptor fails the check' \
  "1 ::error::A test outside the fails-under-infection group fails under Infection with no mutation: give it #[Group('fails-under-infection')]." \
  "$status $(grep '^::error::' "$FAKE_RUN/log")"

if [ "$failures" -eq 0 ]; then
  echo "All Infection false kill tests passed."
  exit 0
fi

echo "$failures Infection false kill test(s) failed."
exit 1
