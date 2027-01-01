#!/bin/sh
#
# POSIX tests for the `Run security audit` step of action.yml, run the way
# GitHub runs it: bash with errexit and pipefail. A fake
# `symfony-security-auditor` on PATH writes the report.
#
# Run with any POSIX shell: sh tests/Shell/action_audit_step_test.sh

set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

failures=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

expect() {
  if [ "$2" = "$3" ]; then
    echo "ok - $1"
  else
    echo "not ok - $1"
    echo "  expected: $3"
    echo "  actual:   $2"
    failures=$((failures + 1))
  fi
}

awk '
  /^      id: audit$/ { in_step = 1 }
  in_script && /^ {0,7}[^ ]/ { exit }
  in_script { sub(/^        /, ""); print }
  in_step && /^      run: \|$/ { in_script = 1 }
' "$script_dir/action.yml" > "$work/step.sh"

mkdir -p "$work/bin" "$work/project"
cat > "$work/bin/symfony-security-auditor" <<'AUDITOR'
#!/bin/sh
if [ -n "${AUDIT_FAILS_BEFORE_WRITING:-}" ]; then exit 1; fi
for argument in "$@"; do
  case "$argument" in
    --output=*)
      printf '{"complete":true,"files_discovered":1,"total_vulnerabilities":0,"risk_level":"SAFE","grade":"A"}' > "${argument#--output=}.new"
      mv "${argument#--output=}.new" "${argument#--output=}" ;;
  esac
done
AUDITOR
chmod +x "$work/bin/symfony-security-auditor"

run_step() {
  status=0
  : > "$work/outputs"
  (
    cd "$work/project"
    PATH="$work/bin:$PATH" GITHUB_OUTPUT="$work/outputs" SSA_MODE=standalone SSA_PROJECT_PATH=. SSA_FORMAT=json \
      SSA_OUTPUT="$work/report.json" SSA_BASELINE='' SSA_GENERATE_BASELINE='' SSA_SINCE='' SSA_FAIL_ON='' \
      SSA_MIN_SCORE='' SSA_FAIL_ON_INCOMPLETE='' SSA_EXTRA_ARGS='' \
      bash --noprofile --norc -e -o pipefail "$work/step.sh"
  ) > "$work/log" 2>&1 || status=$?
}

run_step
expect 'an audit runs when its report file does not exist yet' "$status $(grep '^report-written=' "$work/outputs")" '0 report-written=true'

AUDIT_FAILS_BEFORE_WRITING=1
export AUDIT_FAILS_BEFORE_WRITING
run_step
expect 'an audit that wrote no report publishes nothing of an earlier one' \
  "$(grep -E '^(exit-code|report-written|findings-count|highest-severity|grade|complete)=' "$work/outputs" | tr '\n' ' ')" \
  'exit-code=1 report-written=false complete= '

if [ "$failures" -gt 0 ]; then
  echo "$failures test(s) failed"
  exit 1
fi
