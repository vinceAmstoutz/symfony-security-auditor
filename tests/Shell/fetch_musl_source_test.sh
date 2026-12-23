#!/bin/sh
#
# POSIX tests for .github/scripts/fetch-musl-source.sh, which puts the musl
# tarball static-php-cli builds its wrapper from in the downloads directory.
#
# Run with any POSIX shell: sh tests/Shell/fetch_musl_source_test.sh

set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
fetcher="$script_dir/.github/scripts/fetch-musl-source.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0

mkdir "$work/bin" "$work/served"
cat >"$work/bin/curl" <<'CURL'
#!/bin/sh
for argument in "$@"; do
  if [ "${previous:-}" = -o ]; then
    output=$argument
  fi
  previous=$argument
  url=$argument
done
printf '%s\n' "$url" >>"$FAKE_CASE/asked"
printf '%s\n' "$*" >"$FAKE_CASE/arguments"
host=${url#https://}
host=${host%%/*}
[ -f "$FAKE_SERVED/$host" ] || exit 28
cp "$FAKE_SERVED/$host" "$output"
CURL
chmod +x "$work/bin/curl"

printf 'the musl release tarball' >"$work/tarball"
tarball_sha256=$(sha256sum "$work/tarball" | cut -d' ' -f1)

new_case() {
  FAKE_CASE="$work/case-$1"
  FAKE_SERVED="$FAKE_CASE/served"
  mkdir -p "$FAKE_SERVED"
  : >"$FAKE_CASE/asked"
  export FAKE_CASE FAKE_SERVED
}

fetch_musl_source() {
  status=0
  PATH="$work/bin:$PATH" MUSL_SHA256=$tarball_sha256 \
    MUSL_SOURCES='https://first.example/musl.tar.gz https://second.example/musl.tar.gz' \
    sh "$fetcher" "$FAKE_CASE/downloads" >"$FAKE_CASE/log" 2>&1 || status=$?
}

expect() {
  if [ "$2" = "$3" ]; then
    echo "ok - $1"
  else
    echo "NOT OK - $1: expected [$2], got [$3]"
    failures=$((failures + 1))
  fi
}

new_case first-source
cp "$work/tarball" "$FAKE_SERVED/first.example"
fetch_musl_source
expect 'the tarball of the first source lands in the downloads directory' \
  "0 the musl release tarball" "$status $(cat "$FAKE_CASE/downloads/musl-1.2.5.tar.gz" 2>/dev/null || true)"

new_case second-source
cp "$work/tarball" "$FAKE_SERVED/second.example"
fetch_musl_source
expect 'a source that does not answer is named and the next one is asked' \
  "0 the musl release tarball 1" \
  "$status $(cat "$FAKE_CASE/downloads/musl-1.2.5.tar.gz" 2>/dev/null || true) $(grep -c '^::warning::https://first.example/musl.tar.gz did not answer' "$FAKE_CASE/log" || true)"

new_case other-content
printf 'something else' >"$FAKE_SERVED/first.example"
cp "$work/tarball" "$FAKE_SERVED/second.example"
fetch_musl_source
expect 'a file that is not the pinned tarball stops the build and is not kept' \
  "1 absent 1" \
  "$status $([ -e "$FAKE_CASE/downloads/musl-1.2.5.tar.gz" ] && echo kept || echo absent) $(grep -c '^::error::https://first.example/musl.tar.gz served a file that is not the pinned musl-1.2.5.tar.gz' "$FAKE_CASE/log" || true)"

new_case no-source
fetch_musl_source
expect 'the build stops when no source answers' \
  "1 1" "$status $(grep -c '^::error::no source served musl-1.2.5.tar.gz' "$FAKE_CASE/log" || true)"

new_case lock-entry
cp "$work/tarball" "$FAKE_SERVED/first.example"
fetch_musl_source
expect 'the tarball is registered the way static-php-cli locks an archive it downloaded' \
  "{\"musl-1.2.5\": {\"source_type\": \"archive\", \"filename\": \"musl-1.2.5.tar.gz\", \"move_path\": null, \"lock_as\": 1, \"hash\": \"$(sha1sum "$work/tarball" | cut -d' ' -f1)\"}}" \
  "$(cat "$FAKE_CASE/downloads/.lock.json" 2>/dev/null || true)"

new_case existing-lock
cp "$work/tarball" "$FAKE_SERVED/first.example"
mkdir "$FAKE_CASE/downloads"
printf '{"php-src": {}}' >"$FAKE_CASE/downloads/.lock.json"
fetch_musl_source
expect 'a downloads directory static-php-cli already locked is left as it is' \
  '1 {"php-src": {}} 0' "$status $(cat "$FAKE_CASE/downloads/.lock.json") $(wc -l <"$FAKE_CASE/asked" | tr -d ' ')"

new_case default-sources
status=0
PATH="$work/bin:$PATH" sh "$fetcher" "$FAKE_CASE/downloads" >"$FAKE_CASE/log" 2>&1 || status=$?
expect 'musl.libc.org is asked first, then Launchpad and the Ubuntu archive, which carry the same tarball' \
  "1 https://musl.libc.org/releases/musl-1.2.5.tar.gz https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/musl/1.2.5-3/musl_1.2.5.orig.tar.gz https://archive.ubuntu.com/ubuntu/pool/universe/m/musl/musl_1.2.5.orig.tar.gz" \
  "$status $(tr '\n' ' ' <"$FAKE_CASE/asked" | sed 's/ $//')"

new_case default-checksum
cp "$work/tarball" "$FAKE_SERVED/musl.libc.org"
status=0
PATH="$work/bin:$PATH" sh "$fetcher" "$FAKE_CASE/downloads" >"$FAKE_CASE/log" 2>&1 || status=$?
expect 'a file that is not the musl 1.2.5 release is refused without any checksum given' \
  "1 1" "$status $(grep -c '^::error::https://musl.libc.org/releases/musl-1.2.5.tar.gz served a file that is not the pinned musl-1.2.5.tar.gz' "$FAKE_CASE/log" || true)"

new_case guarded-download
cp "$work/tarball" "$FAKE_SERVED/first.example"
fetch_musl_source
expect 'a source is asked over HTTPS only, redirects included, and gets 15 seconds to connect' \
  "--proto =https --proto-redir =https --connect-timeout 15" \
  "$(grep -o -e '--proto =https --proto-redir =https --connect-timeout 15' "$FAKE_CASE/arguments" || true)"

if [ "$failures" -gt 0 ]; then
  echo "$failures test(s) failed"
  exit 1
fi
echo 'all tests passed'
