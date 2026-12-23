#!/bin/sh
#
# Puts the musl release tarball in the downloads directory of static-php-cli,
# whose doctor builds the musl wrapper from it and knows one source only,
# musl.libc.org: when that host is down, no Linux binary builds.
#
# usage: sh .github/scripts/fetch-musl-source.sh [downloads directory]

set -eu

downloads=${1:-downloads}
archive=musl-1.2.5.tar.gz
fetched="$downloads/$archive.fetched"
lock="$downloads/.lock.json"
sha256=${MUSL_SHA256:-a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4}
sources=${MUSL_SOURCES:-"https://musl.libc.org/releases/$archive \
https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/musl/1.2.5-3/musl_1.2.5.orig.tar.gz \
https://archive.ubuntu.com/ubuntu/pool/universe/m/musl/musl_1.2.5.orig.tar.gz"}

if [ -e "$lock" ]; then
  echo "::error::$lock exists already: fetch $archive before static-php-cli downloads anything"
  exit 1
fi

mkdir -p "$downloads"

for source in $sources; do
  if curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 -o "$fetched" "$source"; then
    if ! echo "$sha256  $fetched" | sha256sum -c - >/dev/null 2>&1; then
      echo "::error::$source served a file that is not the pinned $archive"
      exit 1
    fi
    mv "$fetched" "$downloads/$archive"
    printf '{"%s": {"source_type": "archive", "filename": "%s", "move_path": null, "lock_as": 1, "hash": "%s"}}\n' \
      "${archive%.tar.gz}" "$archive" "$(sha1sum "$downloads/$archive" | cut -d' ' -f1)" >"$lock"
    exit 0
  fi
  echo "::warning::$source did not answer, asking the next source"
done

echo "::error::no source served $archive"
exit 1
