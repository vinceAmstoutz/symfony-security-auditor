#!/bin/sh
#
# Infection replaces PHP's file stream wrapper in every mutant run, and that
# wrapper cannot stat a dangling symlink or an unreadable path. A test of such
# a path fails there with no mutation at all, so Infection counts it as the
# killer of every mutant it covers. Those tests carry the group below, which
# infection.json5 leaves out of mutant runs. This check runs the suite under
# the same wrapper with no mutation and fails when a test outside the group
# fails there.
#
# usage: sh .github/scripts/check-infection-false-kills.sh

set -eu

group=fails-under-infection
phpunit=${PHPUNIT_BIN:-vendor/bin/phpunit}
root=$(pwd)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat >"$work/bootstrap.php" <<PHP
<?php
\\Phar::loadPhar('$root/bin/infection', 'infection.phar');
require_once 'phar://$root/bin/infection/vendor/infection/include-interceptor/src/IncludeInterceptor.php';
\\Infected\\Infection\\StreamWrapper\\IncludeInterceptor::intercept(__FILE__, __FILE__);
\\Infected\\Infection\\StreamWrapper\\IncludeInterceptor::enable();
require_once '$root/tests/bootstrap.php';
PHP

if ! "$phpunit" --bootstrap "$work/bootstrap.php" --no-extensions --exclude-group "$group"; then
  echo "::error::A test outside the $group group fails under Infection with no mutation: give it #[Group('$group')]."
  exit 1
fi

echo "No test outside the $group group fails under Infection with no mutation."
