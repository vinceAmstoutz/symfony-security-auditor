#!/bin/sh
#
# Fails on a commit GitHub did not verify in a maintainer's pull request: its
# author is an owner, a member or a collaborator of the repository, or its
# branch lives there, which takes write access. In anyone else's it only warns.
#
#   GH_REPO=owner/name NUMBER=123 AUTHOR_ASSOCIATION=CONTRIBUTOR HEAD_REPO=fork/name \
#     sh .github/scripts/check-signed-commits.sh

set -eu

commits=$(gh api "repos/$GH_REPO/pulls/$NUMBER/commits?per_page=100" --paginate --slurp)
listed=$(printf '%s' "$commits" | jq 'add // [] | length')
total=$(gh api "repos/$GH_REPO/pulls/$NUMBER" --jq .commits)
if [ "$listed" != "$total" ]; then
  echo "::error::GitHub lists $listed of the $total commits of this pull request, so the others cannot be checked. Keep it under 250 commits."
  exit 1
fi

unverified=$(printf '%s' "$commits" | jq -r 'add // [] | .[] | select(.commit.verification.verified != true) | "\(.sha) is not verified by GitHub (reason: \(.commit.verification.reason))"')
if [ -z "$unverified" ]; then
  echo "GitHub verified all $total commits of this pull request."
  exit 0
fi

level=warning
case "$AUTHOR_ASSOCIATION $HEAD_REPO" in
  'OWNER '* | 'MEMBER '* | 'COLLABORATOR '* | *" $GH_REPO") level=error ;;
esac

printf '%s\n' "$unverified" | sed "s/^/::$level title=Unverified commit::/"
[ "$level" = warning ]
