#!/usr/bin/env bash
# Squash-merges a pull request without publishing where the person who merges lives. Usage: merge.sh NUMBER [--decided]
# `--decided` says that a maintainer has read the report and wants the change all the same.
# GitHub dates the commit it makes in the time zone of whoever asks, unless the request names another.
set -euo pipefail
export TZ=UTC
repository=repos/ProjectClash/Clash-Core
head=$(gh api "$repository/pulls/$1" --jq 'select(.draft == false and .mergeable_state == "clean") | .head.sha')
[ -n "$head" ] || { echo "merge: #$1 is a draft, has failing checks or conflicts" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git fetch -q origin main "$head"
# The script on main, so a change cannot loosen its own check.
git show origin/main:scripts/review.py >"$work/review.py"
python3 "$work/review.py" verify --base origin/main --head "$head"
decision=0
python3 "$work/review.py" report --gate --base origin/main --head "$head" || decision=$?
case "$decision:${2:-}" in
0:* | 3:--decided) ;;
3:*) echo "merge: a maintainer has to decide on the points above" >&2; exit 1 ;;
*) echo "merge: the report failed" >&2; exit 1 ;;
esac
title=$(gh api "$repository/pulls/$1" --jq '"\(.title) (#\(.number))"')
# Without a message GitHub lists every commit of the branch.
commit=$(gh api -X PUT "$repository/pulls/$1/merge" -H 'Time-Zone: Etc/UTC' \
    -f merge_method=squash -f sha="$head" -f commit_title="$title" -f commit_message="" --jq .sha)
echo "merge: merged as $commit"
# From here on nothing is a failure of the merge. GitHub still dates the author by the account's own settings.
if git fetch -q origin main && zone=$(git show -s --date=format:%z --format='%ad%cd' "$commit"); then
    [ "$zone" = "+0000+0000" ] || echo "merge: the commit carries a time zone" >&2
else
    echo "merge: the commit could not be looked at" >&2
fi
