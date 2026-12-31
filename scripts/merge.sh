#!/usr/bin/env bash
# Squash-merges a pull request without publishing where the person who merges lives. Usage: merge.sh NUMBER
# GitHub dates the commit it makes in the time zone of whoever asks, unless the request names another.
set -euo pipefail
export TZ=UTC
repository=repos/ProjectClash/Clash-Core
head=$(gh api "$repository/pulls/$1" --jq 'select(.draft == false and .mergeable_state == "clean") | .head.sha')
[ -n "$head" ] || { echo "merge: #$1 is a draft, has failing checks or conflicts" >&2; exit 1; }
title=$(gh api "$repository/pulls/$1" --jq '"\(.title) (#\(.number))"')
# Without a message GitHub lists every commit of the branch.
commit=$(gh api -X PUT "$repository/pulls/$1/merge" -H 'Time-Zone: Etc/UTC' \
    -f merge_method=squash -f sha="$head" -f commit_title="$title" -f commit_message="" --jq .sha)
git fetch -q origin main
git show -s --format='%h %an, %ad, %cd: %s' "$commit"
[ "$(git show -s --date=format:%z --format='%ad%cd' "$commit")" = "+0000+0000" ] ||
    { echo "merge: the commit carries a time zone" >&2; exit 1; }
