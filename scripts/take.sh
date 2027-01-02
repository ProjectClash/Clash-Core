#!/usr/bin/env bash
# Takes a ticket, with the words in AGENTS.md that all work is held to. Usage: take.sh NUMBER [BASE]
# They go into the first commit and the draft, and are printed with the ticket. BASE is main if left out.
# `take.sh --check REVISION NUMBER` says whether the ticket was taken like this, as the hook for pushing asks.
set -euo pipefail
cd "$(dirname "$0")/.."
export TZ=UTC
fail() { echo "take: $*" >&2; exit 1; }
# What the work is held to, as a revision has it.
held_to() {
    local words
    words=$(git show "$1:AGENTS.md" | awk '/^## /{on = $0 == "## How good is good enough"; next} on' | sed '/./,$!d')
    [ -n "$words" ] || fail "AGENTS.md does not say what work is held to"
    printf '%s' "$words"
}
if [ "${1:-}" = --check ]; then
    # With the words as they were when it was taken, and not as they are now.
    for commit in $(git rev-list --grep="^Take ticket $3\$" "$2"); do
        words=$(held_to "$commit^") || continue
        [[ $(git log -1 --format=%B "$commit") != "Take ticket $3"$'\n\n'"$words"$'\n\nClaim: '* ]] || exit 0
    done
    fail "start a ticket with scripts/take.sh, not by hand"
fi
# The number becomes the name of the branch, so there is only one way to write it.
[[ ${1:-} =~ ^[1-9][0-9]*$ ]] || { echo "Usage: take.sh NUMBER [BASE]" >&2; exit 2; }
branch=ticket/$1 base=${2:-main}
[ -z "$(git status --porcelain --untracked-files=no)" ] || fail "commit your other work first"
! git show-ref -q --verify "refs/heads/$branch" || fail "there is a branch $branch here"
ticket=$(gh issue view "$1" --json title,state,labels,body)
# Text that was written in a browser has other line ends.
field() { python3 -Ic 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1" <<<"$ticket" | tr -d '\r'; }
[[ $(field state) == OPEN && $(field labels) == *"'name': 'ready'"* ]] || fail "#$1 is not ready"
title=$(field title) body=$(field body)
# All from **Files** to the next heading, line or paragraph in bold.
files=$(awk '/^#+ / || !text && /^(\*\*|---)/{on = 0} /^\*\*Files\*\*/{on = 1} on{print NF ? $0 : ""} {text = NF}' <<<"$body")
[[ $files == *\`* ]] || fail "#$1 names no files: it needs a paragraph that begins with **Files** and has them in backticks"
git fetch -q origin
words=$(held_to "origin/$base")
# The hook takes ticket/7-tests for a branch of ticket 7 as well.
claimed() { git ls-remote origin "refs/heads/$branch" "refs/heads/${branch}[!0-9]*"; }
there=$(claimed)
[ -z "$there" ] || fail "#$1 is taken"
# Two that come in the same second would make the same commit, and both be told that it is there.
claim=$(python3 -Ic 'import secrets; print(secrets.token_hex(8))')
commit=$(git commit-tree "origin/$base^{tree}" -p "origin/$base" -m "Take ticket $1" -m "$words" -m "Claim: $claim")
# First what may fail here, as with a file that is in the way. From then on, whatever fails gives the ticket back.
git switch -q --no-track -c "$branch" "$commit"
give_back() {
    # A push may come through and fail all the same.
    if [[ $(git ls-remote origin "refs/heads/$branch" || echo "$commit") == "$commit"* ]]; then
        git push -q --force-with-lease="refs/heads/$branch:$commit" origin ":refs/heads/$branch" ||
            echo "take: $branch may still be on the remote; delete it there" >&2
    fi
    git checkout -q - && git branch -q -D "$branch"
}
trap give_back EXIT
# Only if there is no such branch: whoever comes first has it.
if ! git push -q --force-with-lease="refs/heads/$branch:" origin "$commit:refs/heads/$branch"; then
    there=$(claimed)
    [[ -z $there || $there == "$commit"* ]] || fail "#$1 is taken"
    fail "#$1 could not be pushed"
fi
gh pr create --draft --base "$base" --head "$branch" --title "$title" \
    --body "$(printf 'Closes #%s\n\n%s\n\n## What this is held to\n\n%s' "$1" "$files" "$words")" ||
    fail "#$1 has no draft, so it is given back"
trap - EXIT
printf '\n%s\n\n%s\n\nRead AGENTS.md. The title of the draft becomes the commit on main: give it the form that git log shows.\n' "$words" "$body"
