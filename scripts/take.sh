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
git fetch -q origin
words=$(held_to "origin/$base")
# Two that come in the same second would make the same commit, and both be told that it is there.
claim=$(python3 -Ic 'import secrets; print(secrets.token_hex(8))')
commit=$(git commit-tree "origin/$base^{tree}" -p "origin/$base" -m "Take ticket $1" -m "$words" -m "Claim: $claim")
# Only if there is no such branch: whoever comes first has it.
if ! git push -q --force-with-lease="refs/heads/$branch:" origin "$commit:refs/heads/$branch"; then
    [ -z "$(git ls-remote origin "refs/heads/$branch")" ] || fail "#$1 is taken"
    fail "#$1 could not be pushed"
fi
body=$(field body)
files=$(awk '/^\*\*Files\*\*/{on = 1} on && !NF{exit} on' <<<"$body")
if ! gh pr create --draft --base "$base" --head "$branch" --title "$(field title)" \
    --body "$(printf 'Closes #%s\n\n%s\n\n## What this is held to\n\n%s' "$1" "$files" "$words")"; then
    git push -q --force-with-lease="refs/heads/$branch:$commit" origin ":refs/heads/$branch"
    fail "#$1 has no draft, so it was given back"
fi
git switch -q --no-track -c "$branch" "$commit"
printf '\n%s\n\n%s\n\nRead AGENTS.md. The title of the draft becomes the commit on main: give it the form that git log shows.\n' "$words" "$body"
