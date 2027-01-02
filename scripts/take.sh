#!/usr/bin/env bash
# Takes a ticket, with the words in AGENTS.md that all work is held to. Usage: take.sh NUMBER [BASE]
# They go into the first commit and the draft, and are printed with the ticket. BASE is main if left out.
# `take.sh --check REVISION` says whether a commit that is not in main yet has them, as the hook for pushing asks.
set -euo pipefail
cd "$(dirname "$0")/.."
export TZ=UTC
words=$(awk '/^## /{on = $0 == "## How good is good enough"; next} on' AGENTS.md | sed '/./,$!d')
[ -n "$words" ] || { echo "take: AGENTS.md does not say what work is held to" >&2; exit 1; }
if [ "${1:-}" = --check ]; then
    said=$(git log --format=%B "$2" --not origin/main)
    [[ $said == *"$words"* ]] || { echo "take: start a ticket with scripts/take.sh, not by hand" >&2; exit 1; }
    exit
fi
[[ ${1:-} =~ ^[0-9]+$ ]] || { echo "Usage: take.sh NUMBER [BASE]" >&2; exit 2; }
branch=ticket/$1 base=${2:-main}
ticket=$(gh issue view "$1" --json title,state,labels,body)
field() { python3 -Ic 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1" <<<"$ticket"; }
[[ $(field state) == OPEN && $(field labels) == *"'name': 'ready'"* ]] ||
    { echo "take: #$1 is not ready" >&2; exit 1; }
git fetch -q origin
[ -z "$(git ls-remote origin "refs/heads/$branch")" ] || { echo "take: #$1 is taken" >&2; exit 1; }
git switch -q --no-track -c "$branch" "origin/$base"
git commit -q --allow-empty -m "Take ticket $1" -m "$words"
if ! git push -q origin "$branch"; then
    git checkout -q -
    git branch -q -D "$branch"
    echo "take: #$1 could not be taken; somebody may have been faster" >&2
    exit 1
fi
body=$(field body)
files=$(awk '/^\*\*Files\*\*/{on = 1} on && !NF{exit} on' <<<"$body")
gh pr create --draft --base "$base" --head "$branch" --title "$(field title)" \
    --body "$(printf 'Closes #%s\n\n%s\n\n## What this is held to\n\n%s' "$1" "$files" "$words")"
printf '\n%s\n\n%s\n\nRead AGENTS.md. The title of the draft becomes the commit on main: give it the form that git log shows.\n' "$words" "$body"
