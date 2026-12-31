# Review

Whoever wrote a change is the worst judge of it. So each change is attacked by two reviewers who did not write it, and a
script, not the author, decides whether that counts. CI refuses a change without a valid record.

## What keeps it honest

| Risk | What the script does |
| --- | --- |
| The author's view rubs off | Each reviewer starts fresh in a copy with two commits, before and after. History, messages, pull request text and earlier findings are not in it |
| The reviewer nods it through | Each copy holds one small planted defect, a different one each, by preference one the tests do not notice. A reviewer that does not name it, near enough to the right line, fails the round |
| Findings that only sound right | A finding carries a script that shows the defect. It runs on the real change, in a copy of its own: only what fires there is proven |
| Trying again until it is green | A round that was started ends in the record, answered or not, and every earlier proof is run again. A round lost from the record comes back from a copy the clone keeps, and until then the change does not verify in that clone |
| Reviewing one thing and merging another | The record names the exact content of the change, and nothing else may change under `reviews/`. One changed byte and it no longer holds. A rebase that leaves the changed files alone keeps it |
| A change that loosens its own check | The task, the judging and the script CI runs are those from before the change. The workflow that calls it is not, so `scripts/merge.sh` checks again by itself. The report lists every guarding file and weakened test |

## Steps

```sh
scripts/review.py start --goal "what was asked for"   # prints a directory and a task for each reviewer
# a fresh reviewer for each one does what its TASK.md says
# wait until both say they are done
scripts/review.py finish                              # judges, and writes the record under reviews/
git add reviews && git commit                         # with the change, in the same pull request
scripts/review.py report                              # for the pull request
```

`scripts/review.py run` does all of it up to the record in one go, when the reviewers can be started from a shell. The
commands are local settings; each reads the task on standard input and works in the current directory. Two different
models find more than one model asked twice.

```sh
git config --add review.command "..."        # reviewer A
git config --add review.command "..."        # reviewer B
git config review.reference /path/to/mihomo  # optional: the source of the reference, for reviewers to read
```

## Closing a finding

- **Proven**: write the failing test, fix the defect, commit, review again. The proof has to stop firing.
- **Unproven**: fix it or not, and say which and why with `scripts/review.py answer ID "..."`. Without a proof nothing
  can show that it is gone, so it needs an answer in any case.
- **Proven but let through**: possible with an answer, which holds for that content only.

Fix what gets a change past its review, gives a wrong result or loses something, and review again. Every fix is new
code, so the rounds would never end if everything had to be fixed: what is left once a round finds only smaller things
may be let through with an answer.

## Who merges

`scripts/merge.sh` merges a change by itself when the checks pass and the report asks for no decision. It stops for a
maintainer, who then passes `--decided`, when

- a finding, proven or not, was closed by nothing but the author's word;
- a file that guards this repository changed: workflows, scripts, rules, manifests, the oracle, the parity tests;
- a test lost a line, had one changed, or was switched off. New tests alone do not count.

## What it does not do

- It cannot tell who wrote an answer. An author who forges the record gets past it, so the record keeps
  an honest author sober and does not stop a dishonest one.
- It does not judge what needs a device: memory in a network extension, battery, sleep.
- A reviewer that sets out to cheat, by looking for the other copy or by telling files apart by their digest, can. The
  planted defect is there for the one that does not look closely.
- What a reviewer reports next to the planted defect without a proof may be taken for it. The report shows what was.
- Whether a test was weakened is told from the text of the change. A test can be made useless in ways that do not show
  there; that is what reviewer B is for.
- Whoever deletes the clone, or renames the branch, loses rounds that were not committed.
- It is no sandbox. Read a stranger's change before running a review on it. The proofs in a record that came with
  a branch are not run until `--trust-record` says that someone has read them.
