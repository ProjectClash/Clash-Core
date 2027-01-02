# AGENTS.md

Rules for everyone, person or tool, who changes this repository.

## How good is good enough

Do the hard, right thing. Reject workarounds, embrace the pain, and fix root causes. Caching, timeouts, limits, caps are a
crutch until the code is fast.

Push to the limits of physics. On hot paths and scale, never accept the first working result. Compute hardware limits in
bandwidth, cycles, cores, or frame time, iterate hard until near them, and keep only measured gains. Leave cold bugfixes
simple.

## Nothing private, ever

This repository is public and is developed in the open. What is pushed cannot be taken back.

- No real names, personal accounts, email addresses, device names, home paths, private repositories, internal ticket
  numbers, servers, subscriptions, credentials, signing identities or device logs. This holds for code, tests, commit
  messages, branch names, pull requests, comments and build output alike.
- Test data is made up: `example.com`, `192.0.2.0/24`, `2001:db8::/32`.
- Set `core.hooksPath` to `scripts/hooks` before the first commit. Never pass `--no-verify`.
- The maintainers' commits are by `The Clash Authors <TokenPLS@users.noreply.github.com>`, with `TZ=UTC`. No tool
  signatures or session links.
- When the leak gate stops something, take it out of the history. An entry in `scripts/leak-allow.txt` is for text that
  is certainly safe, with the reason.

## Changes

- Work on a branch and open a pull request. Nobody pushes to `main`, and only the maintainers merge, once CI is green.
- Write the failing test first. Run `scripts/check.sh` before pushing.
- Every change is attacked by reviewers who did not write it, as `docs/review.md` says. Hand them the task the script
  writes and nothing else: no summary, no reasons, no hints. Never write their answers or edit the record by hand.
- This is a core of its own, compatible with mihomo profiles. What `parity/` compares has to agree; where this core
  differs on purpose, list it with the reason.
- Other projects may be read for ideas. Their code is not copied without its license and notice.
- A new dependency needs a reason in the pull request. `deny.toml` holds the licenses and sources allowed.
- `unsafe` stays in the crates that need it, each block with its `SAFETY` comment.

## Working at the same time

Several sessions change this repository at once. What keeps them out of each other's way is that each has a working copy of its
own, a worktree or a clone, and that they change different files.

- A branch has one owner. Others do not push to it, rebase it, mend what its reviewers found, or start a round of review for
  it. The owner starts the rounds; the reviewers are still people or tools that did not write the change. For the branch of a
  contributor or a bot, a maintainer does what the owner would.
- To claim a ticket, read the open pull requests and run `scripts/take.sh NUMBER`. It makes the branch and a draft that names
  the files, and puts what the work is held to in front of you. For work without a ticket, push a branch with an empty commit
  and open such a draft by hand. Then look again: if two named the same file from the start, the lower number has it, and the
  other one yields. A file that is added later goes to whoever named it first.
- What an open pull request names is taken, draft or not, until it is merged or closed. If nothing was pushed for three hours and
  its text does not say what it waits for, a maintainer may give it to someone else.
- A change does one thing and starts from `main`. At most one that is not merged yet may lie below it, and the files of that one
  are open to it, too. That one is then the base of the pull request, and `scripts/review.py` is told so with
  `--base origin/BRANCH` at every step that takes it, or reviewers get both changes and CI refuses the record.
- A protocol stays in its own folder and its own files of cases. If it needs something outside of them, that comes first, as a
  small change of its own.
- `Cargo.toml`, `Cargo.lock`, `README.md`, `parity/README.md`, `parity/oracle/main.go` and the code that every protocol connects
  through are for one open change at a time. Others wait for it, or leave that part to a change that follows. Cases that the
  oracle does not know of yet wait with it, as nobody would compare them.
- Review comes last, when nothing else will change. If `main` has changed a file of the change, bring it in before the round, as the
  record would not survive it. After that bring it in only to merge, and not each time it moves.
- The oldest change that is ready goes first. While it waits for something its owner can do, its owner does nothing else.

## Workflows

- Every action is pinned to a full commit, and every downloaded tool to a checksum.
- Jobs start with no permissions and add what they need. `pull_request_target` is not used.
- Only the `publish` job of `release.yml` can write, and it runs no code from the repository.
