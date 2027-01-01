# AGENTS.md

Rules for everyone, person or tool, who changes this repository.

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

Several sessions change this repository at once. What keeps them out of each other's way is that they change different files.

- A branch has one owner. Nobody else pushes to it, rebases it, reviews it or mends what its reviewers found.
- Before starting, `git fetch` and read the open pull requests. Then push the branch and open a draft that names the files it
  will change. That is the claim: what an open draft names is taken, and doing it a second time is waste.
- A change does one thing and starts from `main`. At most one that is not merged yet may lie below it, and then that one is
  its base, so that CI and reviewers see its own part only.
- A protocol stays in its folder under `proxies/` and its own files under `parity/`. If it needs something outside of them,
  that comes first, as a small change of its own.
- `Cargo.toml`, `Cargo.lock`, `README.md`, `parity/README.md`, `outbound.rs` and `tunnel.rs` are for one open change at a time. The
  others wait for it, or leave that part to a change that follows.
- Review comes last, when nothing else will change. A record holds while the files of the change stay as they are: bring
  `main` in when it is time to merge, and not each time it moves.
- The oldest change that is ready goes first. While it waits for something its owner can do, its owner does nothing else.

## Workflows

- Every action is pinned to a full commit, and every downloaded tool to a checksum.
- Jobs start with no permissions and add what they need. `pull_request_target` is not used.
- Only the `publish` job of `release.yml` can write, and it runs no code from the repository.
