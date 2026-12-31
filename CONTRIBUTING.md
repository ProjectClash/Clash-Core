# Contributing

Open an issue before a large change. By contributing you license your work under GPL-3.0-or-later.

Before you push:

```sh
git config core.hooksPath scripts/hooks   # checks each commit and push for private material
scripts/check.sh                          # what CI runs on Linux
```

The hooks need `gitleaks` and a file of words that must never be published, one regular expression a line, at the path
`git rev-parse --git-path info/leak-words` prints. Git does not track that file.

The `Review` check stays red until a maintainer has had the change reviewed; see `docs/review.md`. Nothing is asked of you
for it.

Everything in a pull request is public for good: its commits, names, email addresses and time zones, even after a later
commit removes them. Use a GitHub `noreply` address if you do not want yours shown. Logs and profiles need their
servers, passwords and links taken out.

Code taken from another project needs a compatible license, its notice, and a line in the pull request that says where
it came from.

Maintainers merge with `scripts/merge.sh <number>`, which keeps their time zone out of the commit.
