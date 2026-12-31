# Repository settings

Files cannot set these, so check them after creating the repository and whenever the owners change.

| Where | Setting |
| --- | --- |
| General | Squash merging only; delete head branches; immutable releases on |
| Rules → Rulesets | Import `.github/rulesets/main.json` and `.github/rulesets/tags.json` |
| Actions → General | Allow actions by GitHub only; require a full commit SHA; approve every run from outside contributors; read-only workflow permissions; Actions may not create or approve pull requests |
| Environments | `release`, with a maintainer as required reviewer and `v*` tags as the only source |
| Advanced Security | Private vulnerability reporting, dependency graph, Dependabot alerts and security updates, secret scanning, push protection |
| Secrets | None |

The `release` workflow stops when the environment has no reviewer.
