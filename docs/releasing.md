# Releasing

1. In a pull request, set `version` in `Cargo.toml`, run `cargo check` so that `Cargo.lock` follows, and merge it.
2. Tag that commit on `main`: `git tag vX.Y.Z <commit> && git push origin vX.Y.Z`.
3. The `release` workflow checks the tag, the whole history and the code, then builds the five slices on a clean
   machine without a cache.
4. It waits. Read the results of the run, then approve the `release` environment.
5. It verifies the checksums, signs the provenance and publishes the files. Versions below 1.0 are pre-releases.

A published version never changes. A mistake is fixed with a new version.

No signing key or token is stored in the repository: the run's own short-lived identity signs the provenance.
