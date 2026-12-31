#!/usr/bin/env bash
# The checks CI runs on Linux, in one command.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
python3 -B -m unittest discover -s scripts/tests
shellcheck scripts/*.sh scripts/hooks/*
actionlint
zizmor --offline --persona=pedantic .github
