#!/usr/bin/env bash
# Installs the checkers CI uses into DIR, each held to a checksum. Usage: install-tools.sh DIR TOOL...
set -euo pipefail
[ "$(uname -sm)" = "Linux x86_64" ] || { echo "install-tools: Linux x86_64 only" >&2; exit 1; }
dir=$1
shift
mkdir -p "$dir"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch() { # url sha256 member
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$work/archive" "$1"
    echo "$2  $work/archive" | sha256sum -c --quiet -
    tar -xzf "$work/archive" -C "$work" "$3"
    install -m 755 "$work/$3" "$dir/$(basename "$3")"
}

for tool in "$@"; do
    case $tool in
    gitleaks) fetch \
        https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
        551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks ;;
    actionlint) fetch \
        https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz \
        8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 actionlint ;;
    cargo-deny) fetch \
        https://github.com/EmbarkStudios/cargo-deny/releases/download/0.20.2/cargo-deny-0.20.2-x86_64-unknown-linux-musl.tar.gz \
        9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f \
        cargo-deny-0.20.2-x86_64-unknown-linux-musl/cargo-deny ;;
    zizmor)
        echo "zizmor==1.34.0 --hash=sha256:e571bfa5d8d97da8c5979bd03a8748a3abb9a3aab029bb9e7411572e49537e10" >"$work/zizmor.txt"
        python3 -m venv "$dir/zizmor-env"
        "$dir/zizmor-env/bin/pip" install -q --require-hashes --only-binary=:all: -r "$work/zizmor.txt"
        ln -sf "$dir/zizmor-env/bin/zizmor" "$dir/zizmor" ;;
    *) echo "install-tools: unknown tool $tool" >&2; exit 1 ;;
    esac
done
