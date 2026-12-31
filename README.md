# Clash Core

[简体中文](README.zh-CN.md)

The Clash core, being rewritten in Rust. It takes its behaviour from the Go core in
[ProjectClash/Clash](https://github.com/ProjectClash/Clash).

**Status: just started. It does not proxy anything yet.** The repository holds the build, the checks and the release
process; the core comes next. For something that works today, use the Go core.

## Building

`rustup` installs the pinned toolchain on first use.

```sh
cargo test --workspace
```

`Clash.xcframework` needs macOS and Xcode:

```sh
scripts/build-apple.sh
```

| Slice | Architectures | Oldest system |
| --- | --- | --- |
| iOS | arm64 | 15.0 |
| iOS Simulator | arm64, x86_64 | 15.0 |
| macOS | arm64, x86_64 | 13.0 |
| tvOS | arm64 | 17.0 |
| tvOS Simulator | arm64 | 17.0 |

## Verifying a release

Releases are built by GitHub Actions from a tag on `main` and carry a signed record of where they came from:

```sh
gh attestation verify Clash.xcframework.zip --repo ProjectClash/Clash-Core
```

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## License

[GPL-3.0-or-later](LICENSE). The Go core this one follows is built on
[mihomo](https://github.com/MetaCubeX/mihomo), under GPL-3.0.
