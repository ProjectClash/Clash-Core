# Clash Core

[简体中文](README.zh-CN.md)

Clash Core is the proxy core for Clash: independently developed, written from scratch in Rust, and made for Apple
platforms. iOS, macOS and tvOS come first in its design, above all the little memory a network extension gets.

It follows its own roadmap and holds no code of another core. It is compatible with Clash profiles as
[mihomo](https://github.com/MetaCubeX/mihomo) reads them, so that existing ones keep working.

**Status: early. It passes connections on directly or refuses them, as the rules say. It speaks no proxy protocol yet.**

| Part | State |
| --- | --- |
| Rules, `sub-rules` | Read and matched as in mihomo v1.19.36 |
| Rule sets: domain, ipcidr and classical, in YAML, text and MRS | Same |
| GEOSITE, GEOIP, IP-ASN | Same. What is missing is fetched, for now by the app that holds the core |
| Profiles | Fields, defaults and errors as in mihomo v1.19.36, for all types of proxies and listeners too. Groups, providers, rules, `hosts`, `dns` and `sniffer` are made ready to use. Profiles and the files of providers may be encrypted with age |
| Ways in: HTTP, SOCKS4, SOCKS4a, SOCKS5 with UDP, all of them on one port, with logins and `lan-allowed-ips` | What clients and servers read and write is as with mihomo v1.19.36. A plain request for an `https:` address is refused |
| Ways out: `DIRECT`, `REJECT`, `REJECT-DROP` | Names are looked up by the system. A group is its first member |
| Proxy protocols, DNS, switching groups, API, TUN | Not yet |

## Compatibility

Being compatible is tested, not claimed: CI puts the same made-up cases to mihomo and to this core and compares the
answers, down to the words of an error. [parity/](parity/README.md) says how, and what is not compared yet.

## Running

```sh
cargo run --release -p clash -- -d folder   # reads folder/config.yaml
```

`-t` only tests the profile. `-h` lists the rest.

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

[GPL-3.0-or-later](LICENSE).
