# Clash Core

[简体中文](README.zh-CN.md)

Clash Core is the proxy core for Clash: independently developed, written from scratch in Rust, and made for Apple
platforms. iOS, macOS and tvOS come first in its design, above all the little memory a network extension gets.

It follows its own roadmap and holds no code of another core.

**Profiles are those of mihomo: what [its `config.yaml`](https://github.com/MetaCubeX/mihomo/blob/Meta/docs/config.yaml) lists, this core reads.**
The table below says which parts already work.

**Status: early. Of the proxy protocols it speaks Trojan, VLESS and VMess.**

| Part | State |
| --- | --- |
| Rules, `sub-rules` | Read and matched as in mihomo v1.19.36 |
| Rule sets: domain, ipcidr and classical, in YAML, text and MRS | Read and matched as in mihomo v1.19.36, but a profile can only use those of type `inline` yet. The files of type `file` and `http` are not read, so that such a set matches nothing but its `payload`. The log says so |
| GEOSITE, GEOIP, IP-ASN | Matched as in mihomo v1.19.36. What is missing is fetched, for now by the app that holds the core |
| Profiles | Fields, defaults and errors as in mihomo v1.19.36, for all types of proxies and listeners too. Groups, providers, rules, `hosts`, `dns` and `sniffer` are made ready to use. Profiles and the files of providers may be encrypted with age |
| Ways in: HTTP, SOCKS4, SOCKS4a, SOCKS5 with UDP, all of them on one port, with logins and `lan-allowed-ips` | What clients and servers read and write is as with mihomo v1.19.36. A plain request for an `https:` address is refused. Packets need no login, but `lan-allowed-ips` counts for them too, which is stricter |
| DNS: over UDP, TCP, TLS and HTTPS, with `fallback`, policies, `hosts`, `fake-ip` and a port of its own | Questions and answers are as with mihomo v1.19.36. HTTP/3, QUIC, DHCP, Tailscale and EasyTier are refused |
| Ways out: `DIRECT`, `REJECT`, `REJECT-DROP` | As in mihomo v1.19.36 |
| Trojan, VLESS and VMess, with TCP and UDP, over TLS, web sockets and gRPC, also by way of `dialer-proxy` and as members of groups | Spoken to servers of mihomo v1.19.36. What is not there yet, such as `flow`, `reality-opts`, `client-fingerprint` and `smux`, is refused, and never sent another way. The log names it |
| Groups: `select`, `url-test`, `fallback`, `load-balance` | Which member is used and how delays are tested is as in mihomo v1.19.36. A `select` group stays with `default-selected` or its first member, as nothing can switch it yet. A group refuses what goes through it if it cannot tell which member to use, as a protocol is not there yet or the file of a provider is not read: [parity/](parity/README.md) has the rule |
| Other proxy protocols, switching groups, files of proxy providers, API, `listeners`, sniffing, TUN | Not yet. The log says so if a profile asks for them |
| `PROCESS-NAME`, `PROCESS-PATH`, `UID` | On Linux. Not yet elsewhere |

## Compatibility

Being compatible is tested, not claimed: CI puts the same made-up cases to mihomo and to this core and compares the
answers, down to the words of an error. [parity/](parity/README.md) says how, and what is not compared yet.

## Running

```sh
cargo run --release -p clash -- -d folder   # reads folder/config.yaml
```

`-t` only tests the profile. `-h` lists the rest. The signal `HUP` makes it read the profile again.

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
