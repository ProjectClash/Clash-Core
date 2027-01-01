# Clash Core

[English](README.md)

Clash Core 是为 Clash 打造的代理内核：独立研发，用 Rust 从零编写，专为 Apple 平台设计。iOS、macOS 和 tvOS 优先，首先考虑的是网络扩展里有限的内存。

它有自己的路线，不含其他内核的代码。

**配置格式与 mihomo 相同：[mihomo 的 `config.yaml`](https://github.com/MetaCubeX/mihomo/blob/Meta/docs/config.yaml) 里列出的字段，本内核都能读取。** 哪些功能已经可用，见下表。

**状态：早期开发。代理协议目前只支持 Shadowsocks。**

| 部分 | 状态 |
| --- | --- |
| 规则、`sub-rules` | 读取和匹配结果与 mihomo v1.19.36 一致 |
| 规则集：domain、ipcidr、classical，YAML、文本和 MRS 格式 | 同上 |
| GEOSITE、GEOIP、IP-ASN | 同上。缺少的数据文件会下载，开启 `geo-auto-update` 后会定期更新 |
| 配置 | 字段、默认值和报错与 mihomo v1.19.36 一致，包括所有类型的代理和监听器。策略组、代理集合、规则、`hosts`、`dns` 和 `sniffer` 已解析成可用的内容。配置和订阅文件可用 age 加密 |
| 入站：HTTP、SOCKS4、SOCKS4a、SOCKS5（含 UDP），可共用一个端口，支持登录和 `lan-allowed-ips` | 客户端和服务器收发的内容与 mihomo v1.19.36 一致。以普通请求访问 `https:` 地址会被拒绝。UDP 不需要登录，但同样受 `lan-allowed-ips` 限制，这一点比 mihomo 严格 |
| DNS：UDP、TCP、TLS、HTTPS，支持 `fallback`、分流策略、`hosts`、`fake-ip` 和独立端口 | 查询和应答与 mihomo v1.19.36 一致。HTTP/3、QUIC、DHCP、Tailscale、EasyTier 会被拒绝 |
| 出站：`DIRECT`、`REJECT`、`REJECT-DROP` | 与 mihomo v1.19.36 一致 |
| 策略组：`select`、`url-test`、`fallback`、`load-balance` | 选哪个成员、怎样测延迟，以及 `store-selected`、`store-fake-ip` 记住的内容，与 mihomo v1.19.36 一致 |
| 代理集合和规则集合 | 下载、保存、更新和健康检查与 mihomo v1.19.36 一致 |
| API：TCP、TLS、Unix 套接字，支持 `secret`、跨域设置和 `external-ui` | 返回内容与 mihomo v1.19.36 一致。没有 `/upgrade`、`/debug` 和命名管道 |
| Shadowsocks，支持 `dialer-proxy` | 32 种加密方式，每一种都和 mihomo v1.19.36 的服务端互通过，包括 TCP 和 UDP。`plugin`、`udp-over-tcp`、`smux`，以及 `aez-384`、`lea-*`、`rabbit128-poly1305`、`ascon128*` 这几种加密方式暂不支持，连接时会报错 |
| 其他代理协议、`listeners`、域名嗅探、TUN | 尚未支持。配置里用到时，日志会提示 |
| `PROCESS-NAME`、`PROCESS-PATH`、`UID` | 支持 Linux，其他系统尚未支持 |

## 兼容性

兼容靠测试保证：CI 把同一批自造用例交给 mihomo 和本内核，逐条比较结果，报错文字也比。做法和尚未比较的部分见 [parity/](parity/README.md)。

## 运行

```sh
cargo run --release -p clash -- -d 文件夹   # 读取该文件夹里的 config.yaml
```

`-t` 只检查配置，`-h` 列出其余参数。收到 `HUP` 信号会重新读取配置。

## 构建

首次运行时，`rustup` 会自动安装指定版本的工具链。

```sh
cargo test --workspace
```

构建 `Clash.xcframework` 需要 macOS 和 Xcode，包含 iOS、iOS 模拟器、macOS、tvOS、tvOS 模拟器五个切片：

```sh
scripts/build-apple.sh
```

## 验证发布包

发布包由 GitHub Actions 从 `main` 上的标签构建，并附有签名的来源证明：

```sh
gh attestation verify Clash.xcframework.zip --repo ProjectClash/Clash-Core
```

## 安全

发现漏洞请按 [SECURITY.md](SECURITY.md) 私下报告，不要公开提 issue。

## 许可证

[GPL-3.0-or-later](LICENSE)。
