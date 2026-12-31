# Clash Core

[English](README.md)

Clash Core 是为 Clash 打造的代理内核：独立研发，用 Rust 从零编写，专为 Apple 平台设计。iOS、macOS 和 tvOS 优先，首先考虑的是网络扩展里有限的内存。

它有自己的路线，不含其他内核的代码；同时兼容 [mihomo](https://github.com/MetaCubeX/mihomo) 的 Clash 配置，让现有配置能继续使用。

**状态：早期开发，还不能代理任何流量。**

| 部分 | 状态 |
| --- | --- |
| 规则、`sub-rules` | 读取和匹配结果与 mihomo v1.19.36 一致 |
| 规则集：domain、ipcidr、classical，YAML、文本和 MRS 格式 | 同上 |
| GEOSITE、GEOIP、IP-ASN | 同上。缺少的数据文件会下载，目前由使用内核的 App 负责联网 |
| 配置 | 字段、默认值和报错与 mihomo v1.19.36 一致，包括所有类型的代理和监听器。策略组、代理集合、规则、`hosts`、`dns` 和 `sniffer` 已解析成可用的内容。配置和订阅文件可用 age 加密 |
| 一切联网的部分：DNS、入站、出站、TUN、API | 尚未支持 |

## 兼容性

兼容靠测试保证：CI 把同一批自造用例交给 mihomo 和本内核，逐条比较结果，报错文字也比。做法和尚未比较的部分见 [parity/](parity/README.md)。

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
