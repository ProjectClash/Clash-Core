# Clash Core

[English](README.md)

用 Rust 重写的 Clash 内核，行为以 [ProjectClash/Clash](https://github.com/ProjectClash/Clash) 的 Go 版内核为准。

**状态：刚起步，还不能代理任何流量。** 目前只有构建、检查和发布流程，内核功能随后加入。现在要用，请用 Go 版。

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

[GPL-3.0-or-later](LICENSE)。所参照的 Go 版内核基于 GPL-3.0 的 [mihomo](https://github.com/MetaCubeX/mihomo)。
