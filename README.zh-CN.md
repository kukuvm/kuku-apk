# `kuku-apk` — 纯 Rust 零外部依赖 APK / APKS 解析与合规校验库

[![CI](https://github.com/kukuvm/kuku-apk/actions/workflows/ci.yml/badge.svg)](https://github.com/kukuvm/kuku-apk/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](./LICENSE)

[English](./README.md) | **简体中文**

**`kuku-apk`** 是 100% 纯 Rust 实现的 Android `.apk` 与 `.apks` 分包内存级解析库，无需依赖 `aapt2` 或 JDK 即可直接解码二进制 `AndroidManifest.xml` (`AXML`)、`resources.arsc` (`ARSC`) 多语言应用名、最高清图标、原生 `arm64-v8a` ABI 兼容性与敏感权限静态合规门禁。

<p align="center">
  <img src="./assets/apk-inspector-pipeline.svg" alt="kuku-apk 纯 Rust 解析架构图" width="840" />
</p>

## 社区致谢

感谢 **[LINUX DO](https://linux.do/)** 。

## 许可证

本仓库全部代码遵循单一 **[Apache License 2.0](./LICENSE)** (`SPDX-License-Identifier: Apache-2.0`) 开源协议。
