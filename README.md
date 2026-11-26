# `kuku-apk`

[![CI](https://github.com/kukuvm/kuku-apk/actions/workflows/ci.yml/badge.svg)](https://github.com/kukuvm/kuku-apk/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-green.svg)](./LICENSE)

**English** | [简体中文](./README.zh-CN.md)

**`kuku-apk`** is a 100% pure-Rust, zero-external-binary Android `.apk` and `.apks` (split-APK bundle) inspector, binary `AXML` (`AndroidManifest.xml`) & `ARSC` (`resources.arsc`) parser, icon extractor, and app-store permission compliance verifier.

<p align="center">
  <img src="./assets/apk-inspector-pipeline.svg" alt="kuku-apk Inspection Pipeline" width="840" />
</p>

## Features

- **Zero External Tools**: Parses compiled binary `AndroidManifest.xml` (`RES_XML_TYPE` `0x0003`, UTF-8 & UTF-16LE string pools, `RES_XML_RESOURCE_MAP_TYPE` R8 attribute IDs) and `resources.arsc` directly in memory without `aapt2` or Java.
- **Split `.apks` Bundle Support**: Aggregates `native_abis`, `arm64-v8a` compatibility, game-engine markers (`libunity.so`, `libUE4.so`, `libil2cpp.so`), and recommended screen orientation across split archives.
- **Store Permission Guardrails**: Statically verifies zero-sensitive-permission controller APKs (`verify_store_controller_compliance`).

## Usage

```toml
[dependencies]
kuku-apk = { git = "https://github.com/kukuvm/kuku-apk.git", branch = "main" }
```

```bash
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

## Acknowledgements

Thanks to **[LINUX DO](https://linux.do/)** .

## License

Licensed exclusively under the **[Apache License, Version 2.0](./LICENSE)** (`SPDX-License-Identifier: Apache-2.0`).
