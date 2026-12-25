<div align="center">

# AegisVault Pro v2

**100% Pure-Native, Zero-WebView, Zero-Knowledge Cross-Platform Password Manager**
**100% 纯原生 · 零 WebView · Ed25519 + 随机 VaultKey + 双标准 AEAD 跨平台密码管理器**

[![Windows](https://img.shields.io/badge/Windows-Pure%20Rust%20%2F%20Iced%20GPU-0078D4?style=flat-square&logo=rust)](apps/native-win)
[![Android](https://img.shields.io/badge/Android-Kotlin%20%2F%20Compose%20%2B%20Autofill-3DDC84?style=flat-square&logo=android)](apps/android-native)
[![Sync](https://img.shields.io/badge/Sync-Cloudflare%20Workers%20%2B%20D1%20Batch-F38020?style=flat-square&logo=cloudflare)](apps/cf-sync)
[![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

</div>

---

## v2 核心升级架构

- **纯标准零知识密码学（三端逐字节一致，无自研 S-Box）**
  - **密钥派生（2SKD）**：`Argon2id (64 MiB / t=3 / p=4)` + 本地 256-bit `Secret Key` + `HKDF-SHA-512` 域隔离。
  - **防拖库非对称认证（Ed25519）**：云端 D1 仅存储 32B `auth_pubkey` 公钥（彻底消灭等效密码），登录与改密均采用 Ed25519 挑战验签。
  - **随机 `VaultKey` 信封层**：建库随机生成 256-bit `VaultKey`（DEK）并由 `KEK` 用 `XChaCha20-Poly1305` 包裹；修改主密码仅需重包裹 `VaultKey` 并通过 D1 `DB.batch()` 毫秒级原子提交。
  - **双标准 AEAD 纵深级联**：每条记录通过 `HKDF-SHA-512(VaultKey, itemId)` 派生独立子密钥，采用 `XChaCha20-Poly1305 (24B Nonce)` → `AES-256-GCM-SIV (RFC 8452, 12B Nonce)` 双层认证加密，统一报错消除分层侧信道。
- **Windows 端全面换代为纯 Rust Iced GPU 原生界面（告别 egui）**
  - 多窗口 `iced::daemon` 架构：主窗口 + 全局快捷键 **`Ctrl+\` 无边框 Quick Access 浮窗**（支持键盘上下选择、一键安全复制、Win32 Unicode `SendInput` 免剪贴板自动键入）。
  - Win11 原生 **Mica 材质**、Lucide SVG 矢量图标、二阶阻尼弹簧动画 (`SpringF32`)、密码字符语法高亮（字母/数字/符号三色区分）、大字模式（Large Type 序号网格）、60fps Canvas TOTP 倒计时圆环、错误水平震动反馈。
  - 完整终端防护：`WDA_EXCLUDEFROMCAPTURE` 防截屏、`SetProcessMitigationPolicy`、进程 DACL 收紧、`CryptProtectMemory + VirtualLock` 物理锁页、`Win+L` 锁屏自动清内存、`zxcvbn` 真实强度评估、EFF 7776 词表高熵助记词、原子落盘（`.tmp` + `fsync` + 3 份滚动 `.bak`）+ 注册表防篡改自毁高水位计数。
- **Android 端纯 Kotlin + Jetpack Compose 深度升级**
  - `enableEdgeToEdge()` 沉浸式布局 + Android 12+ **Material You 系统壁纸动态取色** + `AnimatedContent` / `AnimatedVisibility` 转场动画 + 60fps Canvas TOTP 圆环 + 语法高亮密码 + 大字模式 + 输错弹簧震动触觉反馈。
  - 新增系统级 **`AegisAutofillService`**，支持全局自动填充与域名/包名匹配。
  - 原子化离线缓存落盘 + SHA-256 哈希校验安全剪贴板清空（绝不误删用户新复制内容）。

## 仓库目录

```text
aegis-vault/
├── apps/
│   ├── native-win/        # Windows 纯 Rust 原生客户端 (Iced GPU UI + Win32 安全加固)
│   ├── android-native/    # Android 纯 Kotlin + Jetpack Compose + AutofillService
│   └── cf-sync/           # Cloudflare Workers + D1 (Ed25519 + DB.batch() 原子同步)
└── packages/
    └── crypto-core/       # TypeScript v2 密码学参考实现与跨平台向量测试
```

## 自动化测试与构建

```powershell
# 1. TypeScript 密码学核心 & Cloudflare Worker 回归测试
npm.cmd test

# 2. Windows 纯 Rust (Iced) 单元测试与发布构建
cd apps/native-win
cargo test -- --nocapture
cargo build --release

# 3. Android 纯 Kotlin 单元测试与构建 (Linux/macOS 使用 ./gradlew，Windows PowerShell 使用 .\gradlew.bat)
cd apps/android-native
./gradlew :app:testDebugUnitTest --no-daemon
# Windows PowerShell: .\gradlew.bat :app:testDebugUnitTest --no-daemon
```
