<div align="center">

# AegisVault Pro

**100% Pure-Native, Zero-WebView, Zero-Knowledge Cross-Platform Password Manager**
**100% 纯原生 · 零 WebView · 零知识跨平台密码管理器**

[![Windows](https://img.shields.io/badge/Windows-Pure%20Rust%20%2F%20egui-0078D4?style=flat-square&logo=rust)](apps/native-win)
[![Android](https://img.shields.io/badge/Android-Kotlin%20%2F%20Jetpack%20Compose-3DDC84?style=flat-square&logo=android)](apps/android-native)
[![Sync](https://img.shields.io/badge/Sync-Cloudflare%20Workers%20%2B%20D1-F38020?style=flat-square&logo=cloudflare)](apps/cf-sync)
[![UI](https://img.shields.io/badge/Design-Material%20Design%203-6750A4?style=flat-square)](apps/native-win/src/m3_ui.rs)
[![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

[**English**](#english) · [**简体中文**](#简体中文)

</div>

---

<a id="english"></a>

## English

### Overview

**AegisVault Pro** is a security-first, zero-knowledge cross-platform password manager engineered from the ground up with **zero embedded browser engines** (`0 WebView2`, `0 Electron`, `0 Android WebView`). It pairs **Material Design 3 (Material You dynamic color)** native clients on **Windows (pure Rust)** and **Android (pure Kotlin + Jetpack Compose)** with a lightweight **Cloudflare Workers + D1 SQLite** zero-knowledge sync and dual-device approval relay.

All vault encryption, decryption, KDF derivation, TOTP generation, breach auditing, and Shamir secret sharing happen **exclusively on the client device**. The server only ever observes opaque three-layer authenticated ciphertexts and ephemeral X25519 handoff envelopes.

### Key Highlights

- **Pure-Native Single-Process Clients**
  - **Windows (`apps/native-win`)**: Pure Rust (`eframe`/`egui` + direct Win32 security APIs), ~5.1 MB standalone Release binary, non-blocking background sync & approval polling.
  - **Android (`apps/android-native`)**: Pure Kotlin + Jetpack Compose with Material 3 Compact UI, R8-minified & 4096-bit RSA signed Release APK (~5.3 MB), 0ms optimistic UI, offline encrypted ciphertext cache, and background crypto offloaded off the main thread.
- **Byte-for-Byte Cross-Platform Cryptography**: Verified with deterministic cross-platform test vectors across Rust (`apps/native-win`), Kotlin/BouncyCastle (`apps/android-native`), TypeScript (`packages/crypto-core`), and Cloudflare Workers (`apps/cf-sync`).
- **Zero-Knowledge Phone-Approved PC Passwordless Login (`X25519-REMOTE-LOGIN-V1`)**: Windows never persists vault decryption keys on disk; clicking one button initiates an ephemeral X25519 ECDH key handoff approved via biometric/device-credential verification on Android.
- **Tamper-Evident Sync & Anti-Rollback**: Strict canonical envelope validation, cross-item transplant rejection, authenticated inner-timestamp rollback protection, fake-delete rejection, and optimistic concurrency conflict protection (never silently overwrites newer edits from another device).
- **Active Defense Suite (v1.1)**:
  1. **Remote Kill-Switch & Cloudflare Security Radar**: Android triggers `/api/security/revoke-all` (biometric-gated) to bump D1 `session_version`; Windows detects revocation within 5s, wipes RAM, locks the vault, and destroys `ak.dpapi`. All logins, failures, revokes, honeypots, and duress events stream to Android's Security Radar with Cloudflare edge geo-location.
  2. **Local Brute-Force Exponential Cooldown & Optional 10-Fail Self-Destruct**: Persistent exponential lockouts (`10s → 60s → 300s`) and optional automatic shredding of local DPAPI keys & cache on 10 consecutive wrong passwords (cloud ciphertext stays intact).
  3. **Active Runtime Integrity Sentinel**: Computes an executable SHA-256 baseline and loaded-DLL baseline on startup; periodically verifies debugger attachment, newly injected non-system DLLs, and on-disk EXE integrity — auto-locking and alerting Android on tamper.
  4. **Honey-Entry Tripwire**: Mark any decoy item as a honeypot (zero visible hint in list); attempting to peek or copy it on Windows immediately wipes clipboard & RAM, locks the vault, and alerts Android's radar.
  5. **Duress Password & Realistic Decoy Vault**: Optional Argon2id-hashed duress password smoothly unlocks a realistic 3-entry decoy vault under coercion while silently shredding local DPAPI keys and revoking all sessions on Cloudflare.
  6. **Active Clipboard Guard**: Overwrites the clipboard with random noise (marked non-history) before emptying, and monitors Win32 `GetClipboardSequenceNumber()` to detect external writes without clobbering newer user copies.

### System Architecture & Zero-Knowledge Remote Login Flow

```mermaid
sequenceDiagram
    autonumber
    participant Win as Windows Client (Pure Rust)
    participant CF as Cloudflare Worker + D1 (Untrusted Relay)
    participant And as Android Client (Pure Kotlin)

    Note over Win: Disk holds ONLY DPAPI-sealed auth_key (cannot decrypt vault)
    Win->>Win: Generate ephemeral X25519 (winPriv, winPub)<br/>Sign winPub + nonce with HMAC-SHA-256(auth_key)
    Win->>CF: POST /api/approval/create (X25519-REMOTE-LOGIN-V1)
    And->>CF: Poll /api/approval/pending (HMAC-SHA-256 anti-replay)
    And->>And: Verify winPub HMAC with auth_key (anti-MITM)
    Note over And: User verifies Face / Biometric / Screen PIN
    And->>And: Generate ephemeral (andPriv, andPub)<br/>shared = X25519(andPriv, winPub)<br/>wrapKey = HKDF-SHA-512(shared, nonce)<br/>payload = AES-256-GCM(wrapKey, inner||custom||outer)<br/>sig = HMAC-SHA-256(auth_key, approval-v2|actionHash|payloadHash)
    And->>CF: POST /api/approval/respond (sig + payload)
    Win->>CF: Poll /api/approval/status
    Win->>Win: Verify approval-v2 sig (binds action & payload)<br/>Compute shared = X25519(winPriv, andPub) -> unwrap keys<br/>Seal into CryptProtectMemory + VirtualLock RAM & verify canary
```

### Cryptographic Specification

| Component | Algorithm & Parameters | Security Property |
| :--- | :--- | :--- |
| **Key Derivation (KDF)** | `Argon2id` (`64 MiB`, `t=3`, `p=4`) + 256-bit local `Secret Key` + `HKDF-SHA-512` domain separation | Client-hardcoded KDF parameters prevent server-side KDF downgrade; 4 isolated 256-bit subkeys (`auth_key`, `inner_key`, `custom_key`, `outer_key`) |
| **Vault Envelope (v1)** | Layer 1: `XChaCha20-Poly1305` (24B nonce) → Layer 2: `CustomMix` (keyed BLAKE3 S-Box + 4-round Feistel + whitening, 24B tweak) → Layer 3: `AES-256-GCM` (12B nonce, full 16B tag) | Strict algorithm whitelist, canonical Base64 & exact byte-length validation prior to slicing, implicit AAD binding `itemId` + nonces/tweak, unified decryption error (no layer oracle) |
| **Auth & Anti-Replay** | Single-use 2-min login challenge verified via `HMAC-SHA-256`; every authenticated call signed with `X-Aegis-Timestamp` (±60s) + single-use D1 `X-Aegis-Nonce` + `HMAC-SHA-256(body SHA-256)` | Zero-knowledge authentication (server never sees password or `auth_key`); defeats captured-packet replay across edge nodes |
| **Approval Protocol (v2)** | `HMAC-SHA-256(auth_key, "aegis-approval-v2\|reqId\|nonce\|decision\|sha256(action)\|sha256(payload)")` | Cryptographically binds both the displayed encrypted action and any X25519 response payload; defeats compromised-relay action swapping |
| **Sync Integrity** | Cross-check `record.itemId == envelope.itemId`; verify authenticated inner `updatedAt` / `shreddedAt`; reject fake server-flipped `deleted=true`; surface `SyncConflictException` on stale `baseRevision` | Defeats cross-item envelope transplants, version rollback replays, fake deletion hiding, and silent cross-device overwrites |

### OS-Level Endpoint Hardening

| Platform | Defenses Implemented |
| :--- | :--- |
| **Windows (`apps/native-win`)** | `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` anti-screenshot/recording; auto privacy curtain on unfocus; live capture-tool detection (OBS/RDP/remote desktop); hardened process DACL blocking non-elevated `ReadProcessMemory`; `SetProcessMitigationPolicy` (`ProcessExtensionPointDisablePolicy` + `ProcessImageLoadPolicy` + `ProcessStrictHandleCheckPolicy`); `CryptProtectMemory` + `VirtualLock` pinned key RAM; `ZeroizeOnDrop` on all decrypted secret structs & edit forms; `meta_policy_mac` v2 binding `server_url` & `require_phone_approval`; strict Release HTTPS-only (TLS 1.2+); protected clipboard flags + 20s auto-clear; randomized anti-hook virtual keypad; Shamir 2-of-3 emergency shards |
| **Android (`apps/android-native`)** | Window `FLAG_SECURE` (blocks screenshots, recording, and recents previews); Android 13+ `EXTRA_IS_SENSITIVE` clipboard + 20s auto-clear; encrypted offline cache (zero plaintext on disk); persistent session sealed in Android Keystore AES-256-GCM; optional **TEE hardware-enforced user authentication** (`setUserAuthenticationRequired(true)`) where Android Keystore refuses decryption without OS-verified biometrics/screen credential; R8 minification & 4096-bit RSA v2 APK signing |

### Repository Structure

```text
aegis-vault/
├── apps/
│   ├── native-win/        # Windows pure-Rust native client (eframe/egui + Win32 hardening)
│   ├── android-native/    # Android pure-Kotlin + Jetpack Compose native client
│   └── cf-sync/           # Cloudflare Workers + D1 zero-knowledge sync & approval relay
├── packages/
│   └── crypto-core/       # Shared TypeScript reference crypto suite & cross-platform vectors
├── LICENSE                # MIT License
└── README.md
```

### Build, Test & Self-Host

#### 1. Windows Client (Rust)
```powershell
cd apps/native-win

# Run all 12 cryptographic, sync & active-defense tests
# (field tampering, cross-item transplant, truncation/tag-flip, unified error,
#  malformed fuzzing, server_url MAC tampering, approval-v2 binding, anti-rollback,
#  duress password Argon2id verification, and brute-force exponential cooldown)
cargo test -- --nocapture

# Build optimized standalone Release binary (optional: pass your own default sync URL at build time)
# $env:AEGIS_DEFAULT_SERVER_URL = "https://your-aegis-sync.workers.dev"
cargo build --release
```

#### 2. Android Client (Kotlin / Gradle)
Create a local signing keystore and `apps/android-native/keystore.properties` (both are gitignored and must never be committed):
```properties
storeFile=aegis-release.jks
storePassword=YOUR_STRONG_STORE_PASSWORD
keyAlias=aegisvault
keyPassword=YOUR_STRONG_KEY_PASSWORD
```
Then build the signed, R8-minified Release APK:
```powershell
cd apps/android-native
# Optional: pass your own default sync URL at build time via BuildConfig
# $env:AEGIS_DEFAULT_SERVER_URL = "https://your-aegis-sync.workers.dev"
gradle :app:assembleRelease --no-daemon
# Output: app/build/outputs/apk/release/app-release.apk
```

#### 3. Self-Hosted Cloudflare Workers + D1 Backend
```powershell
cd apps/cf-sync

# Run Worker + in-memory SQLite regression tests (verifies cross-platform HMAC-SHA-256 vector & approvals)
npm test

# Deploy to your own Cloudflare account
npx wrangler login
npx wrangler d1 create aegis-vault-db
# Put your returned database_id into apps/cf-sync/wrangler.jsonc
npm run db:migrate:remote
npx wrangler secret put SESSION_SIGNING_SECRET
npm run deploy
```
Enter your deployed `https://<your-worker>.workers.dev` URL in **Settings → Sync Server URL** on both Windows and Android.

---

<a id="简体中文"></a>

## 简体中文

### 项目简介

**AegisVault Pro** 是一款从零打造的 **100% 纯原生、零 WebView、零知识（Zero-Knowledge）** 跨平台密码管理器（零 Electron、零 WebView2、零安卓 WebView）。客户端基于 **Material Design 3（Material You 动态取色）** 打造，覆盖 **Windows（纯 Rust 原生）** 与 **Android（纯 Kotlin + Jetpack Compose）**，并通过 **Cloudflare Workers + D1 SQLite** 实现双端三层密文无感同步与端到端协同审批。

所有密钥派生、三层加解密、TOTP 2FA 口令生成、密码强度与泄露审计及 Shamir 2-of-3 密钥拆分均**完全在客户端本地完成**，云端服务器全程只接触不透明密文与临时 X25519 中继载荷，无法获知主密码、根密钥或任何明文内容。

### 核心亮点

- **双端 100% 纯原生极致性能**
  - **Windows 端 (`apps/native-win`)**：纯 Rust（`eframe`/`egui` + Win32 原生安全 API），约 5.1 MB 单文件独立可执行程序；全后台异步推拉同步与异步审批轮询，删除/保存/星标 1ms 即时响应零卡顿。
  - **Android 端 (`apps/android-native`)**：纯 Kotlin + Jetpack Compose 原生 Material 3 界面，R8 深度混淆与 4096 位 RSA 签名正式版（约 5.3 MB）；0ms 乐观 UI 更新、后台线程全量加解密与离线三层密文缓存。
- **跨平台密码学逐字节兼容**：Rust、Kotlin/BouncyCastle、TypeScript 与 Cloudflare Worker 均通过固定测试向量验证完全一致。
- **电脑一键免密登录（`X25519-REMOTE-LOGIN-V1` + `aegis-approval-v2`）**：Windows 硬盘不存任何保险库解密密钥（仅用 DPAPI 托管无法解密密文的 `auth_key`）；点击一键登录后由同账号手机端验证生物识别/锁屏密码，通过临时 X25519 ECDH 端到端通道安全传回解密密钥，全程免输主密码且云端零知情。
- **同步完整性与防回滚保护**：强制校验外层 `record.itemId == envelope.itemId`（防跨条密文移植），合并时以**已认证解密的内层 `updatedAt` / `shreddedAt`** 为准（防旧版本回滚、防服务器伪造 `deleted=true` 隐藏条目），遇到多端版本冲突绝不静默覆盖。
- **全套 6 项主动防御体系（Active Defense v1.1）**：
  1. **手机端远程一键熔断 + Cloudflare 安全事件雷达**：手机端在「安全」页通过扫脸/锁屏验证即可一键吊销全网会话版本（`session_version + 1`），Windows 端在 5 秒内自动擦除物理内存、销毁 `ak.dpapi` 并强制锁屏；所有登录、失败尝试、熔断、蜜罐和胁迫事件实时推送至手机雷达并附带 Cloudflare 边缘节点地区信息。
  2. **本地防暴力破解指数冷却 + 10 次连错自动自毁**：连续输错主密码触发指数退避冷却（`10s → 60s → 5 分钟`）；可选开启满 10 次自动粉碎本机 DPAPI 密钥与离线缓存（云端三层密文安全无损）。
  3. **运行时反篡改哨兵**：启动时后台建立可执行文件 SHA-256 基线与已加载 DLL 基线，解锁期间周期巡检调试器附加、运行期新注入非受信 DLL 及磁盘 EXE 篡改，触发即 0ms 擦除内存锁屏并上报手机雷达。
  4. **蜜罐诱饵条目（Honey-Entry Tripwire）**：可将任意伪装条目设为蜜罐（列表与详情界面不暴露任何标记）；电脑端一旦有人尝试查看或复制，即刻清剪贴板、擦内存锁屏并向手机端实时告警。
  5. **胁迫密码与逼真诱饵库（Duress Mode）**：可选设置 Argon2id 哈希保护的胁迫密码；遭胁迫输入时平滑打开 3 条逼真伪装数据，同时静默粉碎本机 DPAPI 快捷密钥并通知 Cloudflare 吊销全网会话。
  6. **主动剪贴板防窃听保护**：清空前先以随机噪声字符串覆写剪贴板（对抗第三方剪贴板历史抓取工具），并持续监控 Win32 `GetClipboardSequenceNumber()`，感知外部写入且绝不误删用户新复制内容。

### 密码学与终端安全加固一览

| 安全维度 | 实现方案 |
| :--- | :--- |
| **密钥派生（KDF）** | 客户端硬编码 `Argon2id`（`64 MiB / 3 轮 / 4 线程`）+ 256-bit 本地根密钥 + `HKDF-SHA-512` 域隔离，独立派生 `auth_key`、`inner_key`、`custom_key`、`outer_key` 四把 256-bit 密钥 |
| **三层密文信封** | `XChaCha20-Poly1305`（24B Nonce）→ `CustomMix`（密钥驱动 BLAKE3 动态 S-Box + 4 轮 Feistel + 白化，24B Tweak）→ `AES-256-GCM`（12B Nonce + 完整 16B Tag）；严格白名单、规范化 Base64 与精确字节长度校验、统一报错杜绝分层侧信道 |
| **统一认证与防重放** | 全端统一 `HMAC-SHA-256` 单次登录挑战认证；鉴权请求均带 ±60s 时间戳、D1 单次去重 Nonce 及请求体 SHA-256 签名；支持 12 小时 Token 自动无感续期 |
| **审批签名 v2** | `HMAC-SHA-256(auth_key, "aegis-approval-v2\|reqId\|nonce\|decision\|sha256(action)\|sha256(payload)")`，强绑定具体操作密文摘要与 X25519 响应载荷摘要，防恶意中继掉包 |
| **Windows 端加固** | `WDA_EXCLUDEFROMCAPTURE` 防截屏录屏、失焦隐私幕布、OBS/远控实时巡检、进程 DACL 收紧阻断普通 `ReadProcessMemory`、`SetProcessMitigationPolicy` 拦截远程 DLL 与全局 Hook、`CryptProtectMemory + VirtualLock` 物理锁页、全解密结构体 `ZeroizeOnDrop` 析构清零、`meta_policy_mac` v2 绑定 `server_url` 防篡改、Release 强制 HTTPS（TLS 1.2+）、防历史剪贴板 + 20s 自动清空、防 Hook 随机安全键盘、Shamir 2-of-3 碎片 |
| **Android 端加固** | 全局 `FLAG_SECURE` 防截屏/录屏/后台缩略图、Android 13+ 敏感剪贴板隐藏 + 20s 清空、离线三层密文缓存、Android Keystore 硬件 AES-256-GCM 持久化会话、可选 **Keystore TEE 硬件级用户认证门控**（`setUserAuthenticationRequired(true)`） |

### 自动化安全测试与本地构建

- **Windows 端（12 项安全与主动防御测试 + 编译）**：
  ```powershell
  cd apps/native-win
  cargo test -- --nocapture
  # 可选：编译时注入你的私有同步节点默认地址
  # $env:AEGIS_DEFAULT_SERVER_URL = "https://your-aegis-sync.workers.dev"
  cargo build --release
  ```
- **Cloudflare 同步后端（Vitest 回归测试 + 私有化部署）**：
  ```powershell
  cd apps/cf-sync
  npm test
  npx wrangler login
  npx wrangler d1 create aegis-vault-db
  # 将返回的 database_id 填入 apps/cf-sync/wrangler.jsonc
  npm run db:migrate:remote
  npx wrangler secret put SESSION_SIGNING_SECRET
  npm run deploy
  ```
- **Android 端（R8 混淆签名正式版）**：在 `apps/android-native/` 下配置本地 `keystore.properties`（已被 `.gitignore` 排除，切勿提交）后执行 `gradle :app:assembleRelease --no-daemon`。

### 开源协议

本项目基于 [MIT License](LICENSE) 开源。
