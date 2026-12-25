# Repository Guidelines for Agents and Contributors

## Repository Layout

- `packages/crypto-core` (`@aegis/crypto-core`): TypeScript v2 cryptography reference implementation and cross-platform test vectors (Vitest).
- `apps/cf-sync` (`@aegis/cf-sync`): Cloudflare Workers + D1 sync backend (Vitest, uses Node.js 22 built-in `node:sqlite`).
- `apps/native-win` (`aegis-vault-native`): Windows pure Rust native client (Iced GPU UI + Win32 hardening).
- `apps/android-native`: Android pure Kotlin + Jetpack Compose native client.

## Verification Commands (Matching `.github/workflows/ci.yml`)

Run the following commands locally before opening or updating a pull request. These match the exact commands executed in `.github/workflows/ci.yml`.

### 1. TypeScript (`@aegis/crypto-core` and `@aegis/cf-sync`)

Requires **Node.js 22** (needed for `apps/cf-sync` Vitest tests using the built-in Node SQLite module).

```bash
npm ci
npm test
```

### 2. Windows Rust (`apps/native-win`)

Requires the **stable Rust** toolchain (Windows target for full Win32 integration).

```bash
cd apps/native-win
cargo test --locked
```

### 3. Android Kotlin (`apps/android-native`)

Requires **JDK 17** and **Gradle 8.9** (`apps/android-native` does not include a `gradlew` wrapper script).

```bash
cd apps/android-native
gradle :app:testDebugUnitTest --no-daemon
```
