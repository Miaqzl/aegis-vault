# Repository Guidelines for Agents and Contributors

## Repository Layout

- `packages/crypto-core` (`@aegis/crypto-core`): TypeScript v2 cryptography reference implementation and cross-platform test vectors (Vitest).
- `apps/cf-sync` (`@aegis/cf-sync`): Cloudflare Workers + D1 sync backend (Vitest, uses Node.js 22 built-in `node:sqlite`).
- `apps/native-win` (`aegis-vault-native`): Windows pure Rust native client (Iced DX12 GPU UI + Win32 hardening + Windows Hello PIN).
- `apps/android-native`: Android pure Kotlin + Jetpack Compose native client (+ system AutofillService).

## Verification Commands (Matching `.github/workflows/ci.yml`)

Run the following commands locally before opening or updating a pull request.

### 1. TypeScript (`@aegis/crypto-core` and `@aegis/cf-sync`)

Requires **Node.js 22** (needed for `apps/cf-sync` Vitest tests using `node:sqlite`).

```bash
npm ci
npm run typecheck
npm test
```

### 2. Windows Rust (`apps/native-win`)

Requires the **stable Rust** toolchain with `rustfmt` and `clippy`:

```bash
cd apps/native-win
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

#### Rust Guidelines

- Run `cargo fmt` inside `apps/native-win` to format code with standard `rustfmt` rules.
- Fix clippy and compiler warnings directly instead of broadly suppressing warnings.
- Keep Windows-only dependencies (such as `winres`) scoped under `[target.'cfg(windows)'.*]` in `apps/native-win/Cargo.toml`.
- Keep `#[cfg(windows)]` and `#[cfg(not(windows))]` code paths aligned and warning-free.

### 3. Android Kotlin (`apps/android-native`)

Requires **JDK 17+** (uses the committed Gradle **8.9** Wrapper in `apps/android-native`).

```bash
cd apps/android-native
./gradlew :app:testDebugUnitTest --no-daemon
./gradlew :app:assembleDebug --no-daemon
```
