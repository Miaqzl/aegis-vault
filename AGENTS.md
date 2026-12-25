# Repository Guidelines for Agents and Contributors

## Repository Layout

- `packages/crypto-core` (`@aegis/crypto-core`): TypeScript v2 cryptography reference implementation and cross-platform test vectors (Vitest).
- `apps/cf-sync` (`@aegis/cf-sync`): Cloudflare Workers + D1 sync backend (Vitest, uses Node.js 22 built-in `node:sqlite`).
- `apps/native-win` (`aegis-vault-native`): Windows pure Rust native client (Iced DX12 GPU UI + Win32 hardening + Windows Hello PIN).
- `apps/android-native`: Android pure Kotlin + Jetpack Compose native client (+ system AutofillService).

## Pre-Commit Hooks (Lefthook)

This repository uses **Lefthook** (`lefthook.yml`) to run fast, glob-scoped static checks in parallel before every commit.

Install dependencies and wire Git hooks automatically from the repository root:

```bash
npm install
```

`npm install` runs `"prepare": "lefthook install"`, which installs `.git/hooks/pre-commit`. On commit, Lefthook runs only the checks matching staged files:

- **TypeScript / JSON / JSONC** (`packages/crypto-core`, `apps/cf-sync`):
  - `npx biome check --error-on-warnings --no-errors-on-unmatched {staged_files}`
  - `npm run typecheck` (when `.ts`/`.tsx` files are staged)
- **Rust** (`apps/native-win/**/*.rs`):
  - `cargo fmt --manifest-path apps/native-win/Cargo.toml --check`
  - `cargo clippy --manifest-path apps/native-win/Cargo.toml -- -D warnings`
- **Kotlin** (`apps/android-native/**/*.{kt,kts}`):
  - `ktlint {staged_files}` when `ktlint` is installed, or `./gradlew :app:testDebugUnitTest --no-daemon` inside `apps/android-native` when an Android SDK (`ANDROID_HOME`/`ANDROID_SDK_ROOT`) is available locally.

## Verification Commands (Matching `package.json`, `lefthook.yml`, and `.github/workflows/ci.yml`)

Run the following commands locally before opening or updating a pull request.

### 1. TypeScript (`@aegis/crypto-core` and `@aegis/cf-sync`)

Requires **Node.js 22** (needed for `apps/cf-sync` Vitest tests using `node:sqlite`).

```bash
npm ci
npm run lint
npm run format:check
npm run typecheck
npm run check
npm test
```

To auto-format TypeScript, JSON, and JSONC files (including `apps/cf-sync/wrangler.jsonc`) with Biome:

```bash
npm run format
```

Individual workspace test commands:

```bash
npm run test:crypto
npm run test:cf
```

### 2. Windows Rust (`apps/native-win`)

Requires the **stable Rust** toolchain with `rustfmt` and `clippy`:

```bash
cargo fmt --manifest-path apps/native-win/Cargo.toml --check
cargo clippy --manifest-path apps/native-win/Cargo.toml -- -D warnings
cargo test --manifest-path apps/native-win/Cargo.toml --locked
```

(Equivalently, from inside `apps/native-win`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`.)

#### Rust Guidelines

- Run `cargo fmt --manifest-path apps/native-win/Cargo.toml` (or `cargo fmt` inside `apps/native-win`) to format code with standard `rustfmt` rules.
- Fix clippy and compiler warnings directly instead of broadly suppressing warnings.
- Keep Windows-only dependencies (such as `winres`) scoped under `[target.'cfg(windows)'.*]` in `apps/native-win/Cargo.toml`.
- Keep `#[cfg(windows)]` and `#[cfg(not(windows))]` code paths aligned and warning-free.

### 3. Android Kotlin (`apps/android-native`)

Requires **JDK 17+** (uses the committed Gradle **8.9** Wrapper in `apps/android-native`). If `ktlint` is installed locally, run it on modified Kotlin files before committing:

```bash
ktlint apps/android-native/app/src/**/*.kt
```

Run Android unit tests and debug build with the Gradle Wrapper:

```bash
cd apps/android-native
./gradlew :app:testDebugUnitTest --no-daemon
./gradlew :app:assembleDebug --no-daemon
```
