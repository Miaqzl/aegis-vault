# AGENTS.md

Repository guidelines and local verification commands for `aegis-vault`.

## Repository Layout

- `apps/native-win`: Pure-Rust Windows desktop client (Iced GPU UI + Win32 security hardening).
- `apps/android-native`: Pure-Kotlin Android client (Jetpack Compose + AutofillService).
- `apps/cf-sync`: Cloudflare Workers + D1 sync backend.
- `packages/crypto-core`: TypeScript v2 cryptography reference implementation and cross-platform test vectors.

## Rust Checks (`apps/native-win`)

All changes under `apps/native-win` must pass strict formatting, linting, and unit tests before opening or updating a pull request (enforced by `.github/workflows/rust-ci.yml`):

```bash
cd apps/native-win
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

### Rust Guidelines

- Run `cargo fmt` inside `apps/native-win` to format code with standard `rustfmt` rules.
- Fix clippy and compiler warnings directly instead of adding `#[allow(...)]` suppressions.
- Keep Windows-only dependencies (such as `winres`) scoped under `[target.'cfg(windows)'.*]` in `apps/native-win/Cargo.toml` so non-Windows hosts remain warning-free.
- Verify that `#[cfg(windows)]` and `#[cfg(not(windows))]` code paths stay aligned and warning-free.

## TypeScript / Worker Checks

```bash
npm test
```
