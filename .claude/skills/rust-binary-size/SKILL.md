---
name: rust-binary-size
description: Keeps Rust binaries and builds lean. Load before adding or upgrading a Rust dependency or its features, before changing a `[profile.*]` in a Cargo.toml, and when a binary, image or Lambda zip grows or a build gets slow.
---

# Rust binary size

The shipped binaries are `locksmith-server`, `locksmith-api`, `locksmith-gateway`, `locksmith-core`, the CLIs (`smith`, `locksmith-audit`) and, in `locksmith-cloud`, the EE server, the Lambdas and the hub. Size costs image pulls, Lambda cold starts and download time; it is bought down with the steps below, never with security or observability.

## 1. Measure

Measure before and after every change, and put both numbers in the PR.

- `cargo install cargo-bloat --locked`, then `cargo bloat --release -p <crate> --bin <bin> --crates -n 25`. It needs symbols, so measure with the `release` profile, never a stripped one.
- `cargo tree -d -e normal --workspace --depth 0` lists crates compiled in two versions. `cargo tree -e normal -i <crate>@<version>` names who pulls a copy.
- Run both in every Cargo workspace you touch: the root, `apps/desktop/src-tauri` here; `backend/` and `saas-mgmt/server` in `locksmith-cloud`. Each has its own lockfile.

Measured 2026-12-17: `locksmith-server` was 53.7 MiB (25.9 MiB code, `ls_control_plane` 40% of it); `lto = true` and `codegen-units = 1` took it to 35.5 MiB.

## 2. Clean up dependencies

Usually the biggest win.

- **One version of each crate.** Line up a duplicate when one of its copies comes from a `Cargo.toml` we own: bump ours to the version the rest of the tree uses. A copy that only an upstream crate pulls (`oauth2` → sha2 0.10, `reqwest` → tower-http 0.6, `minisign` → scrypt) stays until upstream moves; note it in the PR and move on.
- **Only the features you use.** Write `default-features = false` and list what the code calls. The usual offenders are tokio, reqwest, serde_json, regex and the AWS SDK. Each `aws-sdk-*` and `aws-config` with default features also builds the legacy hyper 0.14 + rustls 0.21 client: use `default-features = false, features = ["rt-tokio", "default-https-client"]`.
- **Lighter crates when you use a small part.** `clap` → `lexopt`/`argh`, `reqwest` → `ureq` are worth evaluating, with the measured gain, not required.
- RustCrypto 0.11 crates (`hmac`, `hkdf`, `sha2`, `md-5`, `pbkdf2`) move `new_from_slice` to the `KeyInit` trait: import `hmac::KeyInit` when you bump them.

## 3. Code habits

- A generic function is compiled once per type it is called with. Keep the generic part a thin wrapper over one non-generic inner function: `fn open<P: AsRef<Path>>(p: P) -> io::Result<File> { open_inner(p.as_ref()) }`.
- Use `dyn Trait` on cold paths (setup, errors, admin routes), where a virtual call costs nothing that matters.

## 4. Build profiles

These settings change only how the binary is built, not what it does:

- `lto = true` and `codegen-units = 1` in `[profile.release]` (set in both repos): a third smaller, usually faster, release builds take longer. A fast-build profile that inherits `release` (the cloud `smoke`) sets `lto = false` itself.
- Size per crate with `[profile.release.package.<crate>] opt-level = "s"` for cold crates (clap, the CLI parsers); keep hot crates (tokio, hyper, rustls, serde, the services) at the default 3.
- `[profile.dev.package."*"] debug = false`: smaller, faster dev builds; our own crates keep full debug info.

Hold these limits:

- **Release keeps line tables.** `debug = "line-tables-only"` lets a panic or an error's backtrace name the file and line (observability decision 8), and it is most of the gap between file size and code size. `strip = true` and `strip = "debuginfo"` remove them, so they need the owner's decision; `split-debuginfo = "packed"` with the debug file kept for symbolication is the way to propose it.
- **Services unwind on panic.** A panic in an axum handler ends only that request's task; with `panic = "abort"` it ends the whole process, so one bad request takes the API or the gateway down. `panic = "abort"` fits only a CLI or `ls-seal-wasm`, and only when nothing in it calls `catch_unwind`.
- A profile change reaches every build command that uses the profile: grep the Dockerfiles, `.github/workflows`, `scripts/` and the justfile for `--release` and `--profile` before adding a new profile.

Done when: the before and after `cargo bloat` numbers and the `cargo tree -d` lines you removed are in the PR, every duplicate left has an upstream owner named, and the tests of each crate you touched pass.
