# Local macOS package

Use a native Mac with a current stable Rust toolchain and Xcode Command Line Tools. Run from the repository root in a GUI session.

```sh
sw_vers
uname -m
git rev-parse HEAD
bash -n packaging/macos/build.sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo test --locked --lib --tests
bash packaging/macos/build.sh
```

The script builds the GUI for the host architecture with the locked dependencies. It uses AppKit to render assets/icon.svg (falling back to assets/icon.ico), creates a local ad hoc signature, checks the binary architecture and version, and verifies the signature again after a ZIP round trip. Finder reveals the resulting RustPass.app only when stdout is a terminal. Use `bash packaging/macos/build.sh --no-open` to skip Finder even in a terminal. The ZIP and SHA-256 file are in target/macos. The deployment target is 13.0, with compatibility pending native testing.

This is a local build only. There is no Developer ID signing, notarization, upload or CI. No app installation or file association changes are made. Open databases inside the app.

## Manual checks before proposing upstream

- Launch from Finder. Check the Dock icon and file picker, including Cancel.
- Create a disposable local KDBX with a fictional entry, save, lock, unlock and quit. Reopen it from inside the app and verify the entry.
- Check search and clipboard timeout with dummy data. Do not assume Windows-only Auto-Type, clipboard history exclusions or automatic theme detection work on macOS.
- Extract the ZIP to a fresh folder and repeat the launch check. Keep macOS security protections enabled.
- Report the commit, processor, OS version and first failing step. Omit personal paths, credentials and database files.
