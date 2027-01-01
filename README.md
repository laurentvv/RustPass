<div align="center">

<img src="assets/banner.png" alt="RustPass Header Banner" width="100%" />

# RustPass

### Modern, High-Performance & Memory-Safe Password Manager in Pure Rust

[![Rust Edition](https://img.shields.io/badge/Rust-2024%20Edition-DEA584?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](LICENSE)
[![Format: KDBX 4.1 / 3.1](https://img.shields.io/badge/Format-KDBX%204.1%20%7C%203.1-10B981?style=for-the-badge)](https://keepass.info/)
[![Clippy](https://img.shields.io/badge/Clippy-0%20Warnings-brightgreen?style=for-the-badge&logo=rust)](https://github.com/rust-lang/rust-clippy)
[![Tests Passing](https://img.shields.io/badge/Tests-225%2F225%20Passed-success?style=for-the-badge&logo=checkmarx&logoColor=white)](cargo-test)
[![Memory Safety](https://img.shields.io/badge/Memory-Zeroize%20Protected-orange?style=for-the-badge&logo=shield&logoColor=white)](https://crates.io/crates/zeroize)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-informational?style=for-the-badge)](https://github.com/laurentvv/RustPass)
[![Languages](https://img.shields.io/badge/Languages-English%20%7C%20Fran%C3%A7ais%20%7C%20Lietuvi%C5%B3-8B5CF6?style=for-the-badge)](#languages--translations)

<p align="center">
  <b>A modern, high-performance desktop password manager, scriptable CLI, and browser integration built in pure Rust.</b><br>
  Engineered with memory safety, hardware-accelerated cryptography, zero plaintext secret leakage, and native support for industry-standard KDBX vault files.
</p>

[Key Features](#key-features) •
[Interface](#interface-showcase) •
[Architecture](#security--cryptography-architecture) •
[Installation](#installation--build) •
[CLI Cheatsheet](#cli-cheatsheet-rustpass-cli) •
[Browser Integration](#browser-integration-rustpass-proxy) •
[Languages](#languages--translations) •
[License](#license)

</div>

---

## Overview

**RustPass** is an independent, pure Rust password management suite designed for security, velocity, and ergonomic daily workflows. Built with modern cryptographic guarantees, it offers a GPU-accelerated desktop application, an exhaustive automation CLI, and a high-throughput browser proxy.

### Why RustPass?

- 🛡️ **Zero Secret Leakage:** Master keys, intermediate KDF states, composite credentials, and decrypted secrets are wrapped in `zeroize::Zeroizing` buffers that are deterministically scrubbed from memory immediately upon drop or database locking.
- ⚡ **Native GPU Desktop Experience:** Built on `egui`/`eframe` 0.38 with instant keyboard-first workflows, sub-millisecond search queries, multi-vault tabs, live RFC 6238 TOTP clocks with scannable QR codes, and 8 themes with automatic OS dark/light mode following.
- 📂 **Standard KDBX Vault Compatibility:** Natively opens, edits, and creates standard `.kdbx` (v4.1, v4.0, and v3.1) database files. Seamlessly read and write your existing vaults with Argon2id, ChaCha20, and AES-KDF.
- 💾 **Crash-Proof Atomic Saves:** Vault modifications are always written to an isolated `.kdbx.tmp` file and atomically renamed over the destination path to prevent file corruption in case of power interruption or disk failure.
- 🌍 **Multilingual UI (English · Français · Lietuvių):** Switch instantly between **English**, **French (*Français*)**, and **Lithuanian (*Lietuvių*)** in Preferences or via `--lang en|fr|lt`, with embedded Latin Extended-A `Inter` font coverage. [Add another language with one TOML file](locales/README.md).
- 🚀 **Lean Single-File Binaries:** Zero external runtime dependencies. Self-contained release binaries (1.6 MB – 13 MB) compiled with Thin-LTO and stripped debug symbols.

---

## Interface Showcase

<div align="center">

### Quick Tour
*Browse a server by section, follow a linked entry and come back, search, show a one-time code as a QR code, start from a template, see which projects use the vault, generate a passphrase, audit the vault, switch theme.*

<img src="assets/screenshots/rustpass_demo.gif" alt="Animated tour of the RustPass interface on demo data" width="92%" />

<br/><br/>

### Main Vault Workspace (3-Pane Layout)
*Group tree, two-line entry list and a full entry detail pane with credentials, live codes and Markdown notes.*

<img src="assets/screenshots/main_interface.png" alt="RustPass Main Vault Interface" width="92%" />

<br/><br/>

| **Unlock a Database (Relay Dark)** | **Create a Database (Workspace Light)** |
|:---:|:---:|
| <img src="assets/screenshots/relay_unlock.png" alt="Unlock database screen" width="100%" /> | <img src="assets/screenshots/relay_create.png" alt="Create database screen" width="100%" /> |
| *Recent databases beside a focused unlock form.* | *Name, location, confirmed master password, optional key file.* |

<br/>

| **Entries in Sections (Relay Dark)** | **Linked Entries (Workspace Light)** |
|:---:|:---:|
| <img src="assets/screenshots/entry_sections.png" alt="Server entry with its fields grouped in iDRAC / IPMI, Server information and RAID controller sections" width="100%" /> | <img src="assets/screenshots/linked_entries.png" alt="Virtual machine entry with links to its host and its database" width="100%" /> |
| *Fields grouped the way you arrange them; each section folds.* | *A machine, its host, its database: one click to open, one to come back.* |

<br/>

| **Projects Using the Vault** |
|:---:|
| <img src="assets/screenshots/projects.png" alt="List of the project variables that read the vault, each with its approval state" width="92%" /> |
| *Which `.env.rp` variables read which entry, and whether each one is approved. No value is shown.* |

<br/>

| **Entry Templates** |
|:---:|
| <img src="assets/screenshots/relay_templates.png" alt="New entry dialog with ten templates and a preview of the included fields" width="92%" /> |
| *Ten built-in starting points, plus your own templates. Fields are stored as ordinary KeePass attributes; extra fields left empty are not saved.* |

<br/>

| **Comprehensive Entry Editor** | **CSPRNG & Diceware Generator** |
|:---:|:---:|
| <img src="assets/screenshots/entry_editor.png" alt="Entry Editor Modal" width="100%" /> | <img src="assets/screenshots/password_generator.png" alt="Password Generator Modal" width="100%" /> |
| *Template sections, several websites, one-time codes, custom fields, attachments, Auto-Type and history.* | *Configurable character sets, EFF Diceware passphrases, entropy meter.* |

<br/>

| **Security Health Audit** | **Database Security Settings** |
|:---:|:---:|
| <img src="assets/screenshots/security_audit.png" alt="Security Health Audit Modal" width="100%" /> | <img src="assets/screenshots/database_settings.png" alt="Database Security Settings Modal" width="100%" /> |
| *Calculates health score (0-100), scans weak, reused, or expired entries.* | *Configure Argon2id, Argon2d, AES-KDF, ChaCha20, or AES-256-CBC.* |

</div>

---

## Suite Components

| Binary | Role | Description |
| :--- | :--- | :--- |
| **`rustpass.exe`** | Desktop GUI | GPU-accelerated desktop password manager with multi-vault tabs, command palette (`Ctrl+Shift+P`), and live TOTP clock. |
| **`rustpass-cli.exe`** | Automation CLI | Full-featured 31-subcommand CLI for scripting, headless servers, and terminal workflows. |
| **`rp.exe`** | Short name | Same program as `rustpass-cli.exe` under a shorter name: same arguments, output and exit codes. In PowerShell, type `rp.exe`. |
| **`rustpass-proxy.exe`** | Browser Proxy | High-throughput `u32 LE` JSON stdio Native Messaging host for browser auto-fill integration. |

---

## Key Features

### 🔐 Cryptography & Vault Formats

- **Change a master password** in Vault settings → Security after saving pending edits. Enter the current password and confirm a different, nonempty password. Keep the original key file available if one is required. RustPass checks the new encrypted file before replacing the original and locks the vault without quick unlock. Reopen it with the new password. Older backups still use their original credentials.
- **Standard KDBX Format:** Full support for KDBX v4.1, v4.0, and v3.1 vault files.
- **Key Derivation Functions (KDF):**
  - **Argon2id & Argon2d** with configurable memory cost, iterations, and lanes.
  - Hardware-accelerated **AES-KDF** for backward and cross-platform compatibility.
- **Ciphers & Block Stream Integrity:**
  - **ChaCha20** (256-bit, RFC 8439) with HMAC-SHA-256 block stream authentication.
  - **AES-256-CBC** with PKCS#7 padding and HMAC-SHA-256 verification.
  - Inner stream protection using **ChaCha20** or **Salsa20** for memory-sensitive attributes and binary attachments.
- **Flexible Credentials:**
  - Master Passwords.
  - XML v2.0 `.keyx` Key Files (with 4-byte SHA-256 integrity hash), XML v1.0, 64-hex strings, and 32-byte raw binary files.
  - Composite credentials combining passwords and key files.

### ⏱️ Two-Factor Authentication (TOTP & Steam Guard)
- **RFC 6238 & RFC 4226:** HMAC-SHA1, HMAC-SHA256, and HMAC-SHA512 algorithms.
- **Custom Parameters:** 6 to 10 digits and custom time steps (10s, 30s, 60s); counter-based HOTP URIs are rejected with an explicit error (not silently mistreated).
- **Steam Guard:** Alphanumeric 5-character token generation.
- **Integrated QR Code Generator:** Pure-Rust ISO/IEC 18004 QR encoder rendering scannable `otpauth://` matrices in the GUI (per-entry textures — no cross-tab leakage).

### 🛡️ Security Health Audit & Password Generation
- **Automated Vault Audit:** Evaluates password strength, flags reused/duplicate passwords, identifies expired or near-expiry credentials, detects insecure HTTP URLs, and alerts on entries lacking 2FA — including offline HIBP breach checking.
- **Exportable Reports:** One-click CSV and styled HTML audit reports from the GUI or `rustpass-cli analyze --export-csv/--export-html` (reports never contain passwords).
- **Dual Password Generators:**
  - **CSPRNG Generator:** Cryptographically secure unbiased rejection sampling with custom character sets (upper, lower, digits, special, extended, exclude lookalike characters).
  - **EFF Diceware Passphrases:** The official **EFF large wordlist (7 776 words) is embedded** — strong passphrases out of the box, with custom delimiters (`-`, `.`, `_`, space) and title casing.

### 💻 Desktop Experience & Ergonomics
- **Command Palette:** Instant quick navigation with `Ctrl+Shift+P` to switch groups, trigger audit, or generate credentials.
- **Structured Search Grammar:** Filter with syntax like `u:alice is:totp -g:Archive | t:GitHub` (with regex mode via `*pattern`).
- **Recycle Bin Management:** Per-entry and bulk **Restore / Empty Trash** from the sidebar and inspector. Every permanent deletion asks first, with Cancel as the default answer.
- **Nothing Lost by Accident:** Closing the entry editor, or the window behind it, asks before discarding a changed draft. If the vault locks by inactivity meanwhile, the draft leaves the screen and comes back once that vault is unlocked. A search or filter that hides the selected entry selects the first match, so shortcuts never act on an entry you cannot see.
- **Group Management:** Rename and delete groups (with tombstoned subtree semantics safe for merges) directly from the sidebar.
- **Move a group.** Drag a folder onto another folder to move its entire subtree. During a drag, drop a nested folder on **Move to top level** above the group tree to return it to the root. Press `Esc` to cancel or use **Undo move** to restore the original position.
- **Move an entry.** Drag an entry onto a sidebar group. Hover to expand a folder or scroll at the edges. Press `Esc` to cancel. Use **Undo move** in the status bar before the next change or lock. Moving and undoing respect the auto-save preference.
- **Several Websites per Entry:** The main URL stays first; the others use the same fields as KeePassXC and Keepass2Android, and are searchable (`url:`). RustPass fills browsers for the main URL only.
- **Room for Notes:** One click gives the notes the whole editor, with the Markdown preview beside the text.
- **One-Time Code Secrets Hidden:** The editor masks the TOTP secret and shows its QR code only when asked.
- **Sections:** Group the fields of an entry under titles, such as "iDRAC / IPMI" and "SSH access"; templates create them for you. Add, rename, reorder or remove them in the editor: removing a section keeps its fields. Every field stays an ordinary custom field for other KeePass applications. Sections need KDBX 4; a KDBX 3.1 vault keeps the fields without them, and RustPass says so.
- **Linked Entries:** Link a virtual machine to its host, or a site to its database. The search looks at titles, accounts and folders, with a preview. Each entry also lists what links to it. After following a link, **Back** (`Alt+←`) restores the folder, search, selection and list position. Links survive renaming and moving; an entry in the trash or gone from the vault is shown as such, and removing a link never deletes an entry. KDBX 4 only.
- **Your Own Templates:** Duplicate a built-in template or start from nothing, then name it, choose its icon and arrange its sections. Reorder or hide any template; built-in ones cannot be deleted. Templates stay in the settings of the computer and hold field names only. Changing one never touches existing entries.
- **Tags:** The sidebar lists every tag with its entry count. Click a tag there, or on an entry, to show matching entries from all groups; search works inside the result.
- **Unified Preferences & Vault Settings (`Ctrl+,` / `Cmd+,`):** Sidebar-organized **Preferences** (**General**, **Appearance**, **Security**, **Privacy**, **Shortcuts**, **About**) apply immediately, including the eight theme previews, system theme, density, text size, interface language, auto-save, idle auto-lock, clipboard clear timer, and password masking. **Vault Settings** share the same sidebar layout (**General** & **Security**) with staged **Apply / Cancel** actions — metadata-only edits preserve existing KDBX minor versions (such as 4.1) and KDF parameters. The header also keeps quick light/dark switching alongside the Preferences button, and the main menu, context menus, submenus, and sort/filter popups share consistent vector icons.
- **Optional Screen Capture Exclusion:** Under **Preferences → Privacy**, you can request OS-level exclusion from screenshots and screen recordings (`WDA_EXCLUDEFROMCAPTURE` on Windows; best-effort on macOS) while keeping the live RustPass window visible and interactive.
- **macOS Native Polish:** Themed macOS title bar with centered active database filename (hidden when locked), native `Cmd`/`Option` shortcut labels, optional system language detection, and a local `RustPass.app` packaging script.
- **External Sync Conflict Detection:** Watches open `.kdbx` files on disk (mtime, size, and SHA-256) for external modifications from Syncthing, Nextcloud, OneDrive, or mobile clients. Displays a non-blocking banner and a **Reload / Merge / Overwrite** dialog before saving over external changes; if a vault auto-locks while conflicted, RustPass auto-merges or writes an encrypted sibling `*.conflict-<timestamp>.kdbx` backup so nothing is lost.
- **OS Session Lock & Suspend Protection:** In Preferences → Security, choose whether to lock vaults on session lock and on system sleep. macOS observes screen lock, user switching, sleep and wake. The screen-lock signal (`com.apple.screenIsLocked`) is undocumented. If the app is suspended before it can process a sleep event, it can lock on resume. Vaults with changes that cannot be saved remain open.
- **Biometric Quick Unlock (Windows Hello / macOS Touch ID / Linux fingerprint):** Enable this in Preferences → Security after opening a vault. Windows uses DPAPI and Windows Hello (including PIN when configured). On supported Macs, Touch ID authorizes decryption with a temporary Secure Enclave key. With **Also allow Mac password** enabled, macOS can accept the account login password even with the lid closed, but only for a vault with a valid quick-unlock token created under that policy in this session. After restarting RustPass, unlock the vault normally first. This is off by default. Changing it clears existing quick-unlock tokens. Enter the login password only in the macOS dialog. Linux requires a reader with a fingerprint enrolled in fprintd, system D-Bus access and process keyrings. RustPass checks fprintd before using a temporary kernel-held wrapping key. The quick-unlock token is never saved to disk. It expires after eight hours or when you close the tab, quit the app or disable quick unlock. If a reader is unavailable with the lid shut, use your normal vault credentials. RustPass checks for returning readers while a valid token exists. On Linux and Windows, locking before the first availability check finishes can leave the vault without a token. Without a token, unlock normally first.
- **Auto-Type & Global Auto-Type:** Windows `SendInput` Unicode keystroke emulation (`Ctrl+V`) and **Linux X11/Wayland** typing (`xdotool --file -` / `wtype -`, with secrets piped over stdin so they never appear in process arguments), plus **Global Auto-Type** (`Ctrl+Alt+A` on Windows) with KeePassXC-compatible window-title matching and an instant keyboard picker when multiple entries match. Supports `{CLEARFIELD}`, strict placeholder validation, and aborts if focus did not return to the target window.
- **WebAuthn / FIDO2 Passkeys (`KPEX_PASSKEY_*`):** Pure-Rust **ES256 (P-256)** and **EdDSA (Ed25519)** passkeys stored in KeePassXC 2.7.7+-compatible `KPEX_PASSKEY_*` KDBX 4 attributes (private key PEM always stored protected in the inner stream and never displayed). Exposed over the encrypted browser IPC (`passkeys-register` and `passkeys-get`) with explicit GUI approval popups and a dedicated read-only **Passkey** card in the Entry Inspector.
- **Timed Clipboard Clearing:** Configurable clipboard clearing timer (default 12s) with active countdown — a newer copy is never wiped.
- **Protected GUI Clipboard:** Copy/cut from text fields uses the same timed clearing and Windows history/monitoring exclusions as the copy buttons. Native paste is supported. Automatic publication of selected text to the Linux PRIMARY selection is disabled.
- **Idle Auto-Lock:** Unlocked vaults lock after configurable inactivity, saving unsaved edits first and closing the audit report and the vault settings; every close path (window ×, `Alt+F4`, tab ×, `Ctrl+N/W/Q`, menus) waits for a running save and confirms before discarding unsaved changes.
- **Localized Interface:** English, French, and Lithuanian built from embedded TOML catalogs (`locales/*.toml`, with Latin Extended-A `Inter` font coverage and a shared [`GLOSSARY.md`](GLOSSARY.md)) — instant runtime switching across toolbar, inspector, welcome/lock screens, and all modals; add new languages via [`locales/README.md`](locales/README.md).

---

## Security & Cryptography Architecture

```
[ Master Password ] + [ Key File (.keyx) ]
          │
          ▼
   [ Composite Key ] (zeroize::Zeroizing)
          │
          ▼
   [ KDF: Argon2id / Argon2d / AES-KDF ] ──► Derived Master Key
          │
          ▼
   [ Outer Cipher: ChaCha20 / AES-256-CBC ]
          │
          ▼
   [ HMAC-SHA-256 Block Stream ] ──► Authenticated Payload
          │
          ▼
   [ Inner Decrypted XML DOM ]
     ├─ Protected Attributes (<Value Protected="True">) ──► ChaCha20/Salsa20 Inner Stream
     ├─ Binary Attachments (Base64 / GZip / Raw) ────────► In-Memory Zeroized Decryption
     └─ Version History Snapshots ───────────────────────► Automatic Diff History
```

---

## Installation & Build

### Prerequisites
- **Rust:** Rust 1.95+ (Edition 2024; the version required by `egui` 0.38).
- **Cargo:** Bundled with Rust toolchain.
- **Platform:** Windows 10/11, Linux (X11/Wayland), macOS 13+ (build from source / local `.app` bundle).
- **Linux packages:** building needs only a C toolchain (`build-essential` on Ubuntu). The desktop app loads its display libraries when it starts: under X11 it stops with `libxkbcommon-x11.so could not be loaded` if that one is missing. On Ubuntu:

  ```bash
  sudo apt install libxkbcommon0 libxkbcommon-x11-0 libegl1 libgl1
  ```

  File dialogs use the desktop portal (`xdg-desktop-portal`). Linux Auto-Type uses `xdotool` (X11) or `wtype` (Wayland) when installed.

### Build from Source

```bash
# Clone the repository
git clone https://github.com/laurentvv/RustPass.git
cd RustPass

# Run static analysis and clippy checks
cargo fmt --check
cargo clippy --all-targets -- -D warnings

# Execute the unit and integration tests
cargo test

# Build optimized release binaries
cargo build --release
```

Release binaries will be generated in `target/release/`:
- `rustpass.exe`
- `rustpass-cli.exe`
- `rp.exe`
- `rustpass-proxy.exe`

On Linux and macOS the binary names have no `.exe`.

### Build a Local macOS App Bundle (`RustPass.app`)

Pre-built macOS binaries are not published on GitHub Releases (no Developer ID signing or notarization). On a Mac with a current stable Rust toolchain and Xcode Command Line Tools, you can build a local, ad-hoc signed `RustPass.app` bundle directly from the repository root:

```sh
cargo test --locked --lib --tests
bash packaging/macos/build.sh
```

The script compiles `rustpass` for your host architecture (Apple Silicon or Intel), renders the app icon into `RustPass.icns`, writes `Info.plist`, applies a local ad-hoc signature, verifies the archive and SHA-256 checksum in `target/macos/`, and reveals `RustPass.app` in Finder (pass `--no-open` to skip opening Finder). See [`packaging/macos/README.md`](packaging/macos/README.md) for the full manual validation checklist and platform notes (Windows-only Auto-Type, clipboard history exclusion, and FollowSystem theme detection do not apply on macOS). On macOS 14.4+, an experimental opt-in protected capture renderer can also be tested via `--features macos-protected-capture` (see [`src/app/macos_capture/README.md`](src/app/macos_capture/README.md)).

---

## CLI Cheatsheet (`rustpass-cli`)

`rustpass-cli` provides 35 subcommands (the 25 `keepassxc-cli` ones plus `otp-import`, `init`, `check`, `status`, `read`, `unlock`, `lock`, `run`, `inject` and `docs`) for automated vault operations. `rp` is the same program under a shorter name. In PowerShell, type `rp.exe`: `rp` alone is its built-in alias of `Remove-ItemProperty`.

```powershell
# 1. Create a new KDBX v4.1 vault with Argon2id and a generated XML v2.0 keyfile
rustpass-cli db-create -p --set-key-file vault.keyx -t 500 vault.kdbx

# 2. Add an entry with custom URL, notes, and a generated 24-character password
rustpass-cli add -k vault.keyx -u alice --url https://github.com -g -L 24 vault.kdbx Development/GitHub

# 3. Add an entry with an RFC 6238 TOTP seed
rustpass-cli add -k vault.keyx -u bob --totp JBSWY3DPEHPK3PXP vault.kdbx Services/AWS

# 4. Show decrypted password or print the live 6-digit TOTP token
rustpass-cli show -s -k vault.keyx vault.kdbx Development/GitHub
rustpass-cli show -t -k vault.keyx vault.kdbx Services/AWS

# 5. Copy credentials directly to system clipboard
rustpass-cli clip -k vault.keyx vault.kdbx Development/GitHub

# 6. Generate Diceware passphrases (5 words, hyphen separator)
rustpass-cli diceware -W 5 -d "-"

# 7. Run a complete Security Health Audit on the vault
rustpass-cli analyze -k vault.keyx vault.kdbx

# 8. Merge two databases together
rustpass-cli merge --same-credentials -k vault.keyx target.kdbx source.kdbx

# 9. Export or import entries in CSV / XML formats
rustpass-cli export -k vault.keyx -f csv vault.kdbx backup.csv
rustpass-cli import -f csv backup.csv imported.kdbx
```

**The root group in paths.** A path starts below the root group. Naming the root first is allowed too, in any case, unless one of its groups has the same name. A new vault names its root after the file, which can surprise:

```console
$ rustpass-cli add -g lab.kdbx Lab/Database       # the root is already "lab": the entry goes directly in it
$ rustpass-cli check lab.kdbx                     # so rp://Lab/Database/password is MISSING_ENTRY
$ rustpass-cli read rp://Database/password lab.kdbx   # an rp:// reference never names the root
```

To get a real `Lab` group, give the file another name, such as `fixture.kdbx`.

### Project variables: `rp://` references and `check`

`rustpass-cli check` validates a project's environment variables against KDBX fields **without
printing any value, writing a plaintext `.env` or modifying the database**. Keep a local,
git-ignored `.env.rp` file of references (data only: no shell evaluation, interpolation or
command substitution; duplicate names and files without any variable are rejected before
unlocking):

```dotenv
GRAFANA_URL=rp://Monitoring/Grafana/url
GRAFANA_TOKEN=rp://Monitoring/Grafana/API_TOKEN
DB_PASSWORD=rp://uuid/550e8400-e29b-41d4-a716-446655440000/password
```

```console
$ rustpass-cli check vault.kdbx            # reads ./.env.rp (or -e FILE)
GRAFANA_URL    OK
GRAFANA_TOKEN  MISSING_FIELD
DB_PASSWORD    OK
2 of 3 variables ready
$ rustpass-cli check --manifest rustpass.project.toml --json vault.kdbx
$ rustpass-cli docs --manifest rustpass.project.toml -o docs/env.md --check
```

- **Shared manifest (`rustpass.project.toml`)**: optional Git-tracked TOML schema (`version = 1`, `[variables.<NAME>]` with `type = "https_url" | "url" | "secret" | "nonempty"`, `required = true | false`, `description`). `rustpass-cli docs --check` validates Markdown setup tables offline without unlocking any vault.

- **Path form** `rp://Group/Sub/Entry/field`: from the root group (root excluded), case-sensitive,
  each segment percent-encoded (`%20` space, `%2F` literal `/`). Duplicate group or entry names
  give `AMBIGUOUS_ENTRY`, never the first match.
- **UUID form** `rp://uuid/<entry-uuid>/field`: survives entry moves and renames.
  Anything other than a UUID after `uuid/` is read as a path.
- **Fields**: `title`, `username`, `password`, `url` (or `Title`, `UserName`, `Password`, `URL`);
  anything else is a custom field matched by its exact key. A standard alias that collides with
  a custom field gives `AMBIGUOUS_FIELD`. `notes` and `otp` are `UNSUPPORTED_FIELD`.
- **Statuses**: `OK`, `EMPTY`, `MISSING_ENTRY`, `MISSING_FIELD`, `AMBIGUOUS_ENTRY`,
  `AMBIGUOUS_FIELD`, `IN_RECYCLE_BIN`, `INVALID_REFERENCE`, `UNSUPPORTED_FIELD`; with a manifest
  also `UNBOUND`, `OPTIONAL_UNSET`, `INVALID_VALUE`. Exit code is 0 only when every variable is
  `OK` or an unset optional.
- **Desktop**: the **Reference** entry of the `···` and right-click menus copies a field's path reference, UUID reference
  or a `NAME=rp://...` line (no secret value, no clipboard auto-clear needed).

#### Map a project once: `init` and local profiles

`rustpass-cli init` reads the variable **names** of `.env.example` (or of a manifest given with
`--from`), suggests matching fields and writes the `.env.rp` file. It never selects a field by
itself and writes nothing before you confirm the whole list:

```console
$ rustpass-cli init --profile dev vault.kdbx

GRAFANA_TOKEN
  1) rp://Monitoring/Grafana/API_TOKEN
  2) rp://Monitoring/Grafana/password
  Number, words to search, rp:// reference, or Enter to skip: 1
...
Write .env.rp and approve? [y/N] y
$ rustpass-cli check --profile dev         # the profile remembers the database
```

The approvals are stored in your user configuration directory (`RustPass/project-profiles.json`),
outside the project, and pinned to the database, the entry and the exact reference. With
`--profile`, `check` therefore also reports:

- `UNAPPROVED`: the variable is new or its reference changed, for example after a `git pull`. Run
  `init` again; it only asks about what changed.
- `ENTRY_CHANGED`: another entry now sits at the approved path. It is never used silently.

Rotating a value or moving the entry needs no new approval. Profiles contain references and
identifiers, never a value or a master password. Keep `.env.rp` out of Git, since references
reveal entry names.

The check makes no network requests: `OK` means the field exists and is non-empty, not that the
remote service still accepts it.

#### Type the password once: `unlock` and `lock`

`unlock` opens a session for one database, 30 minutes by default and 12 hours at most
(`--minutes`). It prints a token for the shell to keep:

```sh
export RUSTPASS_SESSION="$(rustpass-cli unlock --profile dev)"    # sh, bash, zsh
$env:RUSTPASS_SESSION = rustpass-cli unlock --profile dev         # PowerShell
rustpass-cli lock                                                 # ends every session
```

`read`, `check`, `init`, `run` and `inject` then work without the password; commands that save a database still ask
for it. The token alone opens nothing, and neither does the file RustPass keeps: that file holds
the database key encrypted under the token, never the password. Programs started from the same
shell inherit the token, so close the session when you are done. The
[security review](docs/security-run-inject.md) lists every rule and limit.

Paths in `rp://` references start below the root group. Other commands also accept the name of the
root group as an optional first segment: in a database whose root is `Lab`, `show lab.kdbx
/Lab/Server` and `show lab.kdbx /Server` are the same entry, but the reference is
`rp://Server/password`.

#### Start a program with the values: `run`

```sh
rp run -- docker compose up -d             # profile dev
rp run --profile staging -- ./report --weekly
```

`run` checks every variable of `.env.rp` first, as `check --profile` does. If one is not approved or
not ready, it says which and starts nothing. Otherwise the program gets the values in its
environment, never in its arguments or in a file.

- The database is the one of the profile, and the program is what you typed after `--`. No file of
  the project can choose either.
- The program is started without a shell. On Windows, give scripts their extension: `npm.cmd`.
- Values of protected fields are replaced by `<concealed by RustPass>` in the output of the program.
  This catches accidents, not a program that encodes a value or writes it elsewhere. An interactive
  program may need `--no-masking`, which gives it the terminal back.
- Names that can take control of a program (`PATH`, `LD_PRELOAD`, `NODE_OPTIONS`...) are refused.
- The exit code is the one of the program; 125 means that RustPass refused, 126 that the program
  could not start and 127 that it was not found.

**The program can read, log and send what it gets.** Approving a variable does not make a repository,
a Compose file or a script trustworthy, and Docker keeps environment values in the configuration of
its containers. The [security review](docs/security-run-inject.md) has the details.

#### Fill a configuration file: `inject`

For tools that only read files, `inject` copies a template and replaces each `{{ rp://... }}` that
the profile approves for one of its variables. Other braces stay as they are.

```yaml
# app.yml.tpl
grafana:
  url: https://grafana.example
  token: "{{ rp://Monitoring/Grafana/API_TOKEN }}"
```

```sh
rp inject app.yml.tpl | kubectl apply -f -   # preferred: nothing on disk
rp inject app.yml.tpl --out app.yml          # plaintext file, on request
```

`--out` refuses a file that exists unless you add `--force`, and it never replaces the template. If
one reference is not ready, `inject` gives its line and writes nothing. Values are inserted as they
are: a quote or a line break in a value can change the meaning of the file.

#### See the projects in the desktop app

**Tools → Projects using this vault** lists the variables that local projects take from the open
vault, with the state of each one but never a value. From there, open the entry behind a variable,
or choose another field for it: that rewrites the reference in `.env.rp` and approves it. RustPass
also names the projects that would break before it saves a removed or emptied field, and before it
deletes an entry or a folder. It knows only the projects set up on this computer with `init`.

#### Look at a project, read one value: `status` and `read`

```console
$ rp status                                        # opens no database, asks for no password
Project   D:\work\shop
Env file  .env.rp (variables: 3)
Session   open until 2026-12-25T14:30:00Z

Profile dev
  Database  D:\vaults\team.kdbx (unlocked)
  2 approved, 1 unapproved, 0 unbound
  UNAPPROVED  GRAFANA_TOKEN
$ rp read --profile dev rp://Monitoring/Grafana/API_TOKEN
```

- `status` compares the `.env.rp` file with your approvals. `UNBOUND` is a name of `.env.example`, or an approved one, that the file does not assign. It does not say whether the entries still exist: `check` does. `--json` gives a versioned report.
- `read` prints the value, and only that, on standard output (`-n` drops the final line break). Treat this output as a secret. Errors give a status code and never repeat what was typed. The reference is not compared with the approvals: typing it is the request.

---

## Browser Integration (`rustpass-proxy`)

RustPass supports live **GUI ↔ Browser** auto-fill and **WebAuthn Passkeys** with the standard **KeePassXC-Browser** extension (Chrome, Edge, Firefox):

1. **One-Command Manifest Installer:**
   Enable **Browser Integration** in **Preferences → Security** (or run `rustpass-proxy --install-manifest chrome|edge|firefox`) to register the Native Messaging host automatically. `rustpass-proxy --print-chromium-manifest` also prints the raw manifest JSON for manual setups.
2. **Live GUI IPC Server (Named Pipe / Unix Domain Socket):**
   When enabled, `rustpass` listens on the standard per-user KeePassXC browser pipe/socket (`org.keepassxc.KeePassXC.BrowserServer_*`) with automatic cohabitation conflict detection if KeePassXC is already running. `rustpass-proxy` relays `u32 LE` JSON Native Messaging frames directly to the unlocked GUI vault.
3. **Encrypted Channel & GUI Approval Popups (KeePassXC-Browser v7 protocol):**
   `change-public-keys` performs an ephemeral X25519 key exchange (`crypto_box`/NaCl box), and every subsequent action — `associate`, `test-associate`, `get-databasehash`, `generate-password`, `get-logins`, `get-totp`, `set-login`, **`passkeys-register`**, and **`passkeys-get`** — travels encrypted (`base64(nonce || box(json))`, response nonce = client nonce + 1). Associations are persisted in the KDBX database, and every association, credential request, and passkey registration/assertion requires explicit user confirmation in the GUI. Plaintext responses are disabled by default and require the explicit `RUSTPASS_ALLOW_PLAINTEXT_LOGINS=1` test opt-in. `get-totp` carries no association keys on the wire, so it is only served to a connection whose `associate` or `test-associate` succeeded, as in KeePassXC. `set-login` carries the association `id` and no `keys`, so it is accepted from such a connection when that `id` names an association of the open vault.

---

## Verification & Testing

- **KDBX Format Interoperability:**
  Cross-binary tests verify round-trip integrity for standard KDBX 4.1, 4.0, and 3.1 databases.
- **Automated GUI Test Suite:**
  7 comprehensive headless GUI workflow tests validate database creation, nested group tree mutations, 6-tab entry editor modifications, live TOTP ticks, Diceware generators, and session locking.
- **Zeroize Memory Verification:**
  Secret buffers implement `zeroize::ZeroizeOnDrop` ensuring deterministic memory erasure.

---

## Languages & Translations

RustPass ships with **three complete interface languages** compiled directly into the binary from single-file TOML catalogs (zero runtime files, zero runtime overhead, and bundled Latin Extended-A `Inter` font coverage across Windows, Linux, and macOS):

| Language | Native name | CLI flag | Catalog | Coverage |
| :--- | :--- | :--- | :--- | :---: |
| **English** | English | `--lang en` | [`locales/en.toml`](locales/en.toml) | 100% |
| **French** | Français | `--lang fr` | [`locales/fr.toml`](locales/fr.toml) | 100% |
| **Lithuanian** | Lietuvių | `--lang lt` | [`locales/lt.toml`](locales/lt.toml) | 100% |

- **Switch at runtime:** open **Preferences → General (`Ctrl+,` / `Cmd+,`)**, cycle via the Command Palette (`Ctrl+Shift+P`), or launch with `--lang <code>`.
- **Contribute a language:** adding a new language takes a single `locales/<code>.toml` file — see [`locales/README.md`](locales/README.md) and the shared terminology guide in [`GLOSSARY.md`](GLOSSARY.md).

---

## Project Structure

```
RustPass/
├── assets/                  # Application icons, manifest, and screenshots
│   ├── banner.png           # Hero header illustration
│   ├── icon.ico             # Multi-resolution procedural icon (16-256px)
│   ├── icon.svg             # Canonical vector app icon
│   ├── fonts/               # Bundled Inter Regular & SemiBold subsets (Latin + Latin Extended-A)
│   ├── licenses/            # Licenses of bundled third-party assets
│   └── screenshots/         # GUI captures and the animated tour
├── build_support/           # Build-time TOML catalog validator & typed Rust generator
├── installer/               # Windows MSI installer definition (WiX v4)
├── locales/                 # Embedded UI translation catalogs (en.toml, fr.toml, lt.toml)
├── packaging/
│   └── macos/               # Local macOS RustPass.app build script and guide
├── DESIGN.md                # Desktop UI layout, controls, and visual verification guide
├── GLOSSARY.md              # Shared UI terminology reference across languages
├── src/
│   ├── app.rs               # egui/eframe 0.38 desktop application loop
│   ├── app/                 # Header, vault views, browser IPC, OS lock & sync conflict modals
│   ├── autotype/            # Unicode Auto-Type, Global Auto-Type hotkey, window matcher & Linux backend
│   ├── biometric/           # Session-scoped biometric quick unlock (Windows Hello / Touch ID / fprintd)
│   ├── cli.rs               # CLI commands & argument parsing
│   ├── crypto/              # Argon2id, AES, ChaCha20, and XML v2.0 KeyFiles
│   ├── generator/           # CSPRNG & EFF Diceware passphrase generators
│   ├── health/              # Security health audit scanner
│   ├── io/                  # CSV & XML import/export engines
│   ├── kdbx/                # KDBX 3.1 & 4.1 parsers, serializers, and block streams
│   ├── passkey/             # WebAuthn / FIDO2 ES256 & Ed25519 passkeys (KPEX_PASSKEY_*)
│   ├── proxy/               # Browser Native Messaging host, manifest installer & IPC relay
│   ├── search/              # Structured search query parser
│   ├── layout.rs            # Sections of an entry, stored in its CustomData
│   ├── links.rs             # Links between entries, stored in their CustomData
│   ├── runner.rs            # Programs started with approved values, output masking
│   ├── session.rs           # Unlock sessions of the command line
│   ├── template.rs          # Entry templates, built-in or made by the user
│   ├── totp/                # RFC 6238 TOTP, Steam Guard & QR code encoder
│   └── ui/                  # 3-pane layout, modals, command palette, themes
└── tests/
    └── cli_integration.rs   # Cross-binary integration test suite
```

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

Bundled interface assets keep their own licenses: the [Inter](https://rsms.me/inter/) typeface
([SIL OFL 1.1](assets/licenses/Inter-OFL.txt)) and icon outlines from [Lucide](https://lucide.dev/)
([ISC](assets/licenses/Lucide-LICENSE.txt)). The Relay interface design was contributed by
[@tdslot](https://github.com/tdslot) in [issue 3](https://github.com/laurentvv/RustPass/issues/3).
