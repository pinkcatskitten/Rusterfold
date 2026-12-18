# Rusterfold

Lock any folder with a password from the Windows right-click menu.
Locking packs the whole folder into **one encrypted file**, `Rusterfold.vault`.
File names, folder structure and individual file sizes are hidden; only the total size is visible.

**No administrator rights are needed** - to install it or to use it.

## Install (Windows 10 / 11)

**Easy way:** extract the zip, then double-click **`SETUP.bat`** (a normal double-click, *not*
"Run as administrator"). It installs what is missing (C++ Build Tools and Rust - Windows asks
for permission once, for the Build Tools only), runs the self-tests, builds the program and adds
the menu entries.

**By hand:** install Rust 1.85 or newer from https://rustup.rs (with the Visual C++ Build Tools), then:

    cargo test  --release --locked
    cargo build --release --locked
    .\target\release\rusterfold.exe --install

`--locked` makes Cargo use exactly the library versions in `Cargo.lock`, which were checked
against the RustSec vulnerability database. Please keep that file.

`--install` copies the program to `%LOCALAPPDATA%\Programs\Rusterfold` and adds the menu entries
for **your account only** (registry key `HKEY_CURRENT_USER`).

## Use

* **Lock:** right-click a folder (or empty space inside it) -> **Set Folder Password**.
  On Windows 11 choose *Show more options* first, or press **Shift+F10**.
  Four steps: choose a password, type it again, enter it one last time (after the warning
  that nothing can be recovered), then type `YES`. Typing is hidden.
  Close every program that uses files in the folder first.
* **Unlock:** right-click the folder -> **Unlock Folder**, enter the password. This unpacks the
  files and deletes the vault, so choose *Set Folder Password* again to re-lock.
* You can **move, rename or copy** a locked folder, even to another drive or PC: the vault holds
  everything needed (except the password).
* Command line (any system): `rusterfold --lock <folder>` / `rusterfold --unlock <folder>`.
  Add `--wipe` when locking to overwrite the original files with zeros before deleting them
  (best effort, see below).

Passwords must have at least 12 characters. A passphrase of four or more random words is easy to
remember and very strong.

## Uninstall

    & "$env:LOCALAPPDATA\Programs\Rusterfold\rusterfold.exe" --uninstall

Folders that are still locked stay locked - unlock them first if you want them open.

## How it protects your data

* Key: **Argon2id** (256 MiB memory, 3 passes, 4 lanes) turns your password into a 256-bit key.
* Encryption: **XChaCha20-Poly1305**, in 256 KiB authenticated chunks. Any change to the file -
  a flipped bit, a cut-off end, swapped or repeated chunks - is detected and the vault is refused.
* The password is **never stored**, not even as a hash. A wrong password is recognised because
  decryption fails. Nothing about the key lives outside the vault file.
* **Safe order.** The vault is written, then completely decrypted again and compared byte for
  byte with your folder. Only then are your originals moved aside, the vault gets its final name,
  and the originals are deleted. Any failure before that leaves your folder exactly as it was.
  If the power fails halfway, the next lock/unlock repairs the folder automatically.
* Unlock unpacks into a staging folder first and only moves files into place when everything
  decrypted correctly. It never overwrites anything.
* Refused on purpose: whole drives, Windows / Program Files / user-profile folders, folders that
  contain symlinks or junctions, and names Windows could not restore.

Details and the file format: see **SECURITY.md**.

## Limits - please read

* **No password, no data.** There is no reset and no backdoor.
* Needs free disk space about equal to the folder size while locking and unlocking, and about
  300 MB of free memory for the key derivation.
* Anyone with access to the disk can delete the vault (they cannot read it).
* It is not a mounted drive: unlocking unpacks the files, locking packs them again.
* File modification times are kept. Windows permissions (ACLs), alternate data streams,
  hidden/read-only flags and folder timestamps are not.
* **Leftover copies of your plaintext may exist outside this program's control:** SSD wear
  levelling, Windows Shadow Copies / File History / "Previous Versions", the search index,
  OneDrive or other sync tools (their recycle bin and version history), and backups made before
  locking. Overwriting (`--wipe`) cannot reach these. For protection of a whole PC, also turn on
  **BitLocker / Device encryption**.
* While a folder is *unlocked* it is not protected, and malware running as you could read it
  (or capture the password you type). Rusterfold protects data at rest only.
* Locked folders cannot contain links (symlinks/junctions). Online-only OneDrive files are
  downloaded when they are read, so make them available offline first.

## Updating from the first version

The file format changed, so **unlock old folders with the old program first**. Then remove the old
program (`--uninstall` from an administrator terminal) and, if it exists, delete `C:\Rusterfold`.
The new version does not use that folder at all.

## For developers

    cargo test --release     # 36 tests: crypto edge cases, tampering, hostile archives, crash recovery
    cargo clippy --all-targets -- -D warnings

Layout: `src/vault.rs` (format, crypto), `src/ops.rs` (lock/unlock procedures), `src/fsutil.rs`
(safety rules), `src/install.rs` (Windows menu), `src/main.rs` (command line).
