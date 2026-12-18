# Rusterfold - security notes

## What it is meant to protect against

Someone who gets hold of the disk, the PC, or a copy of the folder while it is **locked** and
does not know the password: a thief, another Windows user, a cloud provider, a repair shop.

It does **not** protect against: malware or a keylogger running while you type the password or
while the folder is unlocked; someone watching you; a weak password; plaintext copies that other
software made before locking (backups, sync, Shadow Copies, SSD remnants - see README).

## Cryptography

| Part | Choice |
|---|---|
| Password -> key | Argon2id v1.3, 256 MiB, t=3, p=4, 32-byte random salt, 32-byte key |
| Encryption | XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`), STREAM construction (BE32) |
| Chunking | 256 KiB plaintext per chunk; random 19-byte nonce prefix per vault |
| Header authentication | all 77 header bytes are associated data of every chunk |
| Archive | `tar` stream *inside* the encrypted data (names, structure, sizes hidden) |
| Randomness | operating-system RNG (`OsRng`) |
| Memory hygiene | password and key are zeroized after use (`zeroize`, Argon2 `zeroize`) |

Properties: chunk reordering, replay, truncation (including cutting exactly at a chunk boundary)
and bit flips are detected; the final chunk carries an "I am last" flag, and unlock always reads
the vault to the end before it is accepted. A hostile header cannot make the program allocate
more than 1 GiB for key derivation.

No password, hash of the password, or key is written to disk. The vault is self-contained.

### File format (version 1)

    0   8  "RFOLDVLT"        8  1  version = 1       9  1  KDF id = 1 (Argon2id)
    10  4  memory KiB (LE)   14 4  iterations (LE)   18 4  parallelism (LE)
    22 32  salt              54 19 nonce prefix      73 4  chunk size = 262144 (LE)
    77  .  chunks: each <=262144 bytes of plaintext + 16-byte tag; only the last may be shorter

## What was fixed compared with the first version

| Problem found in review | Now |
|---|---|
| Program and build ran as Administrator | **Never needs admin.** Manifest says `asInvoker`; menu is per user (`HKCU`); `SETUP.bat` refuses to run elevated |
| Salts kept in `C:\Rusterfold`; losing that folder = losing the data | Salt is **inside each vault**; `C:\Rusterfold` no longer exists. Nothing outside the vault is needed |
| Writable folder in the `C:\` root used by an admin program | Folder removed entirely |
| "Stored password" removed on unlock | **No password or hash is ever stored**; wrong password = failed authentication |
| Floating dependency versions | `Cargo.lock` shipped, builds use `--locked`, `tar >= 0.4.45` enforced |
| `bincode` 1.x (unmaintained) parsing the header | Dropped; fixed 77-byte header with strict bounds checks, authenticated |
| `tar` extraction path-traversal risk | Own extraction: only plain files/dirs, names validated (no `..`, absolute paths, drive letters, `:` streams, device names, reserved names), never overwrites |
| Truncation / tampering | STREAM with final-chunk flag, header as AAD, full read before accepting |
| Argon2 64 MiB, no password rules | 256 MiB, 12+ character rule |
| Cargo build as admin with a user-controlled `PATH` entry first | No elevation; `PATH` entry appended, not prepended; `rustup-init.exe` SHA-256 checked |
| Originals deleted in place | Originals are *renamed aside*, deleted only after the vault is committed; automatic rollback and crash recovery |

## How this version was checked

* 36 automated tests, including: round trips across chunk boundaries (empty, 1 byte, exactly one
  chunk, exactly two ...), 20+ kinds of tampering and truncation, 10 hostile archives (`..`, absolute
  paths, symlinks, hard links, device names, `:` streams, reserved names), wrong password, damaged vault,
  vault checks that stop a lock before any file is touched, and recovery after simulated crashes.
* The tests were themselves tested: deliberately breaking the truncation check, the path check and
  the verify-before-delete step makes tests fail (two gaps this exposed were closed).
* The real program was driven through a terminal: 190 MiB / 203 files locked and unlocked with the
  full-strength settings; every file identical by SHA-256; wrong password changed nothing.
* `cargo clippy -D warnings` is clean on Linux and for the Windows target; the whole project,
  including the Windows-only code, compiles for `x86_64-pc-windows-msvc`.
* All 50 locked dependencies were compared with the RustSec advisory database (Dec 2026): none affected.

**Not done:** the program has not been run on a real Windows machine by the author of this
revision, and `SETUP.bat` / `tools/get-rustup.ps1` were written but not executed. The code has not
had an independent professional security audit. Test with unimportant data first and keep a backup of
anything valuable until you trust it.

## Practical advice

* Use a long passphrase; keep a copy in a password manager. Lost password = lost data.
* Keep a backup of important data *separately* - a damaged vault cannot be repaired.
* Close all programs using the folder before locking.
