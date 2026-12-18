//! The lock and unlock procedures.
//!
//! The one rule everything follows: **the original files are only ever removed after a vault
//! has been written, fully decrypted again and compared byte-for-byte with them**, and the
//! vault only gets its final name (`Rusterfold.vault`) after that check passed. So:
//!
//! * `Rusterfold.vault` exists  =>  it is complete and was verified (the folder is "locked").
//! * Any failure before that leaves the original folder exactly as it was.
//!
//! Lock, step by step:
//!  1. write `Rusterfold.vault.partial`, then decrypt it again and compare it with the folder
//!  2. *rename* (not copy, not delete) every original top-level item into `.rusterfold-trash`
//!     - if any item is in use and cannot be moved, everything is moved back
//!  3. rename the partial vault to `Rusterfold.vault`  (the commit point)
//!  4. delete `.rusterfold-trash`
//!
//! Unlock, step by step:
//!  1. decrypt everything into `.rusterfold-unlock` (wrong password / damage => nothing changes)
//!  2. move the items out of it into the folder
//!  3. delete the vault
//!
//! A crash or power loss at any point is repaired by [`recover`] the next time you lock or unlock.

use crate::fsutil::{
    self, check_lockable, list_top, move_entries, remove_tree, show, Scan, PARTIAL_NAME,
    STAGE_NAME, TRASH_NAME, VAULT_NAME,
};
use crate::vault::{create_vault, extract_vault, verify_vault, KdfParams};
use anyhow::{bail, Context, Result};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug)]
pub struct LockOptions {
    pub kdf: KdfParams,
    /// Overwrite the original files with zeros before deleting them (best effort).
    pub wipe: bool,
    pub show_progress: bool,
}

impl Default for LockOptions {
    fn default() -> Self {
        Self {
            kdf: KdfParams::DEFAULT,
            wipe: false,
            show_progress: false,
        }
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    /// Things worth telling the person (repairs done, leftovers that could not be removed).
    pub notes: Vec<String>,
}

fn exists(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok()
}

/// Canonicalises the folder and refuses anything that must not be locked.
pub fn prepare_root(path: &Path) -> Result<PathBuf> {
    let md = fs::symlink_metadata(path)
        .with_context(|| format!("cannot open the folder {}", show(path)))?;
    if md.file_type().is_symlink() {
        bail!(
            "{} is a link, not a real folder. Choose the real folder instead",
            show(path)
        );
    }
    let root = fs::canonicalize(path)
        .with_context(|| format!("cannot open the folder {}", show(path)))?;
    if !fs::metadata(&root)?.is_dir() {
        bail!("{} is not a folder", show(&root));
    }
    check_lockable(&root)?;
    Ok(root)
}

pub fn is_locked(root: &Path) -> bool {
    exists(&root.join(VAULT_NAME))
}

/// Repairs what an interrupted lock or unlock may have left behind. Safe to call any time.
pub fn recover(root: &Path, wipe: bool) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    let vault = root.join(VAULT_NAME);
    let partial = root.join(PARTIAL_NAME);
    let trash = root.join(TRASH_NAME);
    let stage = root.join(STAGE_NAME);

    if exists(&vault) {
        // The vault is complete and verified (it only gets its name after verification), so
        // anything else Rusterfold left behind is redundant.
        for (p, what) in [
            (&trash, "leftover copies from an interrupted lock"),
            (&stage, "leftovers from an interrupted unlock"),
            (&partial, "an unfinished vault file"),
        ] {
            if exists(p) {
                remove_tree(p, wipe)
                    .with_context(|| format!("cannot remove {} ({})", show(p), what))?;
                notes.push(format!("Removed {what}."));
            }
        }
        return Ok(notes);
    }

    if exists(&stage) {
        bail!(
            "{} holds unpacked files but there is no vault. Your data may be in there - copy it \
             out yourself, then delete that folder",
            show(&stage)
        );
    }
    if exists(&trash) {
        // Interrupted between "originals moved aside" and "vault committed": put them back.
        let names = list_top(&trash)?;
        move_entries(&trash, root, &names).with_context(|| {
            format!(
                "an earlier lock was interrupted and the original files could not be restored \
                 automatically. They are safe in {}",
                show(&trash)
            )
        })?;
        fs::remove_dir(&trash)?;
        if exists(&partial) {
            fs::remove_file(&partial)?;
        }
        notes.push("An earlier lock was interrupted. Your original files were put back.".into());
    } else if exists(&partial) {
        fs::remove_file(&partial)?;
        notes.push("Removed an unfinished vault file from an earlier attempt.".into());
    }
    Ok(notes)
}

/// Everything that can be checked before the person is asked for a password.
pub fn preflight_lock(root: &Path) -> Result<(Scan, Vec<String>)> {
    let notes = recover(root, false)?;
    if is_locked(root) {
        bail!("This folder is already locked. Use \"Unlock Folder\" to open it.");
    }
    let scan = fsutil::scan(root)?;
    if scan.items.is_empty() {
        bail!("The folder is empty - there is nothing to lock.");
    }
    Ok((scan, notes))
}

pub fn lock_folder(root: &Path, password: &str, opts: &LockOptions) -> Result<Report> {
    lock_with_hook(root, password, opts, &|_| {})
}

/// `after_write` runs once the vault has been written and before it is verified. It exists
/// so tests can prove that a bad vault stops the lock; the real program passes a no-op.
fn lock_with_hook(
    root: &Path,
    password: &str,
    opts: &LockOptions,
    after_write: &dyn Fn(&Path),
) -> Result<Report> {
    let (scan, mut notes) = preflight_lock(root)?;
    let vault = root.join(VAULT_NAME);
    let partial = root.join(PARTIAL_NAME);
    let trash = root.join(TRASH_NAME);

    // 1. write and verify. Nothing of the original is touched yet.
    let built = create_vault(&partial, &scan, password, opts.kdf, opts.show_progress).and_then(|_| {
        after_write(&partial);
        verify_vault(&partial, password, &scan, opts.show_progress)
    });
    if let Err(e) = built {
        let _ = fs::remove_file(&partial);
        return Err(e);
    }

    // 2 + 3. move the originals aside, then commit the vault.
    let top: Vec<OsString> = scan
        .items
        .iter()
        .filter(|i| !i.rel.contains('/'))
        .map(|i| OsString::from(&i.rel))
        .collect();
    let staged = (|| -> Result<()> {
        fs::create_dir(&trash).context("cannot create the staging folder")?;
        move_entries(root, &trash, &top).context(
            "Some files are in use by another program. Close every program that uses this \
             folder (including Explorer preview panes) and try again. Nothing was changed",
        )?;
        if let Err(e) = fs::rename(&partial, &vault) {
            let _ = move_entries(&trash, root, &top);
            return Err(anyhow::Error::new(e).context("cannot finish the vault"));
        }
        Ok(())
    })();
    if let Err(e) = staged {
        let _ = fs::remove_file(&partial);
        let _ = fs::remove_dir(&trash); // only succeeds if empty, which is what we want
        return Err(e);
    }

    // 4. the vault is committed; remove the plaintext originals.
    if let Err(e) = remove_tree(&trash, opts.wipe) {
        notes.push(format!(
            "WARNING: the vault is complete, but some original files could not be deleted ({e}). \
             They remain in {}. Close the programs using them and delete that folder, or just \
             lock/unlock again.",
            show(&trash)
        ));
    }
    Ok(Report {
        files: scan.files,
        dirs: scan.dirs,
        bytes: scan.bytes,
        notes,
    })
}

pub fn unlock_folder(root: &Path, password: &str, show_progress: bool) -> Result<Report> {
    let mut notes = recover(root, false)?;
    let vault = root.join(VAULT_NAME);
    if !exists(&vault) {
        bail!("This folder is not locked (there is no {VAULT_NAME} in it).");
    }
    let others: Vec<OsString> = list_top(root)?
        .into_iter()
        .filter(|n| !n.to_string_lossy().eq_ignore_ascii_case(VAULT_NAME))
        .collect();
    if !others.is_empty() {
        let shown: Vec<String> = others
            .iter()
            .take(8)
            .map(|n| n.to_string_lossy().into_owned())
            .collect();
        bail!(
            "Besides the vault, this folder also contains: {}{}. Rusterfold will not mix \
             unpacked files with existing ones. Move those items out of the folder, then \
             unlock again",
            shown.join(", "),
            if others.len() > 8 { ", ..." } else { "" }
        );
    }

    let stage = root.join(STAGE_NAME);
    fs::create_dir(&stage).context("cannot create the staging folder")?;
    let stats = match extract_vault(&vault, password, &stage, show_progress) {
        Ok(s) => s,
        Err(e) => {
            let _ = remove_tree(&stage, false);
            return Err(e);
        }
    };

    let names = list_top(&stage)?;
    move_entries(&stage, root, &names).context(
        "cannot move the unpacked files into place (the vault is untouched; try again)",
    )?;
    fs::remove_file(&vault).with_context(|| {
        format!(
            "your files are unpacked, but the old vault could not be deleted: {}",
            show(&vault)
        )
    })?;
    let _ = fs::remove_dir(&stage);
    if exists(&stage) {
        notes.push(format!("Could not remove the empty folder {}.", show(&stage)));
    }
    Ok(Report {
        files: stats.files,
        dirs: stats.dirs,
        bytes: stats.bytes,
        notes,
    })
}

/// Basic password rules. A long passphrase (four or more random words) is the best choice.
pub fn check_password(pw: &str) -> Result<()> {
    let n = pw.chars().count();
    if n < 12 {
        bail!("Too short: use at least 12 characters. A passphrase of 4+ random words works well.");
    }
    let distinct: HashSet<char> = pw.chars().collect();
    if distinct.len() < 6 {
        bail!("Too repetitive: use more different characters.");
    }
    const COMMON: [&str; 10] = [
        "password1234",
        "passwordpassword",
        "123456789012",
        "1234567890123",
        "qwertyuiop12",
        "qwertyuiopas",
        "iloveyou1234",
        "letmein123456",
        "administrator",
        "abcdefghijkl",
    ];
    let lower = pw.to_lowercase();
    if COMMON.iter().any(|c| lower == *c) {
        bail!("That is a very common password. Choose something only you would think of.");
    }
    Ok(())
}

/// Human-readable size.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} bytes")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use crate::vault::{VaultError, CHUNK};

    const PW: &str = "correct horse battery staple";

    fn opts() -> LockOptions {
        LockOptions {
            kdf: KdfParams {
                m_kib: 64,
                t: 1,
                p: 1,
            },
            wipe: false,
            show_progress: false,
        }
    }

    fn fill(dir: &Path) {
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::create_dir_all(dir.join("empty")).unwrap();
        fs::write(dir.join("a/b/c.txt"), b"hello").unwrap();
        fs::write(dir.join("top.bin"), vec![42u8; CHUNK + 1]).unwrap();
        fs::write(dir.join("zero"), b"").unwrap();
    }

    fn snapshot(dir: &Path) -> Vec<(String, Option<Vec<u8>>)> {
        fsutil::scan(dir)
            .unwrap()
            .items
            .into_iter()
            .map(|i| {
                let data = match i.kind {
                    fsutil::Kind::File(_) => Some(fs::read(&i.abs).unwrap()),
                    fsutil::Kind::Dir => None,
                };
                (i.rel, data)
            })
            .collect()
    }

    fn names(dir: &Path) -> Vec<String> {
        list_top(dir)
            .unwrap()
            .into_iter()
            .map(|n| n.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn lock_then_unlock_restores_everything() {
        let t = TempDir::new();
        let root = t.path().join("folder");
        fs::create_dir(&root).unwrap();
        fill(&root);
        let before = snapshot(&root);

        let rep = lock_folder(&root, PW, &opts()).unwrap();
        assert_eq!((rep.files, rep.dirs), (3, 3));
        assert_eq!(names(&root), [VAULT_NAME], "only the vault may remain");
        assert!(is_locked(&root));

        let rep = unlock_folder(&root, PW, false).unwrap();
        assert_eq!((rep.files, rep.dirs), (3, 3));
        assert!(!is_locked(&root));
        assert_eq!(snapshot(&root), before);
        assert_eq!(names(&root), ["a", "empty", "top.bin", "zero"]);
    }

    #[test]
    fn locked_folder_can_be_moved_and_renamed() {
        let t = TempDir::new();
        let root = t.path().join("one");
        fs::create_dir(&root).unwrap();
        fill(&root);
        lock_folder(&root, PW, &opts()).unwrap();
        let moved = t.path().join("renamed elsewhere");
        fs::rename(&root, &moved).unwrap();
        unlock_folder(&moved, PW, false).unwrap();
        assert_eq!(fs::read(moved.join("a/b/c.txt")).unwrap(), b"hello");
    }

    #[test]
    fn wrong_password_changes_nothing() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        lock_folder(&root, PW, &opts()).unwrap();
        let vault_before = fs::read(root.join(VAULT_NAME)).unwrap();

        let err = unlock_folder(&root, "not the password at all", false).unwrap_err();
        assert_eq!(err.downcast_ref::<VaultError>(), Some(&VaultError::WrongPassword));
        assert_eq!(names(&root), [VAULT_NAME], "no staging leftovers");
        assert_eq!(fs::read(root.join(VAULT_NAME)).unwrap(), vault_before);
        unlock_folder(&root, PW, false).unwrap(); // and the right one still works
    }

    #[test]
    fn damaged_vault_is_refused_and_kept() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        lock_folder(&root, PW, &opts()).unwrap();
        let vp = root.join(VAULT_NAME);
        let mut b = fs::read(&vp).unwrap();
        let mid = b.len() - 40;
        b[mid] ^= 0xff;
        fs::write(&vp, &b).unwrap();
        let err = unlock_folder(&root, PW, false).unwrap_err();
        assert_eq!(err.downcast_ref::<VaultError>(), Some(&VaultError::Corrupt));
        assert_eq!(names(&root), [VAULT_NAME]);
    }

    #[test]
    fn refuses_to_lock_twice_or_lock_empty_folders() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        assert!(lock_folder(&root, PW, &opts()).is_err(), "empty");
        fill(&root);
        lock_folder(&root, PW, &opts()).unwrap();
        assert!(lock_folder(&root, PW, &opts()).is_err(), "already locked");
    }

    #[test]
    fn unlock_refuses_to_mix_with_existing_files() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        lock_folder(&root, PW, &opts()).unwrap();
        fs::write(root.join("stranger.txt"), b"x").unwrap();
        let err = unlock_folder(&root, PW, false).unwrap_err().to_string();
        assert!(err.contains("stranger.txt"), "{err}");
        assert!(is_locked(&root));
        assert_eq!(fs::read(root.join("stranger.txt")).unwrap(), b"x");
    }

    #[test]
    fn unlock_of_an_unlocked_folder_is_a_clear_error() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        let err = unlock_folder(&root, PW, false).unwrap_err().to_string();
        assert!(err.contains("not locked"), "{err}");
        assert_eq!(snapshot(&root).len(), 6);
    }

    #[cfg(unix)]
    #[test]
    fn folders_with_symlinks_are_refused_untouched() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        std::os::unix::fs::symlink("/etc/hostname", root.join("sneaky")).unwrap();
        assert!(lock_folder(&root, PW, &opts()).is_err());
        assert_eq!(names(&root), ["a", "empty", "sneaky", "top.bin", "zero"]);
    }

    #[test]
    fn wipe_option_still_round_trips() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        let before = snapshot(&root);
        let o = LockOptions { wipe: true, ..opts() };
        lock_folder(&root, PW, &o).unwrap();
        assert_eq!(names(&root), [VAULT_NAME]);
        unlock_folder(&root, PW, false).unwrap();
        assert_eq!(snapshot(&root), before);
    }

    #[test]
    fn read_only_files_are_locked_and_removed() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        let f = root.join("a/b/c.txt");
        let mut p = fs::metadata(&f).unwrap().permissions();
        p.set_readonly(true);
        fs::set_permissions(&f, p).unwrap();
        lock_folder(&root, PW, &opts()).unwrap();
        assert_eq!(names(&root), [VAULT_NAME]);
    }

    // ---- crash recovery: simulate the folder as it would look after a crash

    #[test]
    fn recovery_after_crash_before_commit_restores_originals() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        let before = snapshot(&root);
        // state: originals moved to trash, partial vault present, no final vault
        let trash = root.join(TRASH_NAME);
        fs::create_dir(&trash).unwrap();
        let top = list_top(&root)
            .unwrap()
            .into_iter()
            .filter(|n| n != TRASH_NAME)
            .collect::<Vec<_>>();
        move_entries(&root, &trash, &top).unwrap();
        fs::write(root.join(PARTIAL_NAME), b"half a vault").unwrap();

        let notes = recover(&root, false).unwrap();
        assert!(!notes.is_empty());
        assert_eq!(snapshot(&root), before);
        assert_eq!(names(&root), ["a", "empty", "top.bin", "zero"]);
        // and locking works normally afterwards
        lock_folder(&root, PW, &opts()).unwrap();
    }

    #[test]
    fn recovery_after_crash_after_commit_removes_redundant_copies() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        lock_folder(&root, PW, &opts()).unwrap();
        // pretend the final delete never happened
        let trash = root.join(TRASH_NAME);
        fs::create_dir_all(trash.join("a")).unwrap();
        fs::write(trash.join("a/leftover"), b"x").unwrap();
        fs::write(root.join(PARTIAL_NAME), b"junk").unwrap();
        fs::create_dir(root.join(STAGE_NAME)).unwrap();
        unlock_folder(&root, PW, false).unwrap();
        assert_eq!(names(&root), ["a", "empty", "top.bin", "zero"]);
    }

    #[test]
    fn stale_partial_vault_is_cleaned_up() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        fs::write(root.join(PARTIAL_NAME), b"stale").unwrap();
        lock_folder(&root, PW, &opts()).unwrap();
        assert_eq!(names(&root), [VAULT_NAME]);
    }

    #[test]
    fn unpacked_files_without_a_vault_are_never_deleted() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join(STAGE_NAME)).unwrap();
        fs::write(root.join(STAGE_NAME).join("precious.txt"), b"data").unwrap();
        assert!(recover(&root, false).is_err());
        assert!(root.join(STAGE_NAME).join("precious.txt").exists());
    }

    #[test]
    fn failed_lock_leaves_originals_alone() {
        // A file that disappears between scanning and packing makes packing fail; the folder
        // must be exactly as before, with no leftovers.
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        let (scan, _) = preflight_lock(&root).unwrap();
        fs::remove_file(root.join("top.bin")).unwrap();
        let partial = root.join(PARTIAL_NAME);
        let res = create_vault(&partial, &scan, PW, opts().kdf, false);
        assert!(res.is_err());
        let _ = fs::remove_file(&partial);
        assert_eq!(names(&root), ["a", "empty", "zero"]);
    }

    #[test]
    fn a_bad_vault_stops_the_lock_and_originals_survive() {
        let t = TempDir::new();
        let root = t.path().join("f");
        fs::create_dir(&root).unwrap();
        fill(&root);
        let before = snapshot(&root);

        // 1. the vault gets damaged after writing (disk error, antivirus, ...)
        let flip = |p: &Path| {
            let mut b = fs::read(p).unwrap();
            let i = b.len() - 40;
            b[i] ^= 0x55;
            fs::write(p, b).unwrap();
        };
        let err = lock_with_hook(&root, PW, &opts(), &flip).unwrap_err();
        assert!(format!("{err:#}").contains("verification failed"), "{err:#}");
        assert_eq!(snapshot(&root), before, "originals must be untouched");
        assert_eq!(names(&root), ["a", "empty", "top.bin", "zero"], "no leftovers");

        // 2. an original changes while it is being locked
        let r2 = root.clone();
        let edit = move |_: &Path| fs::write(r2.join("a/b/c.txt"), b"HELLO").unwrap();
        let err = lock_with_hook(&root, PW, &opts(), &edit).unwrap_err();
        assert!(format!("{err:#}").contains("verification failed"), "{err:#}");
        assert_eq!(fs::read(root.join("a/b/c.txt")).unwrap(), b"HELLO");
        assert_eq!(names(&root), ["a", "empty", "top.bin", "zero"], "no leftovers");

        // 3. staging area already occupied: refuse cleanly, nothing lost
        let r3 = root.clone();
        let squat = move |_: &Path| fs::write(r3.join(TRASH_NAME), b"squatter").unwrap();
        assert!(lock_with_hook(&root, PW, &opts(), &squat).is_err());
        assert!(root.join("top.bin").exists() && root.join("a").exists());
        assert!(!root.join(PARTIAL_NAME).exists());
    }

    #[test]
    fn password_rules() {
        assert!(check_password("short").is_err());
        assert!(check_password("aaaaaaaaaaaaaaaa").is_err());
        assert!(check_password("PasswordPassword").is_err());
        assert!(check_password("correct horse battery staple").is_ok());
        assert!(check_password("Tr0ub4dor&3xyz!").is_ok());
        assert!(check_password("日本語のパスフレーズです長い").is_ok());
    }

    #[test]
    fn sizes_are_readable() {
        assert_eq!(human_bytes(0), "0 bytes");
        assert_eq!(human_bytes(1023), "1023 bytes");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024 * 1024), "5.0 GiB");
    }
}
