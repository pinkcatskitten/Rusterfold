//! File-system helpers: name safety rules, folder scanning, safe moving and removal.
//!
//! Design rule: Rusterfold refuses anything it cannot reproduce exactly. A folder with
//! symlinks/junctions, special files, or names that Windows cannot extract again is
//! rejected *before* anything is changed, so a vault can never silently lose data.

use anyhow::{anyhow, bail, Context, Result};
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Component, Path, PathBuf},
    time::UNIX_EPOCH,
};

/// The finished, verified, encrypted vault. Its presence means "this folder is locked".
pub const VAULT_NAME: &str = "Rusterfold.vault";
/// The vault while it is being written. Never authoritative.
pub const PARTIAL_NAME: &str = "Rusterfold.vault.partial";
/// Where the original files wait (renamed, not copied) between "vault verified" and "vault committed".
pub const TRASH_NAME: &str = ".rusterfold-trash";
/// Where unlock unpacks into before moving files to their final place.
pub const STAGE_NAME: &str = ".rusterfold-unlock";

/// True for the four names Rusterfold itself uses at the top level of a locked folder.
pub fn is_reserved_top_name(name: &str) -> bool {
    [VAULT_NAME, PARTIAL_NAME, TRASH_NAME, STAGE_NAME]
        .iter()
        .any(|r| r.eq_ignore_ascii_case(name))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File(u64),
}

/// One file or directory found inside the folder being locked.
#[derive(Clone, Debug)]
pub struct Item {
    /// Path relative to the folder, always with `/` separators.
    pub rel: String,
    pub abs: PathBuf,
    pub kind: Kind,
    /// Seconds since the Unix epoch (0 if unknown).
    pub mtime: u64,
}

#[derive(Debug, Default)]
pub struct Scan {
    /// Sorted so that a directory always comes before its contents.
    pub items: Vec<Item>,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
}

/// Shows a path without the `\\?\` prefix Windows adds to canonical paths.
pub fn show(p: &Path) -> String {
    let s = p.display().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => rest.to_owned(),
        _ => s,
    }
}

const DEVICE_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Rules every single file or folder name must satisfy. They are the Windows rules, applied
/// everywhere: the point is that a vault can always be unpacked again on Windows, and that a
/// malicious archive can never smuggle in `..`, drive letters, alternate data streams
/// (`name:stream`) or device names.
pub fn check_name(name: &str) -> std::result::Result<(), &'static str> {
    if name.is_empty() {
        return Err("empty name");
    }
    if name == "." || name == ".." {
        return Err("relative path component");
    }
    if name.encode_utf16().count() > 255 {
        return Err("name is too long");
    }
    if name
        .chars()
        .any(|c| (c as u32) < 0x20 || "<>:\"/\\|?*".contains(c))
    {
        return Err("contains a character that Windows does not allow in names");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err("ends with a dot or a space");
    }
    let stem = name.split('.').next().unwrap_or("").trim_end();
    if DEVICE_NAMES.iter().any(|d| d.eq_ignore_ascii_case(stem)) {
        return Err("is a reserved Windows device name");
    }
    Ok(())
}

/// Splits an archive path into validated components. Rejects absolute paths, drive prefixes,
/// `.` and `..`, and any component that fails [`check_name`].
pub fn rel_components(path: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| anyhow!("path {:?} is not valid Unicode", path))?;
                check_name(s).map_err(|why| anyhow!("unsafe name {:?}: {}", s, why))?;
                out.push(s.to_owned());
            }
            _ => bail!("unsafe path {:?} (absolute, or contains . or ..)", path),
        }
    }
    if out.is_empty() {
        bail!("empty path in archive");
    }
    Ok(out)
}

fn mtime_of(md: &fs::Metadata) -> u64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Walks `root` and lists everything inside it. Fails (changing nothing) on anything that
/// cannot be packed faithfully: symlinks, junctions, special files, unsafe names.
pub fn scan(root: &Path) -> Result<Scan> {
    let mut out = Scan::default();
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let rd = fs::read_dir(&dir).with_context(|| format!("cannot read {}", show(&dir)))?;
        for entry in rd {
            let entry = entry.with_context(|| format!("cannot read {}", show(&dir)))?;
            let abs = entry.path();
            let name_os = entry.file_name();
            let name = name_os
                .to_str()
                .ok_or_else(|| anyhow!("{} has a name that is not valid Unicode", show(&abs)))?;
            check_name(name).map_err(|why| anyhow!("{}: {}", show(&abs), why))?;
            if prefix.is_empty() && is_reserved_top_name(name) {
                bail!(
                    "{} uses a name that Rusterfold reserves for itself; rename it first",
                    show(&abs)
                );
            }
            let rel = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let md = fs::symlink_metadata(&abs)
                .with_context(|| format!("cannot read {}", show(&abs)))?;
            let ft = md.file_type();
            if ft.is_symlink() {
                bail!(
                    "{} is a link (symlink or junction). Links cannot be locked safely; \
                     remove it or replace it with a real folder/file first",
                    show(&abs)
                );
            } else if ft.is_dir() {
                out.dirs += 1;
                out.items.push(Item {
                    rel: rel.clone(),
                    abs: abs.clone(),
                    kind: Kind::Dir,
                    mtime: mtime_of(&md),
                });
                stack.push((abs, rel));
            } else if ft.is_file() {
                out.files += 1;
                out.bytes = out
                    .bytes
                    .checked_add(md.len())
                    .ok_or_else(|| anyhow!("folder is too large"))?;
                out.items.push(Item {
                    rel,
                    abs,
                    kind: Kind::File(md.len()),
                    mtime: mtime_of(&md),
                });
            } else {
                bail!("{} is a special file and cannot be locked", show(&abs));
            }
        }
    }
    out.items.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

/// Names (not paths) of everything directly inside `dir`.
pub fn list_top(dir: &Path) -> Result<Vec<OsString>> {
    let mut v = Vec::new();
    for e in fs::read_dir(dir).with_context(|| format!("cannot read {}", show(dir)))? {
        v.push(e?.file_name());
    }
    v.sort();
    Ok(v)
}

/// Moves `names` from `from` to `to` (same volume, so each move is a single rename).
/// Never overwrites. If anything fails, everything already moved is moved back.
pub fn move_entries(from: &Path, to: &Path, names: &[OsString]) -> Result<()> {
    let mut moved: Vec<&OsString> = Vec::new();
    for n in names {
        let src = from.join(n);
        let dst = to.join(n);
        let fail = if fs::symlink_metadata(&dst).is_ok() {
            Some(anyhow!("{} already exists", show(&dst)))
        } else if let Err(e) = fs::rename(&src, &dst) {
            Some(anyhow::Error::new(e).context(format!("cannot move {}", show(&src))))
        } else {
            None
        };
        if let Some(err) = fail {
            for done in moved.iter().rev() {
                let _ = fs::rename(to.join(done), from.join(done));
            }
            return Err(err);
        }
        moved.push(n);
    }
    Ok(())
}

/// Removes a file or a whole directory tree without following links. Clears the read-only
/// attribute when needed (Windows refuses to delete read-only files otherwise). With
/// `wipe`, regular files are first overwritten with zeros: best effort only - it cannot
/// reach copies kept by SSD wear-levelling, shadow copies, or cloud sync.
pub fn remove_tree(path: &Path, wipe: bool) -> io::Result<()> {
    let md = fs::symlink_metadata(path)?;
    let ft = md.file_type();
    if ft.is_symlink() {
        // Remove the link itself, never what it points to.
        remove_with_retry(path, false).or_else(|_| remove_with_retry(path, true))
    } else if ft.is_dir() {
        for entry in fs::read_dir(path)? {
            remove_tree(&entry?.path(), wipe)?;
        }
        remove_with_retry(path, true)
    } else {
        if wipe && ft.is_file() {
            let _ = wipe_file(path, md.len());
        }
        remove_with_retry(path, false)
    }
}

#[allow(clippy::permissions_set_readonly_false)]
fn remove_with_retry(path: &Path, is_dir: bool) -> io::Result<()> {
    let attempt = |p: &Path| {
        if is_dir {
            fs::remove_dir(p)
        } else {
            fs::remove_file(p)
        }
    };
    match attempt(path) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            if let Ok(md) = fs::symlink_metadata(path) {
                let mut perm = md.permissions();
                perm.set_readonly(false);
                let _ = fs::set_permissions(path, perm);
            }
            attempt(path)
        }
        other => other,
    }
}

#[allow(clippy::permissions_set_readonly_false)]
fn wipe_file(path: &Path, len: u64) -> io::Result<()> {
    let md = fs::metadata(path)?;
    let mut perm = md.permissions();
    if perm.readonly() {
        perm.set_readonly(false);
        fs::set_permissions(path, perm)?;
    }
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    let zeros = vec![0u8; 1 << 20];
    let mut left = len;
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        f.write_all(&zeros[..n])?;
        left -= n as u64;
    }
    f.sync_all()
}

/// Refuses folders that must never be packed: a whole drive, Windows itself, Program
/// Files, ProgramData, the user profile, AppData, and any folder that contains the
/// running program. `root` must already be canonical.
pub fn check_lockable(root: &Path) -> Result<()> {
    if root.parent().is_none() {
        bail!("a whole drive cannot be locked - choose a folder");
    }
    let mut protected: Vec<PathBuf> = Vec::new();
    for var in [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "PUBLIC",
    ] {
        if let Some(v) = env::var_os(var) {
            if let Ok(c) = fs::canonicalize(v) {
                protected.push(c);
            }
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Ok(c) = fs::canonicalize(exe) {
            protected.push(c);
        }
    }
    // `starts_with` is true when the protected path *is* `root` or lives *inside* it.
    if protected.iter().any(|p| p.starts_with(root)) {
        bail!(
            "{} is (or contains) a system, program or user-profile folder. \
             Choose a normal data folder instead",
            show(root)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn names_are_checked_like_windows_would() {
        for ok in ["a.txt", "Report 2024 (final).docx", "日本語", ".hidden", "a b"] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", ".", "..", "a:b", "a:stream", "con", "CON.txt", "nul", "Com1", "lpt9.log", "a.",
            "a ", "a|b", "a?b", "a*b", "a<b", "a\"b", "a/b", "a\\b", "tab\there",
        ] {
            assert!(check_name(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(check_name(&"x".repeat(256)).is_err());
        assert!(check_name(&"x".repeat(255)).is_ok());
    }

    #[test]
    fn archive_paths_must_be_plain_relative_paths() {
        assert_eq!(
            rel_components(Path::new("a/b/c.txt")).unwrap(),
            vec!["a", "b", "c.txt"]
        );
        assert_eq!(rel_components(Path::new("a/b/")).unwrap(), vec!["a", "b"]);
        for bad in ["../x", "a/../x", "/etc/passwd", "./x", "", "a/./b/../../.."] {
            assert!(rel_components(Path::new(bad)).is_err(), "{bad:?}");
        }
        #[cfg(windows)]
        for bad in [r"C:\Windows\x", r"\\server\share\x", "C:x", r"a\..\x"] {
            assert!(rel_components(Path::new(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn scan_lists_everything_parents_first() {
        let t = TempDir::new();
        fs::create_dir_all(t.path().join("d/e")).unwrap();
        fs::write(t.path().join("d/e/f.txt"), b"12345").unwrap();
        fs::write(t.path().join("top.txt"), b"").unwrap();
        fs::create_dir(t.path().join("empty")).unwrap();
        let s = scan(t.path()).unwrap();
        let rels: Vec<_> = s.items.iter().map(|i| i.rel.as_str()).collect();
        assert_eq!(rels, ["d", "d/e", "d/e/f.txt", "empty", "top.txt"]);
        assert_eq!((s.files, s.dirs, s.bytes), (2, 3, 5));
    }

    #[cfg(unix)]
    #[test]
    fn scan_rejects_symlinks() {
        let t = TempDir::new();
        fs::write(t.path().join("real.txt"), b"x").unwrap();
        std::os::unix::fs::symlink("/etc", t.path().join("link")).unwrap();
        let err = scan(t.path()).unwrap_err().to_string();
        assert!(err.contains("link"), "{err}");
    }

    #[test]
    fn scan_rejects_reserved_top_level_names() {
        let t = TempDir::new();
        fs::write(t.path().join(".rusterfold-trash"), b"x").unwrap();
        assert!(scan(t.path()).is_err());
    }

    #[test]
    fn move_entries_rolls_back_on_failure() {
        let t = TempDir::new();
        let (a, b) = (t.path().join("a"), t.path().join("b"));
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        fs::write(a.join("one"), b"1").unwrap();
        fs::write(a.join("two"), b"2").unwrap();
        fs::write(b.join("two"), b"clash").unwrap(); // second move must fail
        let names = vec![OsString::from("one"), OsString::from("two")];
        assert!(move_entries(&a, &b, &names).is_err());
        assert!(a.join("one").exists(), "first move must be rolled back");
        assert!(!b.join("one").exists());
        assert_eq!(fs::read(b.join("two")).unwrap(), b"clash");
    }

    #[test]
    fn remove_tree_handles_readonly_and_wipe() {
        let t = TempDir::new();
        let d = t.path().join("d");
        fs::create_dir_all(d.join("sub")).unwrap();
        let f = d.join("sub/ro.txt");
        fs::write(&f, b"secret").unwrap();
        let mut p = fs::metadata(&f).unwrap().permissions();
        p.set_readonly(true);
        fs::set_permissions(&f, p).unwrap();
        remove_tree(&d, true).unwrap();
        assert!(!d.exists());
    }

    #[cfg(unix)]
    #[test]
    fn remove_tree_never_follows_links() {
        let t = TempDir::new();
        let precious = t.path().join("precious");
        fs::create_dir(&precious).unwrap();
        fs::write(precious.join("keep.txt"), b"keep me").unwrap();
        let victim = t.path().join("victim");
        fs::create_dir(&victim).unwrap();
        std::os::unix::fs::symlink(&precious, victim.join("link")).unwrap();
        remove_tree(&victim, true).unwrap();
        assert!(!victim.exists());
        assert_eq!(fs::read(precious.join("keep.txt")).unwrap(), b"keep me");
    }

    #[test]
    fn drives_and_profile_folders_are_not_lockable() {
        assert!(check_lockable(Path::new(if cfg!(windows) { r"C:\" } else { "/" })).is_err());
        let t = TempDir::new();
        assert!(check_lockable(t.path()).is_ok());
    }
}
