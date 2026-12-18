//! Rusterfold core library.
//!
//! * [`vault`]   - file format, key derivation, streaming encryption, archive I/O
//! * [`fsutil`]  - name safety rules, folder scanning, safe moving and removal
//! * [`ops`]     - the lock / unlock procedures (crash-safe, verify-before-delete)
//! * [`install`] - Windows right-click menu registration (per user, no admin)
//! * [`progress`]- tiny percentage indicator
//!
//! Everything except [`install`] is platform independent, so the security-critical
//! logic is tested on every platform.

pub mod fsutil;
pub mod install;
pub mod ops;
pub mod progress;
pub mod vault;

#[cfg(test)]
pub(crate) mod testutil {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A scratch directory that is removed when dropped.
    pub struct TempDir(PathBuf);

    impl TempDir {
        pub fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "rusterfold-test-{}-{}-{}",
                std::process::id(),
                n,
                nanos
            ));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(std::fs::canonicalize(dir).unwrap())
        }
        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = crate::fsutil::remove_tree(&self.0, false);
        }
    }
}
