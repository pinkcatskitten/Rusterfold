//! Vault file format, key derivation, streaming encryption and archive handling.
//!
//! ```text
//! offset  size  field
//!      0     8  magic "RFOLDVLT"
//!      8     1  format version (1)
//!      9     1  KDF id (1 = Argon2id v1.3)
//!     10     4  Argon2 memory cost in KiB   (little endian)
//!     14     4  Argon2 iterations
//!     18     4  Argon2 parallelism
//!     22    32  random salt
//!     54    19  random STREAM nonce prefix
//!     73     4  chunk size in bytes (must equal CHUNK)
//!     77     -  ciphertext: chunks of CHUNK+16 bytes, the last one shorter
//! ```
//!
//! * Key: Argon2id(password, salt) -> 32 bytes -> XChaCha20-Poly1305.
//! * Body: the folder as a `tar` stream, encrypted with the STREAM construction (BE32): every
//!   chunk is authenticated, chunk order is bound into the nonce, and the *final* chunk is
//!   flagged, so truncation, reordering and cut-and-paste are all detected.
//! * The whole 77-byte header is passed as associated data with every chunk, so changing any
//!   header byte (salt, cost parameters, nonce, version ...) makes decryption fail.
//! * No password, password hash or key is ever written anywhere. A wrong password is
//!   recognised because the first chunk fails to authenticate.
//! * Nothing in the header is secret. The salt lives *inside* the vault, so moving, copying
//!   or renaming the folder - even to another PC - needs nothing else.

use crate::fsutil::{is_reserved_top_name, rel_components, show, Item, Kind, Scan};
use crate::progress::Progress;
use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{
        generic_array::GenericArray,
        stream::{DecryptorBE32, EncryptorBE32},
        Payload,
    },
    Key, KeyInit, XChaCha20Poly1305,
};
use rand_core::{OsRng, RngCore};
use std::{
    collections::HashMap,
    fmt,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};
use tar::EntryType;
use zeroize::Zeroizing;

pub const MAGIC: [u8; 8] = *b"RFOLDVLT";
pub const VERSION: u8 = 1;
const KDF_ARGON2ID: u8 = 1;
/// Plaintext bytes per encrypted chunk.
pub const CHUNK: usize = 256 * 1024;
const TAG: usize = 16;
pub const HEADER_LEN: usize = 8 + 1 + 1 + 4 + 4 + 4 + 32 + 19 + 4;

/// What went wrong when a vault could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    /// The very first chunk failed to authenticate.
    WrongPassword,
    /// A later chunk failed, the file is cut short, or it was modified.
    Corrupt,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::WrongPassword => {
                write!(f, "Wrong password (or the vault file is damaged).")
            }
            VaultError::Corrupt => write!(
                f,
                "The vault is damaged, incomplete or has been modified. It cannot be trusted."
            ),
        }
    }
}

impl std::error::Error for VaultError {}

// ---------------------------------------------------------------- header & key derivation

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// 256 MiB, 3 passes, 4 lanes: about a second on a modern PC, and expensive to guess at.
    pub const DEFAULT: KdfParams = KdfParams {
        m_kib: 256 * 1024,
        t: 3,
        p: 4,
    };

    /// Upper bounds protect against a damaged or hostile header asking for absurd memory.
    /// (No lower bound is needed: a header edited to weaker settings simply fails to
    /// authenticate.)
    pub fn validate(&self) -> Result<()> {
        if !(1..=16).contains(&self.p) || !(1..=16).contains(&self.t) {
            bail!("unsupported key-derivation settings in the vault header");
        }
        if self.m_kib < 8 * self.p || self.m_kib > 1024 * 1024 {
            bail!("unsupported key-derivation memory setting in the vault header");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub kdf: KdfParams,
    pub salt: [u8; 32],
    pub nonce: [u8; 19],
}

impl Header {
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..8].copy_from_slice(&MAGIC);
        b[8] = VERSION;
        b[9] = KDF_ARGON2ID;
        b[10..14].copy_from_slice(&self.kdf.m_kib.to_le_bytes());
        b[14..18].copy_from_slice(&self.kdf.t.to_le_bytes());
        b[18..22].copy_from_slice(&self.kdf.p.to_le_bytes());
        b[22..54].copy_from_slice(&self.salt);
        b[54..73].copy_from_slice(&self.nonce);
        b[73..77].copy_from_slice(&(CHUNK as u32).to_le_bytes());
        b
    }

    pub fn parse(b: &[u8; HEADER_LEN]) -> Result<Header> {
        if b[0..8] != MAGIC {
            bail!("this is not a Rusterfold vault (or it was made by a different version)");
        }
        if b[8] != VERSION || b[9] != KDF_ARGON2ID {
            bail!("unsupported vault version {}", b[8]);
        }
        let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"));
        let kdf = KdfParams {
            m_kib: u32_at(10),
            t: u32_at(14),
            p: u32_at(18),
        };
        kdf.validate()?;
        if u32_at(73) as usize != CHUNK {
            bail!("unsupported chunk size in the vault header");
        }
        Ok(Header {
            kdf,
            salt: b[22..54].try_into().expect("32 bytes"),
            nonce: b[54..73].try_into().expect("19 bytes"),
        })
    }
}

pub fn derive_key(password: &str, salt: &[u8; 32], kdf: &KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32))
        .map_err(|e| anyhow!("bad key-derivation settings: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| anyhow!("key derivation failed: {e}"))?;
    Ok(key)
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(Key::from_slice(&key[..]))
}

// ---------------------------------------------------------------- streaming encryption

/// Encrypts everything written to it. Call [`EncryptWriter::finish`] to seal the last chunk;
/// a vault that was never finished cannot be decrypted (by design).
pub struct EncryptWriter<W: Write> {
    inner: W,
    enc: Option<EncryptorBE32<XChaCha20Poly1305>>,
    aad: Vec<u8>,
    buf: Vec<u8>,
}

impl<W: Write> EncryptWriter<W> {
    pub fn new(inner: W, key: &[u8; 32], nonce: &[u8; 19], aad: Vec<u8>) -> Self {
        Self {
            inner,
            enc: Some(EncryptorBE32::from_aead(
                cipher(key),
                GenericArray::from_slice(nonce),
            )),
            aad,
            buf: Vec::with_capacity(CHUNK * 2),
        }
    }

    /// A chunk is only sealed as "not last" when more data has arrived after it, so the final
    /// chunk is always non-empty (unless the whole stream is empty).
    fn seal_full_chunks(&mut self) -> io::Result<()> {
        while self.buf.len() > CHUNK {
            let enc = self.enc.as_mut().expect("encryptor present until finish");
            let ct = enc
                .encrypt_next(Payload {
                    msg: &self.buf[..CHUNK],
                    aad: &self.aad,
                })
                .map_err(|_| io::Error::other("encryption failed"))?;
            self.inner.write_all(&ct)?;
            self.buf.drain(..CHUNK);
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        let enc = self.enc.take().expect("encryptor present until finish");
        let ct = enc
            .encrypt_last(Payload {
                msg: &self.buf,
                aad: &self.aad,
            })
            .map_err(|_| io::Error::other("encryption failed"))?;
        self.inner.write_all(&ct)?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        self.seal_full_chunks()?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads exactly `buf.len()` bytes unless the stream ends first; returns how many were read.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Decrypts a vault body as a plain `Read` stream. Every byte handed out has been
/// authenticated. Call [`DecryptReader::finish`] after the last use: it forces the *final*
/// chunk to be read and checked, which is what proves the vault was not truncated.
pub struct DecryptReader<R: Read> {
    inner: BufReader<R>,
    dec: Option<DecryptorBE32<XChaCha20Poly1305>>,
    aad: Vec<u8>,
    ct: Vec<u8>,
    plain: Vec<u8>,
    pos: usize,
    chunk_index: u64,
    done: bool,
    failure: Option<VaultError>,
    progress: Progress,
}

impl<R: Read> DecryptReader<R> {
    fn new(inner: R, key: &[u8; 32], nonce: &[u8; 19], aad: Vec<u8>, progress: Progress) -> Self {
        Self {
            inner: BufReader::with_capacity(CHUNK + TAG, inner),
            dec: Some(DecryptorBE32::from_aead(
                cipher(key),
                GenericArray::from_slice(nonce),
            )),
            aad,
            ct: vec![0u8; CHUNK + TAG],
            plain: Vec::new(),
            pos: 0,
            chunk_index: 0,
            done: false,
            failure: None,
            progress,
        }
    }

    fn fail(&mut self, e: VaultError) -> io::Error {
        self.failure = Some(e);
        io::Error::new(io::ErrorKind::InvalidData, e)
    }

    fn next_chunk(&mut self) -> io::Result<()> {
        let n = read_full(&mut self.inner, &mut self.ct)?;
        // A chunk is the last one if the file ends inside it or right after it.
        let last = n < self.ct.len() || self.inner.fill_buf()?.is_empty();
        if n < TAG {
            return Err(self.fail(VaultError::Corrupt));
        }
        let payload = Payload {
            msg: &self.ct[..n],
            aad: &self.aad,
        };
        let res = if last {
            match self.dec.take() {
                Some(d) => d.decrypt_last(payload),
                None => return Err(self.fail(VaultError::Corrupt)),
            }
        } else {
            match self.dec.as_mut() {
                Some(d) => d.decrypt_next(payload),
                None => return Err(self.fail(VaultError::Corrupt)),
            }
        };
        match res {
            Ok(p) => {
                self.plain = p;
                self.pos = 0;
                self.chunk_index += 1;
                self.progress.add(n as u64);
                self.done = last;
                Ok(())
            }
            Err(_) => {
                let kind = if self.chunk_index == 0 {
                    VaultError::WrongPassword
                } else {
                    VaultError::Corrupt
                };
                Err(self.fail(kind))
            }
        }
    }

    /// Reads and authenticates the rest of the vault. Anything left after the end of the
    /// archive must be zero padding.
    pub fn finish(&mut self) -> Result<()> {
        let mut sink = [0u8; 8192];
        loop {
            let n = self.read(&mut sink).map_err(|e| match self.failure {
                Some(v) => anyhow::Error::new(v),
                None => anyhow::Error::new(e),
            })?;
            if n == 0 {
                break;
            }
            if sink[..n].iter().any(|&b| b != 0) {
                self.failure = Some(VaultError::Corrupt);
                bail!("unexpected data after the end of the archive");
            }
        }
        self.progress.finish();
        Ok(())
    }
}

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.plain.len() {
            if self.done {
                return Ok(0);
            }
            self.next_chunk()?;
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Opens a vault: reads and validates the header, derives the key, prepares decryption.
/// A wrong password only shows up when data is first read.
pub fn open_vault(
    path: &Path,
    password: &str,
    label: &'static str,
    show_progress: bool,
) -> Result<DecryptReader<File>> {
    let mut f = File::open(path).with_context(|| format!("cannot open {}", show(path)))?;
    let len = f.metadata()?.len();
    let mut hb = [0u8; HEADER_LEN];
    f.read_exact(&mut hb)
        .map_err(|_| anyhow!("the vault file is too short to be valid"))?;
    let header = Header::parse(&hb)?;
    let key = derive_key(password, &header.salt, &header.kdf)?;
    let progress = Progress::new(
        label,
        len.saturating_sub(HEADER_LEN as u64),
        show_progress,
    );
    Ok(DecryptReader::new(
        f,
        &key,
        &header.nonce,
        hb.to_vec(),
        progress,
    ))
}

// ---------------------------------------------------------------- creating a vault

/// Counts bytes read so progress can be shown while packing.
struct CountingReader<'a, R: Read> {
    inner: R,
    remaining: u64,
    progress: &'a mut Progress,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let limit = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..limit])?;
        if n == 0 && self.remaining > 0 && limit > 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "a file became shorter while it was being read",
            ));
        }
        self.remaining -= n as u64;
        self.progress.add(n as u64);
        Ok(n)
    }
}

/// Packs `scan` into a new encrypted vault at `dest` (which must not exist yet).
pub fn create_vault(
    dest: &Path,
    scan: &Scan,
    password: &str,
    kdf: KdfParams,
    show_progress: bool,
) -> Result<()> {
    kdf.validate()?;
    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 19];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let header = Header { kdf, salt, nonce };
    let hb = header.to_bytes();
    let key = derive_key(password, &salt, &kdf)?;

    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .with_context(|| format!("cannot create {}", show(dest)))?;
    let mut out = BufWriter::with_capacity(1 << 20, file);
    out.write_all(&hb)?;

    let writer = EncryptWriter::new(out, &key, &nonce, hb.to_vec());
    let mut builder = tar::Builder::new(writer);
    let mut progress = Progress::new("Encrypting", scan.bytes, show_progress);

    for item in &scan.items {
        let mut h = tar::Header::new_gnu();
        h.set_mtime(item.mtime);
        h.set_uid(0);
        h.set_gid(0);
        match &item.kind {
            Kind::Dir => {
                h.set_entry_type(EntryType::Directory);
                h.set_mode(0o755);
                h.set_size(0);
                builder
                    .append_data(&mut h, &item.rel, io::empty())
                    .with_context(|| format!("cannot pack {}", item.rel))?;
            }
            Kind::File(size) => {
                h.set_entry_type(EntryType::Regular);
                h.set_mode(0o644);
                h.set_size(*size);
                let f = File::open(&item.abs)
                    .with_context(|| format!("cannot read {}", show(&item.abs)))?;
                let reader = CountingReader {
                    inner: f,
                    remaining: *size,
                    progress: &mut progress,
                };
                builder
                    .append_data(&mut h, &item.rel, reader)
                    .with_context(|| format!("cannot pack {}", show(&item.abs)))?;
            }
        }
    }

    let writer = builder.into_inner().context("cannot finish the archive")?;
    let mut out = writer.finish().context("cannot finish the vault")?;
    out.flush()?;
    let file = out.into_inner().map_err(|e| e.into_error())?;
    file.sync_all().context("cannot flush the vault to disk")?;
    progress.finish();
    Ok(())
}

// ---------------------------------------------------------------- reading a vault

struct EntryInfo {
    rel: Vec<String>,
    is_dir: bool,
    size: u64,
    mtime: u64,
}

/// Walks the archive inside a vault. Only plain files and directories with safe names are
/// accepted; links, devices, absolute paths, `..` and the like abort the walk. After the last
/// entry the whole vault is read to its end so the final chunk is authenticated.
fn walk_archive<R: Read>(
    reader: &mut DecryptReader<R>,
    mut each: impl FnMut(&EntryInfo, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let outcome = walk_inner(reader, &mut each);
    // The reader knows *why* decryption failed; the archive layer only sees an I/O error.
    outcome.map_err(|e| match reader.failure {
        Some(v) => anyhow::Error::new(v),
        None => e,
    })
}

fn walk_inner<R: Read>(
    reader: &mut DecryptReader<R>,
    each: &mut impl FnMut(&EntryInfo, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    {
        let mut archive = tar::Archive::new(&mut *reader);
        for entry in archive.entries().context("cannot read the archive")? {
            let mut entry = entry.context("cannot read the archive")?;
            let path = entry.path().context("bad entry name")?.into_owned();
            let rel = rel_components(&path)?;
            if is_reserved_top_name(&rel[0]) {
                bail!("the archive contains a reserved name: {}", rel[0]);
            }
            let is_dir = match entry.header().entry_type() {
                EntryType::Directory => true,
                EntryType::Regular => false,
                other => bail!(
                    "the archive contains an unsupported entry ({:?}) at {}",
                    other,
                    path.display()
                ),
            };
            let info = EntryInfo {
                size: if is_dir { 0 } else { entry.size() },
                mtime: entry.header().mtime().unwrap_or(0),
                rel,
                is_dir,
            };
            each(&info, &mut entry)?;
        }
    }
    reader.finish()
}

fn join(base: &Path, comps: &[String]) -> PathBuf {
    comps.iter().fold(base.to_path_buf(), |p, c| p.join(c))
}

/// Compares a decrypted entry with the original file, byte for byte.
fn compare_file(data: &mut dyn Read, original: &Path, size: u64) -> Result<()> {
    let mut f =
        File::open(original).with_context(|| format!("cannot read {}", show(original)))?;
    let mut a = vec![0u8; 64 * 1024];
    let mut b = vec![0u8; 64 * 1024];
    let mut left = size;
    while left > 0 {
        let want = left.min(a.len() as u64) as usize;
        data.read_exact(&mut a[..want])?;
        f.read_exact(&mut b[..want])
            .map_err(|_| anyhow!("{} changed while it was being locked", show(original)))?;
        if a[..want] != b[..want] {
            bail!("{} does not match its copy in the vault", show(original));
        }
        left -= want as u64;
    }
    let mut extra = [0u8; 1];
    if f.read(&mut extra)? != 0 {
        bail!("{} changed while it was being locked", show(original));
    }
    Ok(())
}

/// Decrypts the vault completely and checks it against the folder it was made from:
/// same entries, same sizes, same bytes. Uses the real unlock path (header re-read from disk,
/// key re-derived from the password), so a vault that passes here will open later.
pub fn verify_vault(path: &Path, password: &str, scan: &Scan, show_progress: bool) -> Result<()> {
    let mut reader = open_vault(path, password, "Verifying", show_progress)?;
    let mut expected: HashMap<String, &Item> =
        scan.items.iter().map(|i| (i.rel.clone(), i)).collect();
    walk_archive(&mut reader, |info, data| {
        let key = info.rel.join("/");
        let item = expected
            .remove(&key)
            .ok_or_else(|| anyhow!("the vault contains an unexpected entry: {key}"))?;
        match (&item.kind, info.is_dir) {
            (Kind::Dir, true) => Ok(()),
            (Kind::File(size), false) => {
                if *size != info.size {
                    bail!("{key} has the wrong size in the vault");
                }
                compare_file(data, &item.abs, *size)
            }
            _ => bail!("{key} has the wrong type in the vault"),
        }
    })
    .context("verification failed - your files were NOT touched")?;
    if let Some(missing) = expected.keys().next() {
        bail!("verification failed: the vault is missing {missing}");
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExtractStats {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
}

/// Unpacks the vault into `dest` (an existing, empty directory). Never overwrites anything.
pub fn extract_vault(
    path: &Path,
    password: &str,
    dest: &Path,
    show_progress: bool,
) -> Result<ExtractStats> {
    let mut reader = open_vault(path, password, "Decrypting", show_progress)?;
    let mut stats = ExtractStats::default();
    walk_archive(&mut reader, |info, data| {
        let target = join(dest, &info.rel);
        if info.is_dir {
            std::fs::create_dir_all(&target)
                .with_context(|| format!("cannot create {}", show(&target)))?;
            stats.dirs += 1;
            return Ok(());
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", show(parent)))?;
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .with_context(|| format!("cannot create {}", show(&target)))?;
        let mut w = BufWriter::with_capacity(1 << 20, file);
        let n = io::copy(data, &mut w)
            .with_context(|| format!("cannot write {}", show(&target)))?;
        if n != info.size {
            bail!("{} was cut short", info.rel.join("/"));
        }
        let file = w.into_inner().map_err(|e| e.into_error())?;
        if let Some(t) = UNIX_EPOCH.checked_add(Duration::from_secs(info.mtime)) {
            let _ = file.set_modified(t);
        }
        stats.files += 1;
        stats.bytes += n;
        Ok(())
    })?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil;
    use crate::testutil::TempDir;
    use std::fs;

    const FAST: KdfParams = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
    };

    fn sample(dir: &Path) {
        fs::create_dir_all(dir.join("docs/deep/er")).unwrap();
        fs::create_dir_all(dir.join("empty dir")).unwrap();
        fs::write(dir.join("docs/deep/er/notes.txt"), b"top secret notes").unwrap();
        fs::write(dir.join("zero.bin"), b"").unwrap();
        fs::write(dir.join("unicode-日本語.txt"), "héllo wörld".as_bytes()).unwrap();
        // Crosses several chunk boundaries, with an awkward remainder.
        let big: Vec<u8> = (0..(CHUNK * 3 + 12_345)).map(|i| (i * 31 % 251) as u8).collect();
        fs::write(dir.join("docs/big.bin"), &big).unwrap();
        // Exactly two chunks.
        fs::write(dir.join("exact.bin"), vec![7u8; CHUNK * 2]).unwrap();
    }

    fn make(t: &TempDir, pw: &str) -> (PathBuf, Scan) {
        let src = t.path().join("src");
        fs::create_dir(&src).unwrap();
        sample(&src);
        let scan = fsutil::scan(&src).unwrap();
        let vault = t.path().join("test.vault");
        create_vault(&vault, &scan, pw, FAST, false).unwrap();
        (vault, scan)
    }

    #[test]
    fn stream_edges_roundtrip_and_truncation_is_always_detected() {
        let (key, nonce, aad) = ([7u8; 32], [3u8; 19], b"header-bytes".to_vec());
        let sizes = [
            0,
            1,
            CHUNK - 1,
            CHUNK, // final chunk exactly full: the classic off-by-one
            CHUNK + 1,
            2 * CHUNK - 1,
            2 * CHUNK,
            2 * CHUNK + 1,
            3 * CHUNK,
        ];
        for len in sizes {
            let data: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
            let mut w = EncryptWriter::new(Vec::new(), &key, &nonce, aad.clone());
            for piece in data.chunks(1007) {
                w.write_all(piece).unwrap();
            }
            let ct = w.finish().unwrap();

            let reader = |bytes: &[u8]| {
                DecryptReader::new(
                    io::Cursor::new(bytes.to_vec()),
                    &key,
                    &nonce,
                    aad.clone(),
                    Progress::new("t", 0, false),
                )
            };
            let mut r = reader(&ct);
            let mut out = Vec::new();
            r.read_to_end(&mut out).unwrap();
            r.finish().unwrap();
            assert_eq!(out, data, "round trip, len {len}");

            // cut one byte short, and cut exactly at every chunk boundary
            let mut cuts = vec![ct.len() - 1];
            let mut c = CHUNK + TAG;
            while c < ct.len() {
                cuts.push(c);
                c += CHUNK + TAG;
            }
            for cut in cuts {
                let mut r = reader(&ct[..cut]);
                let mut out = Vec::new();
                let res = r
                    .read_to_end(&mut out)
                    .map_err(anyhow::Error::from)
                    .and_then(|_| r.finish());
                assert!(res.is_err(), "len {len}: truncation to {cut} not detected");
            }
        }
    }

    #[test]
    fn header_roundtrip_and_validation() {
        let h = Header {
            kdf: KdfParams::DEFAULT,
            salt: [9; 32],
            nonce: [5; 19],
        };
        assert_eq!(Header::parse(&h.to_bytes()).unwrap(), h);

        let mut b = h.to_bytes();
        b[0] ^= 1;
        assert!(Header::parse(&b).is_err(), "magic");
        let mut b = h.to_bytes();
        b[8] = 2;
        assert!(Header::parse(&b).is_err(), "version");
        let mut b = h.to_bytes();
        b[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Header::parse(&b).is_err(), "absurd memory request must be refused");
        let mut b = h.to_bytes();
        b[18..22].copy_from_slice(&0u32.to_le_bytes());
        assert!(Header::parse(&b).is_err(), "zero lanes");
        let mut b = h.to_bytes();
        b[73..77].copy_from_slice(&1u32.to_le_bytes());
        assert!(Header::parse(&b).is_err(), "chunk size");
    }

    #[test]
    fn roundtrip_matches_and_hides_everything() {
        let t = TempDir::new();
        let (vault, scan) = make(&t, "correct horse battery staple");
        verify_vault(&vault, "correct horse battery staple", &scan, false).unwrap();

        let out = t.path().join("out");
        fs::create_dir(&out).unwrap();
        let stats = extract_vault(&vault, "correct horse battery staple", &out, false).unwrap();
        assert_eq!(stats.files, scan.files);
        assert_eq!(stats.dirs, scan.dirs);
        assert_eq!(stats.bytes, scan.bytes);
        let again = fsutil::scan(&out).unwrap();
        for (a, b) in scan.items.iter().zip(again.items.iter()) {
            assert_eq!(a.rel, b.rel);
            assert_eq!(a.kind, b.kind);
            if let Kind::File(_) = a.kind {
                assert_eq!(fs::read(&a.abs).unwrap(), fs::read(&b.abs).unwrap(), "{}", a.rel);
            }
        }

        // Names, structure and content must not appear in the vault in the clear.
        let raw = fs::read(&vault).unwrap();
        for needle in [
            &b"notes.txt"[..],
            b"docs",
            b"top secret notes",
            b"empty dir",
            "日本語".as_bytes(),
            b"ustar",
        ] {
            assert!(
                !raw.windows(needle.len()).any(|w| w == needle),
                "{:?} leaked",
                String::from_utf8_lossy(needle)
            );
        }
    }

    #[test]
    fn wrong_password_is_reported_as_such() {
        let t = TempDir::new();
        let (vault, _scan) = make(&t, "right password 123");
        let out = t.path().join("out");
        fs::create_dir(&out).unwrap();
        let err = extract_vault(&vault, "wrong password 123", &out, false).unwrap_err();
        assert_eq!(err.downcast_ref::<VaultError>(), Some(&VaultError::WrongPassword));
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0, "nothing may be written");
    }

    #[test]
    fn every_kind_of_tampering_is_detected() {
        let t = TempDir::new();
        let (vault, _scan) = make(&t, "pw pw pw pw pw pw");
        let good = fs::read(&vault).unwrap();
        let ct_len = CHUNK + TAG;
        assert!(good.len() > HEADER_LEN + 3 * ct_len, "test needs several chunks");

        let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
        // Flip one bit in every region: each header field, and several chunks.
        for pos in [0, 8, 9, 10, 14, 18, 30, 60, 75, HEADER_LEN + 5, HEADER_LEN + ct_len + 5,
                    HEADER_LEN + 2 * ct_len + 100, good.len() - 1] {
            let mut b = good.clone();
            b[pos] ^= 0x01;
            cases.push((format!("bit flip at {pos}"), b));
        }
        // Truncation: mid-chunk, exactly on a chunk boundary, last byte, header only, empty.
        for cut in [good.len() - 1, HEADER_LEN + ct_len, HEADER_LEN + 2 * ct_len,
                    HEADER_LEN + 10, HEADER_LEN, 5, 0] {
            cases.push((format!("truncated to {cut}"), good[..cut].to_vec()));
        }
        // Appended data.
        let mut b = good.clone();
        b.extend_from_slice(&[0u8; 32]);
        cases.push(("appended zeros".into(), b));
        // Swapped chunks.
        let mut b = good.clone();
        let (c0, c1) = (HEADER_LEN, HEADER_LEN + ct_len);
        let first = b[c0..c0 + ct_len].to_vec();
        let second = b[c1..c1 + ct_len].to_vec();
        b[c0..c0 + ct_len].copy_from_slice(&second);
        b[c1..c1 + ct_len].copy_from_slice(&first);
        cases.push(("chunks swapped".into(), b));
        // First chunk duplicated (replay).
        let mut b = good.clone();
        let dup = good[HEADER_LEN..HEADER_LEN + ct_len].to_vec();
        b.splice(HEADER_LEN + ct_len..HEADER_LEN + ct_len, dup);
        cases.push(("chunk replayed".into(), b));

        for (name, bytes) in cases {
            let bad = t.path().join("bad.vault");
            fs::write(&bad, &bytes).unwrap();
            let out = t.path().join("out-bad");
            let _ = fs::remove_dir_all(&out);
            fs::create_dir(&out).unwrap();
            assert!(
                extract_vault(&bad, "pw pw pw pw pw pw", &out, false).is_err(),
                "tampering NOT detected: {name}"
            );
        }
    }

    /// Builds a vault around hand-made tar bytes, to test hostile archives.
    fn vault_from_tar(path: &Path, password: &str, tar_bytes: &[u8]) {
        let mut salt = [1u8; 32];
        let mut nonce = [2u8; 19];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let hb = Header { kdf: FAST, salt, nonce }.to_bytes();
        let key = derive_key(password, &salt, &FAST).unwrap();
        let mut file = File::create(path).unwrap();
        file.write_all(&hb).unwrap();
        let mut w = EncryptWriter::new(file, &key, &nonce, hb.to_vec());
        w.write_all(tar_bytes).unwrap();
        w.finish().unwrap();
    }

    fn raw_tar(name: &[u8], kind: EntryType, data: &[u8], link: &[u8]) -> Vec<u8> {
        let mut h = tar::Header::new_gnu();
        h.as_old_mut().name[..name.len()].copy_from_slice(name); // bypass set_path's checks
        if !link.is_empty() {
            h.as_old_mut().linkname[..link.len()].copy_from_slice(link);
        }
        h.set_entry_type(kind);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        let mut v = h.as_bytes().to_vec();
        v.extend_from_slice(data);
        v.resize(v.len().div_ceil(512) * 512, 0);
        v.extend_from_slice(&[0u8; 1024]);
        v
    }

    #[test]
    fn hostile_archives_are_rejected_and_write_nothing() {
        let t = TempDir::new();
        let hostile: Vec<(&str, Vec<u8>)> = vec![
            ("parent dir", raw_tar(b"../evil.txt", EntryType::Regular, b"x", b"")),
            ("nested parent", raw_tar(b"a/../../evil.txt", EntryType::Regular, b"x", b"")),
            ("absolute", raw_tar(b"/tmp/evil.txt", EntryType::Regular, b"x", b"")),
            ("stream name", raw_tar(b"file.txt:hidden", EntryType::Regular, b"x", b"")),
            ("device name", raw_tar(b"NUL", EntryType::Regular, b"x", b"")),
            ("symlink", raw_tar(b"link", EntryType::Symlink, b"", b"/etc")),
            ("hardlink", raw_tar(b"hl", EntryType::Link, b"", b"other")),
            ("fifo", raw_tar(b"pipe", EntryType::Fifo, b"", b"")),
            ("reserved name", raw_tar(b"Rusterfold.vault", EntryType::Regular, b"x", b"")),
            ("trash name", raw_tar(b".rusterfold-trash", EntryType::Directory, b"", b"")),
        ];
        #[cfg(windows)]
        let hostile = {
            let mut h = hostile;
            h.push(("drive", raw_tar(b"C:/evil.txt", EntryType::Regular, b"x", b"")));
            h
        };
        for (name, bytes) in hostile {
            let vault = t.path().join("h.vault");
            let _ = fs::remove_file(&vault);
            vault_from_tar(&vault, "hostile-test-pw", &bytes);
            let sandbox = t.path().join(format!("sandbox-{}", name.replace(' ', "-")));
            let out = sandbox.join("out");
            fs::create_dir_all(&out).unwrap();
            let res = extract_vault(&vault, "hostile-test-pw", &out, false);
            assert!(res.is_err(), "hostile archive accepted: {name}");
            assert_eq!(fs::read_dir(&out).unwrap().count(), 0, "{name} wrote into out/");
            assert_eq!(
                fs::read_dir(&sandbox).unwrap().count(),
                1,
                "{name} escaped the output folder"
            );
            assert!(!t.path().join("evil.txt").exists(), "{name}");
        }
    }

    #[test]
    fn duplicate_entries_do_not_overwrite() {
        let t = TempDir::new();
        let mut tar_bytes = raw_tar(b"a.txt", EntryType::Regular, b"first", b"");
        tar_bytes.truncate(tar_bytes.len() - 1024); // drop end marker, append another entry
        tar_bytes.extend(raw_tar(b"a.txt", EntryType::Regular, b"second", b""));
        let vault = t.path().join("d.vault");
        vault_from_tar(&vault, "dup-test-pw-1", &tar_bytes);
        let out = t.path().join("out");
        fs::create_dir(&out).unwrap();
        assert!(extract_vault(&vault, "dup-test-pw-1", &out, false).is_err());
        assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"first");
    }

    #[test]
    fn verify_notices_a_changed_original() {
        let t = TempDir::new();
        let (vault, scan) = make(&t, "verify-test-pw-1");
        let victim = scan.items.iter().find(|i| i.rel == "docs/deep/er/notes.txt").unwrap();
        fs::write(&victim.abs, b"top secret notez").unwrap(); // same size, one byte different
        assert!(verify_vault(&vault, "verify-test-pw-1", &scan, false).is_err());
    }

    #[test]
    fn same_input_never_gives_same_vault() {
        let t = TempDir::new();
        let src = t.path().join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("a"), b"same").unwrap();
        let scan = fsutil::scan(&src).unwrap();
        let (v1, v2) = (t.path().join("1.vault"), t.path().join("2.vault"));
        create_vault(&v1, &scan, "same-password-1", FAST, false).unwrap();
        create_vault(&v2, &scan, "same-password-1", FAST, false).unwrap();
        let (a, b) = (fs::read(v1).unwrap(), fs::read(v2).unwrap());
        assert_ne!(a[22..54], b[22..54], "salts must be random");
        assert_ne!(a[54..73], b[54..73], "nonces must be random");
        assert_ne!(a[HEADER_LEN..], b[HEADER_LEN..]);
    }
}
