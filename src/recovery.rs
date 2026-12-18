//! Recovery files: unsaved changes written to local disk when a commit could
//! not be made (DNS down at unmount, lease lost), applied at the next writable
//! mount if `_root` has not moved, or extracted to plain files by hand.
//!
//! Location `recovery_dir()/<zone-without-trailing-dot>.recovery`, JSON,
//! mode 0600, written to a temp file and then linked into place (never
//! overwriting: an existing file makes the new one `<name>.<unix-ts>`).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use log::{info, warn};
use serde::{Deserialize, Serialize};

use crate::backend::{Backend, CommitError, MountError, RootValue, State};
use crate::dns::DnsClient;
use crate::store::{
    decode_chunk, decode_object, hash_bytes, join_txt, record_name, Blob, BlobId, Hash, Kind,
    Object, Snapshot, StoreError, MAX_OBJECT_BYTES,
};

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct RecoveryFile {
    pub zone: String,
    /// The `_root` value the changes were built on (`None`: no commit yet).
    pub base_root: Option<RootValue>,
    pub new_root: Hash,
    /// Objects reachable from `new_root` that may be missing from the zone:
    /// never uploaded, or uploaded but not yet committed (another writer's
    /// GC may delete those). Build with `Backend::recovery_file`.
    /// as stored bytes (always ASCII: base64 or JSON).
    pub blobs: Vec<(BlobId, String)>,
}

impl RecoveryFile {
    /// Build from encoded blobs; non-UTF-8 bytes (never produced by `store`) are an error.
    pub fn new(
        zone: &str,
        base_root: Option<RootValue>,
        new_root: Hash,
        blobs: &[Blob],
    ) -> io::Result<Self> {
        let blobs = blobs
            .iter()
            .map(|b| {
                String::from_utf8(b.bytes.clone())
                    .map(|s| (b.id.clone(), s))
                    .map_err(|_| invalid(format!("object {} is not UTF-8", record_name(&b.id))))
            })
            .collect::<io::Result<_>>()?;
        Ok(RecoveryFile {
            zone: zone.to_string(),
            base_root,
            new_root,
            blobs,
        })
    }

    /// The objects as blobs, each checked against its hash.
    pub fn to_blobs(&self) -> io::Result<Vec<Blob>> {
        self.blobs
            .iter()
            .map(|(id, s)| {
                if hash_bytes(s.as_bytes()) != id.hash {
                    return Err(invalid(format!(
                        "object {} does not match its hash",
                        record_name(id)
                    )));
                }
                Ok(Blob {
                    id: id.clone(),
                    bytes: s.clone().into_bytes(),
                })
            })
            .collect()
    }
}

pub enum Applied {
    /// Committed; `root` is the new `_root`, `blobs` the recovered objects
    /// (merge them into the store before loading the tree from `root`).
    Applied { root: RootValue, blobs: Vec<Blob> },
    /// `_root` moved on since the file was written; renamed to this path.
    Conflict(PathBuf),
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `$XDG_STATE_HOME/dnsfs`, else `$HOME/.local/state/dnsfs`.
pub fn recovery_dir() -> PathBuf {
    let base = match std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        Some(x) => PathBuf::from(x),
        None => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/state"),
    };
    base.join("dnsfs")
}

/// `<zone-without-trailing-dot>.recovery` ('/' cannot occur in a zone name
/// but is replaced anyway so the name stays inside the directory).
fn base_name(zone: &str) -> String {
    format!(
        "{}.recovery",
        zone.trim_end_matches('.')
            .to_ascii_lowercase()
            .replace('/', "_")
    )
}

/// True if `link(2)` failed because the filesystem cannot hard-link here.
fn link_unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EPERM | libc::EOPNOTSUPP | libc::EXDEV | libc::EMLINK)
    ) || (libc::ENOTSUP != libc::EOPNOTSUPP && e.raw_os_error() == Some(libc::ENOTSUP))
}

/// Place `src` (whose content is `bytes`) at the first free name produced by
/// `name(n)`, n = 0, 1, ..., never overwriting: `link` fails on an existing
/// target. Where the filesystem has no hard links, the final name is created
/// with `create_new` (mode 0600), written and fsynced instead.
fn place_unique(
    src: &Path,
    bytes: &[u8],
    dir: &Path,
    name: impl Fn(u32) -> String,
    link: impl Fn(&Path, &Path) -> io::Result<()>,
) -> io::Result<PathBuf> {
    let mut use_link = true;
    for n in 0..10_000 {
        let to = dir.join(name(n));
        if use_link {
            match link(src, &to) {
                Ok(()) => return Ok(to),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) if link_unsupported(&e) => {
                    warn!(
                        "hard link to {} failed ({e}); writing it directly",
                        to.display()
                    );
                    use_link = false;
                }
                Err(e) => return Err(e),
            }
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&to)
        {
            Ok(mut file) => {
                let r = file.write_all(bytes).and_then(|()| file.sync_all());
                if let Err(e) = r {
                    let _ = fs::remove_file(&to);
                    return Err(e);
                }
                return Ok(to);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free recovery file name",
    ))
}

fn hard_link(src: &Path, to: &Path) -> io::Result<()> {
    fs::hard_link(src, to)
}

/// `<base>` for n = 0, else `<base><sep><ts>` / `<base><sep><ts>-<n>`: the
/// first candidate is the plain name only when `plain` is true.
fn candidate(base: &str, sep: &str, ts: u64, plain: bool, n: u32) -> String {
    match (plain, n) {
        (true, 0) => base.to_string(),
        (true, 1) | (false, 0) => format!("{base}{sep}{ts}"),
        (true, n) => format!("{base}{sep}{ts}-{}", n - 1),
        (false, n) => format!("{base}{sep}{ts}-{n}"),
    }
}

/// Write `f` atomically with mode 0600 into `dir` (created 0700 if missing).
pub fn write(dir: &Path, f: &RecoveryFile) -> io::Result<PathBuf> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let json = serde_json::to_vec(f).map_err(io::Error::other)?;
    let base = base_name(&f.zone);
    let tmp = dir.join(format!(
        ".{base}.tmp-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&json)?;
        file.sync_all()?;
        let ts = unix_now();
        let to = place_unique(
            &tmp,
            &json,
            dir,
            |n| candidate(&base, ".", ts, true, n),
            hard_link,
        )?;
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(to)
    })();
    let _ = fs::remove_file(&tmp);
    result
}

pub fn read(path: &Path) -> io::Result<RecoveryFile> {
    serde_json::from_slice(&fs::read(path)?)
        .map_err(|e| invalid(format!("{}: {e}", path.display())))
}

/// The recovery file to apply next for `zone`: the plain one if present,
/// else the oldest timestamp-suffixed one. Conflict files are never pending.
pub fn pending(dir: &Path, zone: &str) -> Option<PathBuf> {
    let base = base_name(zone);
    let plain = dir.join(&base);
    if plain.is_file() {
        return Some(plain);
    }
    let prefix = format!("{base}.");
    let mut best: Option<((u64, u64), PathBuf)> = None;
    for e in fs::read_dir(dir).ok()?.flatten() {
        let name = e.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(&prefix)) else {
            continue;
        };
        let (ts, n) = rest.split_once('-').unwrap_or((rest, "0"));
        let (Ok(ts), Ok(n)) = (ts.parse::<u64>(), n.parse::<u64>()) else {
            continue;
        };
        if !e.path().is_file() {
            continue;
        }
        if best.as_ref().is_none_or(|(k, _)| (ts, n) < *k) {
            best = Some(((ts, n), e.path()));
        }
    }
    best.map(|(_, p)| p)
}

/// Check every object the new tree needs is in `blobs` or already in the zone
/// (`known`), so a commit can never reference a missing record. Objects in the
/// zone are trusted (their subtrees were complete when they were committed).
fn check_complete(root: &Hash, blobs: &[Blob], known: &HashSet<BlobId>) -> io::Result<()> {
    let have: HashMap<&BlobId, &Blob> = blobs.iter().map(|b| (&b.id, b)).collect();
    let present = |id: &BlobId| have.contains_key(id) || known.contains(id);
    let root_id = BlobId {
        kind: Kind::Node,
        hash: root.clone(),
    };
    if !present(&root_id) {
        return Err(invalid(format!(
            "recovery root object {} is missing",
            record_name(&root_id)
        )));
    }
    for b in blobs.iter().filter(|b| b.id.kind == Kind::Node) {
        let obj = decode_object(b).map_err(|e| invalid(e.to_string()))?;
        let children: Vec<BlobId> = match obj {
            Object::Dir { entries, .. } => entries
                .into_values()
                .map(|hash| BlobId {
                    kind: Kind::Node,
                    hash,
                })
                .collect(),
            Object::File { chunks, .. } => chunks
                .into_iter()
                .map(|hash| BlobId {
                    kind: Kind::Data,
                    hash,
                })
                .collect(),
            Object::Symlink { .. } => vec![],
        };
        if let Some(m) = children.iter().find(|c| !present(c)) {
            return Err(invalid(format!(
                "recovery object {} is missing",
                record_name(m)
            )));
        }
    }
    Ok(())
}

/// Apply the recovery file at `path`: if `_root` still equals its base,
/// upload its objects and commit its root (normal commit path), then delete
/// the file. If `_root` moved on, rename it to `<zone>.recovery.conflict-<ts>`.
pub fn apply(b: &mut Backend, path: &Path) -> Result<Applied, CommitError> {
    match b.state {
        State::Writable if b.lease.is_some() => {}
        State::LeaseLost => return Err(CommitError::LeaseLost),
        _ => return Err(CommitError::ReadOnly),
    }
    let raw = fs::read(path)?;
    let f: RecoveryFile =
        serde_json::from_slice(&raw).map_err(|e| invalid(format!("{}: {e}", path.display())))?;
    if base_name(&f.zone) != base_name(&b.zone) {
        return Err(invalid(format!(
            "{} is for zone {}, not {}",
            path.display(),
            f.zone,
            b.zone
        ))
        .into());
    }
    let blobs = f.to_blobs()?;

    let already = b.committed.as_ref().is_some_and(|c| c.root == f.new_root);
    if !already && f.base_root != b.committed {
        let dir = path.parent().unwrap_or(Path::new("."));
        let base = base_name(&f.zone);
        let ts = unix_now();
        let to = place_unique(
            path,
            &raw,
            dir,
            |n| candidate(&base, ".conflict-", ts, false, n),
            hard_link,
        )?;
        if let Err(e) = fs::remove_file(path) {
            // The conflict copy exists; the original stays behind and will be
            // reported as pending again (callers must not loop on it).
            warn!(
                "removing {} after keeping it as {}: {e}",
                path.display(),
                to.display()
            );
        }
        warn!(
            "zone {} changed since recovery file {} was written; not applied, kept as {}",
            b.zone,
            path.display(),
            to.display()
        );
        return Ok(Applied::Conflict(to));
    }
    if already {
        // An earlier commit with an unknown outcome did land.
        info!(
            "recovery file {}: its root is already committed",
            path.display()
        );
    } else {
        if let Some(big) = blobs.iter().find(|b| b.bytes.len() > MAX_OBJECT_BYTES) {
            return Err(invalid(format!(
                "object {} is {} bytes, over the {MAX_OBJECT_BYTES}-byte limit for DNS",
                record_name(&big.id),
                big.bytes.len()
            ))
            .into());
        }
        check_complete(&f.new_root, &blobs, &b.known)?;
        let snap = Snapshot {
            root: f.new_root.clone(),
            reachable: blobs.iter().map(|b| b.id.clone()).collect(),
            new_blobs: blobs.clone(),
        };
        b.commit(&snap)?;
        info!("applied recovery file {}", path.display());
    }
    if let Err(e) = fs::remove_file(path) {
        // Harmless: next time its root is already committed.
        warn!("removing applied recovery file {}: {e}", path.display());
    }
    let root = b.committed.clone().expect("committed after apply");
    Ok(Applied::Applied { root, blobs })
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".." && !n.contains('/') && !n.contains('\0')
}

/// A time SystemTime cannot hold is a decode error.
fn to_time((secs, nanos): (i64, u32)) -> Result<SystemTime, StoreError> {
    let t = if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    };
    t.and_then(|t| t.checked_add(Duration::from_nanos(u64::from(nanos))))
        .ok_or_else(|| StoreError::Decode(format!("time {secs} s + {nanos} ns is out of range")))
}

struct Extractor<'a> {
    have: HashMap<BlobId, Vec<u8>>,
    client: &'a DnsClient,
}

impl Extractor<'_> {
    fn get(&self, id: BlobId) -> Result<Blob, MountError> {
        if let Some(bytes) = self.have.get(&id) {
            return Ok(Blob {
                id,
                bytes: bytes.clone(),
            });
        }
        match self.client.get_txt(&record_name(&id))? {
            Some(t) => Ok(Blob {
                id,
                bytes: join_txt(&t),
            }),
            None => Err(StoreError::Missing(id).into()),
        }
    }

    /// Write node `hash` at `path` (which must not exist, except the root dir).
    fn node(&self, hash: &Hash, path: &Path, is_root: bool) -> Result<(), MountError> {
        let obj = decode_object(&self.get(BlobId {
            kind: Kind::Node,
            hash: hash.clone(),
        })?)?;
        match obj {
            Object::Dir { meta, entries, .. } => {
                if !is_root {
                    fs::create_dir(path)?;
                }
                for (name, child) in &entries {
                    if !valid_name(name) {
                        return Err(StoreError::Decode(format!(
                            "dir {hash}: invalid entry name {name:?}"
                        ))
                        .into());
                    }
                    self.node(child, &path.join(name), false)?;
                }
                // Permissions last, so a read-only dir could still be filled.
                fs::set_permissions(
                    path,
                    fs::Permissions::from_mode(u32::from(meta.mode) & 0o777),
                )?;
            }
            Object::File {
                meta, size, chunks, ..
            } => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                let mut written = 0u64;
                for c in chunks {
                    let data = decode_chunk(&self.get(BlobId {
                        kind: Kind::Data,
                        hash: c,
                    })?)?;
                    file.write_all(&data)?;
                    written += data.len() as u64;
                }
                if written != size {
                    return Err(StoreError::Decode(format!(
                        "file {hash}: size {size} but chunks hold {written}"
                    ))
                    .into());
                }
                file.set_modified(to_time(meta.mtime)?)?;
                file.set_permissions(fs::Permissions::from_mode(u32::from(meta.mode) & 0o777))?;
            }
            Object::Symlink { target, .. } => std::os::unix::fs::symlink(target, path)?,
        }
        Ok(())
    }
}

/// Materialize the recovery tree as plain files under `out` (which must be
/// empty or not exist), fetching objects missing from the file from the zone.
/// Writes nothing to DNS and nothing outside `out`.
pub fn extract(f: &RecoveryFile, client: &DnsClient, out: &Path) -> Result<(), MountError> {
    match fs::read_dir(out) {
        Ok(mut it) => {
            if it.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} is not empty", out.display()),
                )
                .into());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir_all(out)?,
        Err(e) => return Err(e.into()),
    }
    let have = f.to_blobs()?.into_iter().map(|b| (b.id, b.bytes)).collect();
    Extractor { have, client }.node(&f.new_root, out, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{chunk_data, Kind};
    use std::os::unix::fs::PermissionsExt;

    fn sample() -> RecoveryFile {
        let b = chunk_data(b"hello").remove(0);
        RecoveryFile {
            zone: "fs.test.".into(),
            base_root: Some(RootValue {
                root: "0123456789abcdef0123456789abcdef".into(),
                generation: 7,
            }),
            new_root: b.id.hash.clone(),
            blobs: vec![(b.id.clone(), String::from_utf8(b.bytes).unwrap())],
        }
    }

    /// A file time that SystemTime cannot hold makes extract fail cleanly.
    #[test]
    fn extract_with_out_of_range_time_errors() {
        use crate::store::{encode_object, Meta};
        let key = crate::dns::parse_key_file(
            "key \"k\" { algorithm hmac-sha256; secret \"R6P+omujFIP3+/8rPV9e/IcINNXiJPp2DCj2bNelLUk=\"; };",
        )
        .unwrap();
        // Never contacted: every object is in the file.
        let client = DnsClient::new("127.0.0.1:9", "fs.test.", key).unwrap();
        for t in [(i64::MAX, 2_000_000_000), (i64::MAX, u32::MAX)] {
            let meta = Meta {
                mode: 0o644,
                uid: 1,
                gid: 1,
                atime: (0, 0),
                mtime: t,
                ctime: (0, 0),
            };
            let file = encode_object(&Object::File {
                v: 1,
                meta: meta.clone(),
                size: 0,
                chunks: vec![],
            })
            .unwrap();
            let entries = [("f".to_string(), file.id.hash.clone())]
                .into_iter()
                .collect();
            let root = encode_object(&Object::Dir {
                v: 1,
                meta: Meta {
                    mode: 0o755,
                    ..meta
                },
                entries,
            })
            .unwrap();
            let f =
                RecoveryFile::new("fs.test.", None, root.id.hash.clone(), &[file, root]).unwrap();
            let tmp = tempfile::tempdir().unwrap();
            match extract(&f, &client, &tmp.path().join("out")) {
                Err(MountError::Store(StoreError::Decode(m))) => assert!(m.contains("time"), "{m}"),
                Err(e) => panic!("{t:?}: unexpected error {e}"),
                Ok(()) => panic!("{t:?}: extract succeeded"),
            }
        }
    }

    #[test]
    fn recovery_write_is_0600_and_atomic() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state/dnsfs");
        let p = write(&dir, &sample()).unwrap();
        assert_eq!(p, dir.join("fs.test.recovery"));
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let back: RecoveryFile = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(back, sample());
        assert_eq!(back.blobs[0].0.kind, Kind::Data);
        // No temp files left behind.
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("fs.test.recovery")]);
        assert_eq!(pending(&dir, "fs.test."), Some(p.clone()));
        assert_eq!(pending(&dir, "fs.test"), Some(p));
        assert_eq!(pending(&dir, "other.test."), None);
    }

    #[test]
    fn recovery_write_does_not_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let first = write(tmp.path(), &sample()).unwrap();
        let mut f2 = sample();
        f2.new_root = "ffffffffffffffffffffffffffffffff".into();
        let second = write(tmp.path(), &f2).unwrap();
        assert_ne!(first, second);
        let name = second.file_name().unwrap().to_str().unwrap().to_string();
        let ts = name
            .strip_prefix("fs.test.recovery.")
            .expect("suffixed name");
        assert!(
            ts.split('-').next().unwrap().parse::<u64>().is_ok(),
            "{name}"
        );
        let back: RecoveryFile = serde_json::from_slice(&std::fs::read(&first).unwrap()).unwrap();
        assert_eq!(back, sample());
        let third = write(tmp.path(), &f2).unwrap();
        assert!(third != first && third != second);
        // The unsuffixed file is pending first; once gone, the oldest suffixed one.
        assert_eq!(pending(tmp.path(), "fs.test."), Some(first.clone()));
        std::fs::remove_file(&first).unwrap();
        assert_eq!(pending(tmp.path(), "fs.test."), Some(second));
    }

    #[test]
    fn place_falls_back_without_hard_links() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::write(&src, b"content").unwrap();
        std::fs::write(tmp.path().join("taken"), b"old").unwrap();
        let no_links = |_: &Path, _: &Path| -> io::Result<()> {
            Err(io::Error::from_raw_os_error(libc::EPERM))
        };
        let names = ["taken", "free"];
        let p = place_unique(
            &src,
            b"content",
            tmp.path(),
            |n| names[n as usize].to_string(),
            no_links,
        )
        .unwrap();
        assert_eq!(p, tmp.path().join("free"));
        assert_eq!(std::fs::read(&p).unwrap(), b"content");
        assert_eq!(
            std::fs::read(tmp.path().join("taken")).unwrap(),
            b"old",
            "never overwrites"
        );
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Other link errors are not masked.
        let broken =
            |_: &Path, _: &Path| -> io::Result<()> { Err(io::Error::from_raw_os_error(libc::EIO)) };
        assert!(place_unique(&src, b"x", tmp.path(), |_| "other".into(), broken).is_err());
        assert!(!tmp.path().join("other").exists());
    }

    #[test]
    fn recovery_dir_respects_xdg_state_home() {
        // The only test that touches these variables; restore them after.
        let (xdg, home) = (std::env::var_os("XDG_STATE_HOME"), std::env::var_os("HOME"));
        std::env::set_var("XDG_STATE_HOME", "/x/state");
        assert_eq!(recovery_dir(), PathBuf::from("/x/state/dnsfs"));
        std::env::set_var("XDG_STATE_HOME", "");
        std::env::set_var("HOME", "/home/u");
        assert_eq!(recovery_dir(), PathBuf::from("/home/u/.local/state/dnsfs"));
        std::env::remove_var("XDG_STATE_HOME");
        assert_eq!(recovery_dir(), PathBuf::from("/home/u/.local/state/dnsfs"));
        match xdg {
            Some(v) => std::env::set_var("XDG_STATE_HOME", v),
            None => std::env::remove_var("XDG_STATE_HOME"),
        }
        match home {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
    }
}
