//! The in-memory filesystem tree: the authoritative state while mounted.
//! FUSE requests reach it through `mount::DnsFs`, which handles locking,
//! read-only checks and flushing; the `op_*` methods here hold the logic and
//! return errno values so they can be tested without a kernel.

use crate::inode::{DirectoryInode, FileInode, Inode, InodeTrait, LinkInode};
use dnsfs_rs::store::{
    chunk_data, decode_chunk, decode_object, encode_object, encode_object_uncapped, Blob, BlobId,
    BlobStore, Hash, Kind, Meta, Object, Snapshot, StoreError, CHUNK_SIZE, MAX_OBJECT_BYTES,
};
use fuser::{FileAttr, FileType, TimeOrNow};
use libc::c_int;
use libc::{
    EACCES, EEXIST, EFBIG, EINVAL, EISDIR, ELOOP, ENAMETOOLONG, ENOENT, ENOSPC, ENOTDIR, ENOTEMPTY,
    EPERM,
};
use libc::{O_ACCMODE, O_RDONLY, O_RDWR, O_WRONLY};
use log::debug;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::UNIX_EPOCH;
use std::time::{Duration, SystemTime};

const FILE_HANDLE_READ_BIT: u64 = 1 << 63;
pub const FILE_HANDLE_WRITE_BIT: u64 = 1 << 62;

const FMODE_EXEC: i32 = 0x20;

pub const ROOT_INO: u64 = 1;
/// Preferred I/O size reported in `st_blksize` (one data chunk).
const BLKSIZE: u32 = CHUNK_SIZE as u32;
const OBJECT_VERSION: u8 = 1;

#[derive(Debug)]
pub struct TreeFilesystem {
    tree: BTreeMap<u64, Inode>,
    cur_inode: u64,
    block_size: u32,
    /// Last file handle number handed out.
    next_fh: u64,
    /// Set by `snapshot` when an object is too large: true for a directory.
    too_large_dir: Option<bool>,
    /// Node-object hash per inode; valid only while the inode and its subtree are unchanged.
    hash_cache: HashMap<u64, Hash>,
    /// Data-chunk hashes per file inode.
    chunk_cache: HashMap<u64, Vec<Hash>>,
}

impl TreeFilesystem {
    fn blank() -> TreeFilesystem {
        TreeFilesystem {
            tree: BTreeMap::new(),
            cur_inode: 0,
            block_size: 512,
            next_fh: 0,
            too_large_dir: None,
            hash_cache: HashMap::new(),
            chunk_cache: HashMap::new(),
        }
    }

    /// A filesystem holding only the root directory (ino 1, mode 0o755).
    #[cfg(test)]
    pub fn empty(uid: u32, gid: u32) -> Self {
        let mut fs = TreeFilesystem::blank();
        let _ = fs.create_inode(
            "/".to_string(),
            FileType::Directory,
            0o755,
            0,
            uid,
            gid,
            0,
            "".to_string(),
        );
        fs
    }
}

// Object (DNS backend) API.
impl TreeFilesystem {
    /// Build the tree rooted at dir object `root`. Inode numbers are assigned
    /// depth-first in sorted entry order, root = 1. Missing or invalid objects → Err.
    pub fn from_objects(root: &Hash, store: &BlobStore) -> Result<Self, StoreError> {
        let mut fs = TreeFilesystem::blank();
        fs.load_node(root, store, "/".to_string(), "/".to_string(), 0)?;
        if !matches!(fs.get_inode(ROOT_INO), Some(Inode::DirectoryInode(_))) {
            return Err(StoreError::Decode("root object is not a directory".into()));
        }
        Ok(fs)
    }

    /// Load object `hash` as a new inode (and its subtree); returns its ino.
    fn load_node(
        &mut self,
        hash: &Hash,
        store: &BlobStore,
        path: String,
        name: String,
        parent: u64,
    ) -> Result<u64, StoreError> {
        let obj = decode_object(&store.get(&BlobId {
            kind: Kind::Node,
            hash: hash.clone(),
        })?)?;
        self.cur_inode += 1;
        let ino = self.cur_inode;
        let inode = match obj {
            Object::File {
                meta, size, chunks, ..
            } => {
                let mut data = Vec::with_capacity(size.min(64 << 20) as usize);
                for c in &chunks {
                    data.extend(decode_chunk(&store.get(&BlobId {
                        kind: Kind::Data,
                        hash: c.clone(),
                    })?)?);
                }
                if data.len() as u64 != size {
                    return Err(StoreError::Decode(format!(
                        "file {hash}: size {size} but chunks hold {}",
                        data.len()
                    )));
                }
                self.chunk_cache.insert(ino, chunks);
                let attrs = self.attrs_from_meta(ino, FileType::RegularFile, &meta, size, 1)?;
                Inode::FileInode(FileInode {
                    inode_num: ino,
                    attrs,
                    path,
                    data,
                    num_links: 1,
                    name,
                    parent,
                })
            }
            Object::Symlink { meta, target, .. } => {
                let attrs =
                    self.attrs_from_meta(ino, FileType::Symlink, &meta, target.len() as u64, 1)?;
                Inode::LinkInode(LinkInode {
                    inode_num: ino,
                    attrs,
                    path,
                    name,
                    parent,
                    num_links: 1,
                    target_path: target,
                })
            }
            Object::Dir { meta, entries, .. } => {
                // Insert the dir first so children can refer to it, then fill in contents.
                let attrs = self.attrs_from_meta(ino, FileType::Directory, &meta, 0, 2)?;
                self.set_inode(
                    ino,
                    Inode::DirectoryInode(DirectoryInode {
                        inode_num: ino,
                        attrs,
                        path: path.clone(),
                        contents: Vec::new(),
                        num_links: 2,
                        parent,
                        name,
                    }),
                );
                let mut contents = Vec::with_capacity(entries.len());
                let mut subdirs = 0;
                for (child_name, child_hash) in &entries {
                    if child_name.is_empty()
                        || child_name == "."
                        || child_name == ".."
                        || child_name.contains('/')
                        || child_name.contains('\0')
                    {
                        return Err(StoreError::Decode(format!(
                            "dir {hash}: invalid entry name {child_name:?}"
                        )));
                    }
                    let child_path = Path::new(&path)
                        .join(child_name)
                        .to_string_lossy()
                        .to_string();
                    let child =
                        self.load_node(child_hash, store, child_path, child_name.clone(), ino)?;
                    if matches!(self.get_inode(child), Some(Inode::DirectoryInode(_))) {
                        subdirs += 1;
                    }
                    contents.push(child);
                }
                let Some(Inode::DirectoryInode(mut d)) = self.tree.remove(&ino) else {
                    unreachable!()
                };
                d.contents = contents;
                d.num_links = 2 + subdirs;
                d.attrs.nlink = 2 + subdirs;
                Inode::DirectoryInode(d)
            }
        };
        self.set_inode(ino, inode);
        self.hash_cache.insert(ino, hash.clone());
        Ok(ino)
    }

    fn attrs_from_meta(
        &self,
        ino: u64,
        kind: FileType,
        meta: &Meta,
        size: u64,
        nlink: u32,
    ) -> Result<FileAttr, StoreError> {
        let ctime = time_from_pair(meta.ctime)?;
        Ok(FileAttr {
            ino,
            size,
            blocks: blocks_for(size, self.block_size),
            atime: time_from_pair(meta.atime)?,
            mtime: time_from_pair(meta.mtime)?,
            ctime,
            crtime: ctime,
            kind,
            perm: meta.mode,
            nlink,
            uid: meta.uid,
            gid: meta.gid,
            rdev: 0,
            flags: 0,
            blksize: BLKSIZE,
        })
    }

    /// Serialise the tree. Only inodes without a cached hash are re-encoded;
    /// blobs whose id is absent from `known` are (re)produced in `new_blobs`.
    /// After `StoreError::TooLarge`, `too_large_dir()` says whether a directory
    /// (else a file) was too large.
    pub fn snapshot(&mut self, known: &HashSet<BlobId>) -> Result<Snapshot, StoreError> {
        self.snapshot_with(known, true)
    }

    /// `snapshot` without the object size limit, for recovery files only: the
    /// result may hold objects that cannot be uploaded. Never commit it.
    pub fn snapshot_uncapped(&mut self, known: &HashSet<BlobId>) -> Result<Snapshot, StoreError> {
        self.snapshot_with(known, false)
    }

    fn snapshot_with(
        &mut self,
        known: &HashSet<BlobId>,
        capped: bool,
    ) -> Result<Snapshot, StoreError> {
        self.too_large_dir = None;
        let mut acc = SnapAcc {
            known,
            reachable: HashSet::new(),
            new_blobs: Vec::new(),
            capped,
        };
        let root = self.snap_node(ROOT_INO, &mut acc)?;
        Ok(Snapshot {
            root,
            reachable: acc.reachable,
            new_blobs: acc.new_blobs,
        })
    }

    fn snap_node(&mut self, ino: u64, acc: &mut SnapAcc) -> Result<Hash, StoreError> {
        let node = self
            .tree
            .get(&ino)
            .ok_or_else(|| StoreError::Decode(format!("inode {ino} missing from tree")))?;
        let meta = meta_from_attrs(node.attrs());
        // Children first: their hashes go into this dir's object, and every
        // descendant blob must land in `reachable` even when unchanged.
        let obj = match node {
            Inode::FileInode(f) => {
                let all_known = |hs: &Vec<Hash>| {
                    hs.iter().all(|h| {
                        acc.known.contains(&BlobId {
                            kind: Kind::Data,
                            hash: h.clone(),
                        })
                    })
                };
                let chunks = match self.chunk_cache.get(&ino).filter(|hs| all_known(hs)) {
                    Some(hs) => {
                        for h in hs {
                            acc.reachable.insert(BlobId {
                                kind: Kind::Data,
                                hash: h.clone(),
                            });
                        }
                        hs.clone()
                    }
                    None => {
                        let blobs = chunk_data(&f.data);
                        let hs: Vec<Hash> = blobs.iter().map(|b| b.id.hash.clone()).collect();
                        for b in blobs {
                            acc.add(b);
                        }
                        self.chunk_cache.insert(ino, hs.clone());
                        hs
                    }
                };
                Object::File {
                    v: OBJECT_VERSION,
                    meta,
                    size: f.data.len() as u64,
                    chunks,
                }
            }
            Inode::LinkInode(l) => Object::Symlink {
                v: OBJECT_VERSION,
                meta,
                target: l.target_path.clone(),
            },
            Inode::DirectoryInode(d) => {
                let children = d.contents.clone();
                let mut entries = BTreeMap::new();
                for child in children {
                    let h = self.snap_node(child, acc)?;
                    let name = self
                        .tree
                        .get(&child)
                        .map(|c| c.name().clone())
                        .unwrap_or_default();
                    if entries.insert(name.clone(), h).is_some() {
                        return Err(StoreError::Decode(format!(
                            "duplicate entry {name:?} in inode {ino}"
                        )));
                    }
                }
                Object::Dir {
                    v: OBJECT_VERSION,
                    meta,
                    entries,
                }
            }
        };
        if let Some(h) = self.hash_cache.get(&ino) {
            let id = BlobId {
                kind: Kind::Node,
                hash: h.clone(),
            };
            if acc.known.contains(&id) {
                acc.reachable.insert(id);
                return Ok(h.clone());
            }
        }
        let is_dir = matches!(obj, Object::Dir { .. });
        let encode = if acc.capped {
            encode_object
        } else {
            encode_object_uncapped
        };
        let blob = encode(&obj).inspect_err(|e| {
            if matches!(e, StoreError::TooLarge(_)) {
                self.too_large_dir = Some(is_dir);
            }
        })?;
        let h = blob.id.hash.clone();
        acc.add(blob);
        self.hash_cache.insert(ino, h.clone());
        Ok(h)
    }

    /// Forget cached hashes of `ino` and all its ancestors (and its file chunks).
    pub fn mark_dirty(&mut self, ino: u64) {
        self.chunk_cache.remove(&ino);
        let mut cur = ino;
        loop {
            self.hash_cache.remove(&cur);
            match self.get_inode(cur) {
                Some(n) if cur != ROOT_INO && n.parent() != 0 => cur = n.parent(),
                _ => break,
            }
        }
        // An inode already gone from the tree (e.g. unlinked) has no parent link
        // left to follow; the caller is expected to mark the parent too.
    }

    /// Whether the object that made the last `snapshot` fail with `TooLarge`
    /// was a directory (None: the last snapshot did not fail that way).
    pub fn too_large_dir(&self) -> Option<bool> {
        self.too_large_dir
    }

    /// True iff some inode lacks a cached hash, i.e. the root's hash is not cached.
    pub fn is_dirty(&self) -> bool {
        !self.hash_cache.contains_key(&ROOT_INO)
    }
}

/// Values reported by `statfs`. The zone has no real capacity limit, so the
/// totals are fixed and plausible; `bfree`/`ffree` shrink with what is stored.
#[derive(Debug, Clone, Copy)]
pub struct StatfsValues {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
}

const STATFS_BLOCKS: u64 = 1 << 20; // 8 GiB at 8 KiB blocks
const STATFS_FILES: u64 = 1 << 20;
const NAME_MAX: usize = 255;
/// Room left in an object for everything but its chunk list / entries: kind,
/// version, mode, uid, gid, three timestamps and size at their longest are
/// about 200 bytes of JSON; 512 leaves a margin.
const OBJECT_META_MARGIN: usize = 512;
/// JSON cost of one chunk hash in a file object: `"<32 hex>",`.
const CHUNK_REF_BYTES: usize = 32 + 3;
/// Most chunks a file object can list and still fit in `MAX_OBJECT_BYTES`.
const MAX_FILE_CHUNKS: usize = (MAX_OBJECT_BYTES - OBJECT_META_MARGIN) / CHUNK_REF_BYTES;
/// Largest file (about 14.8 MB): its object is guaranteed to fit. Writes
/// and truncates beyond it fail with EFBIG.
pub const MAX_FILE_BYTES: u64 = (MAX_FILE_CHUNKS * CHUNK_SIZE) as u64;
/// Longest symlink target (PATH_MAX); longer is ENAMETOOLONG.
const SYMLINK_MAX: usize = 4096;

/// JSON cost of one directory entry: `"<escaped name>":"<32 hex>",`.
fn dir_entry_bytes(name: &str) -> usize {
    serde_json::to_string(name).map_or(usize::MAX / 2, |q| q.len()) + 1 + 34 + 1
}

/// One `readdir` entry: (ino, offset of the *next* entry, kind, name).
pub type DirEntry = (u64, i64, FileType, String);

impl TreeFilesystem {
    fn new_attrs(
        &mut self,
        kind: FileType,
        perm: u16,
        size: u64,
        uid: u32,
        gid: u32,
        nlink: u32,
    ) -> FileAttr {
        let now = SystemTime::now();
        self.cur_inode += 1;
        FileAttr {
            ino: self.cur_inode,
            size,
            blocks: blocks_for(size, self.block_size),
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind,
            perm,
            nlink,
            uid,
            gid,
            rdev: 0,
            flags: 0,
            blksize: BLKSIZE,
        }
    }

    /// Insert a new inode under `parent` (ino 1 for the root). Returns the new ino.
    /// `data` is the file content or the symlink target; ignored for directories.
    fn insert_new(
        &mut self,
        path: String,
        kind: FileType,
        perm: u16,
        uid: u32,
        gid: u32,
        parent: u64,
        data: &[u8],
    ) -> u64 {
        let size = if kind == FileType::Directory {
            0
        } else {
            data.len() as u64
        };
        let nlink = if kind == FileType::Directory { 2 } else { 1 };
        let attrs = self.new_attrs(kind, perm, size, uid, gid, nlink);
        let ino = attrs.ino;
        let name = if path == "/" {
            path.clone()
        } else {
            Path::new(&path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default()
        };
        let inode = match kind {
            FileType::Directory => Inode::DirectoryInode(DirectoryInode {
                inode_num: ino,
                attrs,
                path,
                contents: Vec::new(),
                num_links: nlink,
                parent,
                name,
            }),
            FileType::Symlink => Inode::LinkInode(LinkInode {
                inode_num: ino,
                attrs,
                path,
                name,
                parent,
                num_links: nlink,
                target_path: String::from_utf8_lossy(data).to_string(),
            }),
            _ => Inode::FileInode(FileInode {
                inode_num: ino,
                attrs,
                path,
                data: data.to_vec(),
                num_links: nlink,
                name,
                parent,
            }),
        };
        if ino != ROOT_INO {
            if let Some(Inode::DirectoryInode(p)) = self.tree.get_mut(&parent) {
                p.contents.push(ino);
                if kind == FileType::Directory {
                    p.num_links += 1;
                    p.attrs.nlink = p.num_links;
                }
            }
        }
        self.set_inode(ino, inode);
        ino
    }

    #[cfg(test)]
    fn create_inode(
        &mut self,
        path: String,
        ino_type: FileType,
        mode: u16,
        _size: u64,
        uid: u32,
        gid: u32,
        parent: u64,
        data: String,
    ) -> &Inode {
        let ino = self.insert_new(path, ino_type, mode, uid, gid, parent, data.as_bytes());
        self.get_inode(ino).expect("just inserted")
    }

    #[cfg(test)]
    fn create_symlink(
        &mut self,
        path: String,
        mode: u16,
        _size: u64,
        uid: u32,
        gid: u32,
        parent: u64,
        target_path: String,
    ) -> &Inode {
        let ino = self.insert_new(
            path,
            FileType::Symlink,
            mode,
            uid,
            gid,
            parent,
            target_path.as_bytes(),
        );
        self.get_inode(ino).expect("just inserted")
    }

    /// Drop `ino` (and, for a directory, everything below it) from the tree and caches.
    fn remove_subtree(&mut self, ino: u64) {
        debug!("remove_subtree(ino={})", ino);
        if let Some(node) = self.tree.remove(&ino) {
            for c in node.contents().clone() {
                self.remove_subtree(c);
            }
        }
        self.hash_cache.remove(&ino);
        self.chunk_cache.remove(&ino);
    }

    fn set_inode(&mut self, ino: u64, inode_data: Inode) {
        self.tree.insert(ino, inode_data);
    }

    fn get_inode(&self, ino: u64) -> Option<&Inode> {
        self.tree.get(&ino)
    }

    fn get_inode_mut(&mut self, ino: u64) -> Option<&mut Inode> {
        self.tree.get_mut(&ino)
    }

    /// Child of directory `parent` called `name`.
    /// Names are UTF-8, so a non-UTF-8 `name` matches nothing.
    pub fn find_child(&self, parent: u64, name: &OsStr) -> Option<u64> {
        let name = name.to_str()?;
        self.get_inode(parent)?
            .contents()
            .iter()
            .copied()
            .find(|c| self.get_inode(*c).is_some_and(|n| *n.name() == name))
    }

    /// A new file handle; the top bits record the access mode it was opened with.
    pub fn new_file_handle(&mut self, can_read: bool, can_write: bool) -> u64 {
        self.next_fh += 1;
        let mut fh = self.next_fh;
        assert!(
            fh < FILE_HANDLE_READ_BIT.min(FILE_HANDLE_WRITE_BIT),
            "file handles exhausted"
        );
        if can_read {
            fh |= FILE_HANDLE_READ_BIT;
        }
        if can_write {
            fh |= FILE_HANDLE_WRITE_BIT;
        }
        fh
    }

    fn can_read(&self, a: &FileAttr, req_uid: u32, req_gid: u32) -> bool {
        perm_allows(a, req_uid, req_gid, 0o4)
    }

    fn can_write(&self, a: &FileAttr, req_uid: u32, req_gid: u32) -> bool {
        perm_allows(a, req_uid, req_gid, 0o2)
    }

    fn can_execute(&self, a: &FileAttr, req_uid: u32, req_gid: u32) -> bool {
        perm_allows(a, req_uid, req_gid, 0o1)
    }

    /// The directory `parent`, checked for being a directory that the caller may
    /// modify (write + search). Returns its path.
    fn writable_dir(&self, parent: u64, uid: u32, gid: u32) -> Result<String, c_int> {
        match self.get_inode(parent) {
            None => Err(ENOENT),
            Some(Inode::DirectoryInode(d)) => {
                if self.can_write(&d.attrs, uid, gid) && self.can_execute(&d.attrs, uid, gid) {
                    Ok(d.path.clone())
                } else {
                    Err(EACCES)
                }
            }
            Some(_) => Err(ENOTDIR),
        }
    }

    /// Set mtime and ctime of `ino` to now.
    fn touch(&mut self, ino: u64) {
        let now = SystemTime::now();
        if let Some(n) = self.get_inode_mut(ino) {
            let mut a = *n.attrs();
            a.mtime = now;
            a.ctime = now;
            n.set_attrs(a);
        }
    }

    /// EINVAL for names that are not UTF-8 (objects store names as strings).
    fn check_new_name(&self, parent: u64, name: &OsStr) -> Result<(), c_int> {
        let s = name.to_str().ok_or(EINVAL)?;
        if s.is_empty() || s == "." || s == ".." || s.contains('/') {
            return Err(EINVAL);
        }
        if name.len() > NAME_MAX {
            return Err(ENAMETOOLONG);
        }
        if self.find_child(parent, name).is_some() {
            return Err(EEXIST);
        }
        Ok(())
    }

    /// ENOSPC unless directory `dir` still fits in one object after adding an
    /// entry `name` in place of the entries `replacing` (conservative estimate).
    fn check_dir_room(&self, dir: u64, name: &str, replacing: &[u64]) -> Result<(), c_int> {
        let d = self.get_inode(dir).ok_or(ENOENT)?;
        let mut total = OBJECT_META_MARGIN + dir_entry_bytes(name);
        for c in d.contents() {
            if !replacing.contains(c) {
                if let Some(n) = self.get_inode(*c) {
                    total += dir_entry_bytes(n.name());
                }
            }
        }
        if total > MAX_OBJECT_BYTES {
            return Err(ENOSPC);
        }
        Ok(())
    }

    /// Create a node of `kind` under `parent`: all checks, insert, parent
    /// mtime/ctime, dirty marking. Returns the new attributes.
    fn make_node(
        &mut self,
        parent: u64,
        name: &OsStr,
        kind: FileType,
        perm: u16,
        uid: u32,
        gid: u32,
        data: &[u8],
    ) -> Result<FileAttr, c_int> {
        let parent_path = self.writable_dir(parent, uid, gid)?;
        self.check_new_name(parent, name)?;
        self.check_dir_room(parent, name.to_str().ok_or(EINVAL)?, &[])?;
        let path = Path::new(&parent_path)
            .join(name)
            .to_string_lossy()
            .to_string();
        let ino = self.insert_new(path, kind, perm, uid, gid, parent, data);
        self.touch(parent);
        self.mark_dirty(ino);
        Ok(*self.get_inode(ino).expect("just inserted").attrs())
    }

    pub fn op_getattr(&self, ino: u64) -> Result<FileAttr, c_int> {
        self.get_inode(ino).map(|n| *n.attrs()).ok_or(ENOENT)
    }

    pub fn op_lookup(&self, parent: u64, name: &OsStr) -> Result<FileAttr, c_int> {
        match self.get_inode(parent) {
            None => Err(ENOENT),
            Some(Inode::DirectoryInode(_)) => {
                let c = self.find_child(parent, name).ok_or(ENOENT)?;
                self.op_getattr(c)
            }
            Some(_) => Err(ENOTDIR),
        }
    }

    /// Directory entries from `offset` on ("." and ".." first).
    pub fn op_readdir(&self, ino: u64, offset: i64) -> Result<Vec<DirEntry>, c_int> {
        let d = match self.get_inode(ino) {
            None => return Err(ENOENT),
            Some(Inode::DirectoryInode(d)) => d,
            Some(_) => return Err(ENOTDIR),
        };
        let parent = if ino == ROOT_INO || d.parent == 0 {
            ino
        } else {
            d.parent
        };
        let mut all: Vec<(u64, FileType, String)> = vec![
            (ino, FileType::Directory, ".".into()),
            (parent, FileType::Directory, "..".into()),
        ];
        for c in &d.contents {
            if let Some(n) = self.get_inode(*c) {
                all.push((*c, n.attrs().kind, n.name().clone()));
            }
        }
        Ok(all
            .into_iter()
            .enumerate()
            .skip(offset.max(0) as usize)
            .map(|(i, (ino, kind, name))| (ino, i as i64 + 1, kind, name))
            .collect())
    }

    /// Check access for `open` with `flags`; returns a new file handle.
    pub fn op_open(&mut self, ino: u64, flags: i32, uid: u32, gid: u32) -> Result<u64, c_int> {
        let (read, write) = match flags & O_ACCMODE {
            O_RDONLY => (true, false),
            O_WRONLY => (false, true),
            O_RDWR => (true, true),
            _ => return Err(EINVAL),
        };
        let a = match self.get_inode(ino) {
            None => return Err(ENOENT),
            // The kernel follows symlinks itself.
            Some(Inode::LinkInode(_)) => return Err(ELOOP),
            Some(Inode::DirectoryInode(_)) if write => return Err(EISDIR),
            Some(n) => *n.attrs(),
        };
        let exec = flags & FMODE_EXEC != 0;
        if (read && !exec && !self.can_read(&a, uid, gid))
            || (write && !self.can_write(&a, uid, gid))
            || (exec && !self.can_execute(&a, uid, gid))
        {
            return Err(EACCES);
        }
        Ok(self.new_file_handle(read, write))
    }

    /// access(2): F_OK, or the R/W/X bits in `mask` (root passes R/W always).
    pub fn op_access(&self, ino: u64, mask: i32, uid: u32, gid: u32) -> Result<(), c_int> {
        let a = self.op_getattr(ino)?;
        let ok = (mask & libc::R_OK == 0 || self.can_read(&a, uid, gid))
            && (mask & libc::W_OK == 0 || self.can_write(&a, uid, gid))
            && (mask & libc::X_OK == 0 || self.can_execute(&a, uid, gid));
        if ok {
            Ok(())
        } else {
            Err(EACCES)
        }
    }

    pub fn op_read(&self, ino: u64, offset: u64, size: u32) -> Result<Vec<u8>, c_int> {
        match self.get_inode(ino) {
            None => Err(ENOENT),
            Some(Inode::FileInode(f)) => {
                let len = f.data.len() as u64;
                let start = offset.min(len) as usize;
                let end = offset.saturating_add(size as u64).min(len) as usize;
                Ok(f.data[start..end].to_vec())
            }
            Some(Inode::DirectoryInode(_)) => Err(EISDIR),
            Some(Inode::LinkInode(_)) => Err(EINVAL),
        }
    }

    pub fn op_readlink(&self, ino: u64) -> Result<Vec<u8>, c_int> {
        match self.get_inode(ino) {
            Some(Inode::LinkInode(l)) => Ok(l.target_path.as_bytes().to_vec()),
            Some(_) => Err(EINVAL),
            None => Err(ENOENT),
        }
    }

    fn file_mut(&mut self, ino: u64) -> Result<&mut FileInode, c_int> {
        match self.get_inode_mut(ino) {
            None => Err(ENOENT),
            Some(Inode::FileInode(f)) => Ok(f),
            Some(Inode::DirectoryInode(_)) => Err(EISDIR),
            Some(Inode::LinkInode(_)) => Err(EINVAL),
        }
    }

    /// Write `data` at `offset`; a gap past EOF is zero-filled.
    pub fn op_write(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<u32, c_int> {
        let end = offset.checked_add(data.len() as u64).ok_or(EFBIG)?;
        if end > MAX_FILE_BYTES {
            return Err(EFBIG);
        }
        let block_size = self.block_size;
        let f = self.file_mut(ino)?;
        if data.is_empty() {
            return Ok(0); // no extension, no mtime change, nothing to commit
        }
        let (offset, end) = (offset as usize, end as usize);
        if f.data.len() < end {
            f.data.resize(end, 0);
        }
        f.data[offset..end].copy_from_slice(data);
        let now = SystemTime::now();
        f.attrs.size = f.data.len() as u64;
        f.attrs.blocks = blocks_for(f.attrs.size, block_size);
        f.attrs.mtime = now;
        f.attrs.ctime = now;
        self.mark_dirty(ino);
        Ok(data.len() as u32)
    }

    /// Truncate or zero-extend the file to `size` bytes.
    pub fn op_truncate(&mut self, ino: u64, size: u64) -> Result<(), c_int> {
        if size > MAX_FILE_BYTES {
            return Err(EFBIG);
        }
        let block_size = self.block_size;
        let f = self.file_mut(ino)?;
        f.data.resize(size as usize, 0);
        let now = SystemTime::now();
        f.attrs.size = size;
        f.attrs.blocks = blocks_for(size, block_size);
        f.attrs.mtime = now;
        f.attrs.ctime = now;
        self.mark_dirty(ino);
        Ok(())
    }

    /// chmod/chown/truncate/utimes. Only the owner (or root) may change mode,
    /// group or set explicit times; only root may change the owner; size and
    /// "now" times need write permission (or ownership, for times). A size
    /// change through a write file handle `fh` (ftruncate) is always allowed.
    pub fn op_setattr(
        &mut self,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        fh: Option<u64>,
        req_uid: u32,
        req_gid: u32,
    ) -> Result<FileAttr, c_int> {
        let a = self.op_getattr(ino)?;
        let owner = req_uid == 0 || req_uid == a.uid;
        let writer = self.can_write(&a, req_uid, req_gid);
        if (mode.is_some() || gid.is_some_and(|g| g != a.gid)) && !owner {
            return Err(EPERM);
        }
        if uid.is_some_and(|u| u != a.uid) && req_uid != 0 {
            return Err(EPERM);
        }
        for t in [atime, mtime].iter().flatten() {
            match t {
                TimeOrNow::SpecificTime(_) if !owner => return Err(EPERM),
                TimeOrNow::Now if !owner && !writer => return Err(EACCES),
                _ => {}
            }
        }
        if let Some(s) = size {
            // ftruncate(2) on a descriptor opened for writing needs no permission check.
            let write_fh = fh.is_some_and(|f| f & FILE_HANDLE_WRITE_BIT != 0);
            if !writer && !write_fh {
                return Err(EACCES);
            }
            self.op_truncate(ino, s)?;
        }
        let node = self.get_inode_mut(ino).ok_or(ENOENT)?;
        let mut attrs = *node.attrs();
        let now = SystemTime::now();
        if let Some(m) = mode {
            attrs.perm = (m & 0o7777) as u16;
        }
        if let Some(u) = uid {
            attrs.uid = u;
        }
        if let Some(g) = gid {
            attrs.gid = g;
        }
        let resolve = |t: TimeOrNow| match t {
            TimeOrNow::Now => now,
            TimeOrNow::SpecificTime(t) => t,
        };
        if let Some(t) = atime {
            attrs.atime = resolve(t);
        }
        if let Some(t) = mtime {
            attrs.mtime = resolve(t);
        }
        attrs.ctime = now;
        node.set_attrs(attrs);
        self.mark_dirty(ino);
        Ok(attrs)
    }

    pub fn op_create(
        &mut self,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> Result<FileAttr, c_int> {
        let perm = (mode & !umask & 0o7777) as u16;
        self.make_node(parent, name, FileType::RegularFile, perm, uid, gid, b"")
    }

    pub fn op_mkdir(
        &mut self,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> Result<FileAttr, c_int> {
        let perm = (mode & !umask & 0o7777) as u16;
        self.make_node(parent, name, FileType::Directory, perm, uid, gid, b"")
    }

    pub fn op_symlink(
        &mut self,
        parent: u64,
        name: &OsStr,
        target: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<FileAttr, c_int> {
        // POSIX: the target is stored verbatim and never resolved here.
        let target = target.as_os_str().as_bytes();
        if target.is_empty() {
            return Err(ENOENT);
        }
        if target.len() > SYMLINK_MAX {
            return Err(ENAMETOOLONG);
        }
        if std::str::from_utf8(target).is_err() {
            return Err(EINVAL);
        }
        self.make_node(parent, name, FileType::Symlink, 0o777, uid, gid, target)
    }

    /// Detach `child` from directory `parent` and drop it (with its subtree).
    fn remove_entry(&mut self, parent: u64, child: u64) {
        let is_dir = matches!(self.get_inode(child), Some(Inode::DirectoryInode(_)));
        if let Some(Inode::DirectoryInode(p)) = self.get_inode_mut(parent) {
            p.contents.retain(|c| *c != child);
            if is_dir {
                p.num_links = p.num_links.saturating_sub(1).max(2);
                p.attrs.nlink = p.num_links;
            }
        }
        self.remove_subtree(child);
        self.touch(parent);
        self.mark_dirty(parent);
    }

    pub fn op_unlink(
        &mut self,
        parent: u64,
        name: &OsStr,
        uid: u32,
        gid: u32,
    ) -> Result<(), c_int> {
        self.writable_dir(parent, uid, gid)?;
        let child = self.find_child(parent, name).ok_or(ENOENT)?;
        if matches!(self.get_inode(child), Some(Inode::DirectoryInode(_))) {
            return Err(EISDIR);
        }
        self.remove_entry(parent, child);
        Ok(())
    }

    pub fn op_rmdir(&mut self, parent: u64, name: &OsStr, uid: u32, gid: u32) -> Result<(), c_int> {
        if name == "." {
            return Err(EINVAL);
        }
        if name == ".." {
            return Err(ENOTEMPTY);
        }
        self.writable_dir(parent, uid, gid)?;
        let child = self.find_child(parent, name).ok_or(ENOENT)?;
        match self.get_inode(child) {
            Some(Inode::DirectoryInode(d)) if !d.contents.is_empty() => return Err(ENOTEMPTY),
            Some(Inode::DirectoryInode(_)) => {}
            _ => return Err(ENOTDIR),
        }
        self.remove_entry(parent, child);
        Ok(())
    }

    /// True if `ino` is `ancestor` or lies below it.
    fn is_within(&self, mut ino: u64, ancestor: u64) -> bool {
        loop {
            if ino == ancestor {
                return true;
            }
            match self.get_inode(ino) {
                Some(n) if ino != ROOT_INO && n.parent() != 0 => ino = n.parent(),
                _ => return false,
            }
        }
    }

    /// Recompute stored paths below `ino` after it moved.
    fn repath(&mut self, ino: u64, path: String) {
        let children = match self.get_inode_mut(ino) {
            Some(n) => {
                n.set_path(path.clone());
                n.contents().clone()
            }
            None => return,
        };
        for c in children {
            let name = match self.get_inode(c) {
                Some(n) => n.name().clone(),
                None => continue,
            };
            self.repath(c, Path::new(&path).join(name).to_string_lossy().to_string());
        }
    }

    /// rename(2) without flags: an existing target is replaced if compatible
    /// (file over non-directory, directory over empty directory).
    pub fn op_rename(
        &mut self,
        parent: u64,
        name: &OsStr,
        new_parent: u64,
        new_name: &OsStr,
        uid: u32,
        gid: u32,
    ) -> Result<(), c_int> {
        self.writable_dir(parent, uid, gid)?;
        let new_parent_path = self.writable_dir(new_parent, uid, gid)?;
        let src = self.find_child(parent, name).ok_or(ENOENT)?;
        let new_s = new_name.to_str().ok_or(EINVAL)?;
        if new_s.is_empty() || new_s == "." || new_s == ".." || new_s.contains('/') {
            return Err(EINVAL);
        }
        if new_name.len() > NAME_MAX {
            return Err(ENAMETOOLONG);
        }
        let src_is_dir = matches!(self.get_inode(src), Some(Inode::DirectoryInode(_)));
        if src_is_dir && self.is_within(new_parent, src) {
            return Err(EINVAL);
        }
        let existing = self.find_child(new_parent, new_name);
        let replacing: Vec<u64> = existing
            .into_iter()
            .chain((parent == new_parent).then_some(src))
            .collect();
        self.check_dir_room(new_parent, new_s, &replacing)?;
        if let Some(dst) = existing {
            if dst == src {
                return Ok(());
            }
            match (src_is_dir, self.get_inode(dst)) {
                (true, Some(Inode::DirectoryInode(d))) if !d.contents.is_empty() => {
                    return Err(ENOTEMPTY)
                }
                (true, Some(Inode::DirectoryInode(_))) => {}
                (true, _) => return Err(ENOTDIR),
                (false, Some(Inode::DirectoryInode(_))) => return Err(EISDIR),
                (false, _) => {}
            }
            self.remove_entry(new_parent, dst);
        }
        // Mark the old parent chain before the move: afterwards `src` no longer leads there.
        self.mark_dirty(parent);
        if let Some(Inode::DirectoryInode(p)) = self.get_inode_mut(parent) {
            p.contents.retain(|c| *c != src);
            if src_is_dir && parent != new_parent {
                p.num_links = p.num_links.saturating_sub(1).max(2);
                p.attrs.nlink = p.num_links;
            }
        }
        if let Some(Inode::DirectoryInode(p)) = self.get_inode_mut(new_parent) {
            p.contents.push(src);
            if src_is_dir && parent != new_parent {
                p.num_links += 1;
                p.attrs.nlink = p.num_links;
            }
        }
        if let Some(n) = self.get_inode_mut(src) {
            n.set_parent(new_parent);
            n.set_name(new_s.to_string());
            let mut a = *n.attrs();
            a.ctime = SystemTime::now();
            n.set_attrs(a);
        }
        self.repath(
            src,
            Path::new(&new_parent_path)
                .join(new_name)
                .to_string_lossy()
                .to_string(),
        );
        self.touch(parent);
        self.touch(new_parent);
        self.mark_dirty(src);
        Ok(())
    }

    pub fn statfs_values(&self) -> StatfsValues {
        let bsize = CHUNK_SIZE as u64;
        let used: u64 = self
            .tree
            .values()
            .map(|n| n.data().len() as u64)
            .sum::<u64>()
            .div_ceil(bsize);
        let bfree = STATFS_BLOCKS.saturating_sub(used);
        StatfsValues {
            blocks: STATFS_BLOCKS,
            bfree,
            bavail: bfree,
            files: STATFS_FILES,
            ffree: STATFS_FILES.saturating_sub(self.tree.len() as u64),
            bsize: bsize as u32,
            namelen: NAME_MAX as u32,
            frsize: bsize as u32,
        }
    }
}

fn blocks_for(size: u64, block_size: u32) -> u64 {
    size.div_ceil(block_size as u64)
}

/// Classic owner/group/other permission check; root may do anything.
fn perm_allows(a: &FileAttr, req_uid: u32, req_gid: u32, bit: u16) -> bool {
    if req_uid == 0 {
        return true;
    }
    let perm = a.perm;
    let class = if req_uid == a.uid {
        perm >> 6
    } else if req_gid == a.gid {
        perm >> 3
    } else {
        perm
    };
    class & bit != 0
}

/// Accumulates blobs while walking the tree in `snapshot`.
struct SnapAcc<'a> {
    known: &'a HashSet<BlobId>,
    reachable: HashSet<BlobId>,
    new_blobs: Vec<Blob>,
    /// Enforce `MAX_OBJECT_BYTES` (false only for recovery snapshots).
    capped: bool,
}

impl SnapAcc<'_> {
    /// Record `b` as reachable; queue it for upload if not known and not queued yet.
    fn add(&mut self, b: Blob) {
        if self.reachable.insert(b.id.clone()) && !self.known.contains(&b.id) {
            self.new_blobs.push(b);
        }
    }
}

fn meta_from_attrs(a: &FileAttr) -> Meta {
    Meta {
        mode: a.perm & 0o7777,
        uid: a.uid,
        gid: a.gid,
        atime: time_to_pair(a.atime),
        mtime: time_to_pair(a.mtime),
        ctime: time_to_pair(a.ctime),
    }
}

/// SystemTime → (seconds since epoch, nanoseconds in [0, 1e9)), floor semantics.
/// Saturates at the ends of the i64 range instead of overflowing.
fn time_to_pair(t: SystemTime) -> (i64, u32) {
    let sat = |s: i128| i64::try_from(s).unwrap_or(if s < 0 { i64::MIN } else { i64::MAX });
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (sat(i128::from(d.as_secs())), d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let s = -i128::from(d.as_secs());
            if d.subsec_nanos() == 0 {
                (sat(s), 0)
            } else {
                (sat(s - 1), 1_000_000_000 - d.subsec_nanos())
            }
        }
    }
}

/// (seconds, nanoseconds) → SystemTime; nanoseconds are clamped below 1e9.
/// A time SystemTime cannot hold is a decode error.
fn time_from_pair((secs, nanos): (i64, u32)) -> Result<SystemTime, StoreError> {
    let nanos = Duration::from_nanos(nanos.min(999_999_999) as u64);
    let t = if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
    };
    t.and_then(|t| t.checked_add(nanos)).ok_or_else(|| {
        StoreError::Decode(format!(
            "time {secs}.{:09} is out of range",
            nanos.as_nanos()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dnsfs_rs::store::{chunk_data, BlobId, BlobStore, Kind};
    use std::collections::HashSet;

    #[derive(Debug, PartialEq)]
    struct Entry {
        kind: FileType,
        perm: u16,
        uid: u32,
        gid: u32,
        atime: SystemTime,
        mtime: SystemTime,
        ctime: SystemTime,
        content: Vec<u8>,
    }

    /// Walk from the root via `contents`, keyed by path built from names.
    fn dump(fs: &TreeFilesystem) -> BTreeMap<String, Entry> {
        fn walk(fs: &TreeFilesystem, ino: u64, path: String, out: &mut BTreeMap<String, Entry>) {
            let node = fs.get_inode(ino).expect("inode in tree");
            assert_eq!(*node.path(), path, "stored path matches walk path");
            assert_eq!(node.attrs().ino, ino);
            let a = node.attrs();
            let content = match node {
                Inode::FileInode(f) => f.data.clone(),
                Inode::LinkInode(l) => l.target_path.clone().into_bytes(),
                Inode::DirectoryInode(_) => Vec::new(),
            };
            out.insert(
                path.clone(),
                Entry {
                    kind: a.kind,
                    perm: a.perm,
                    uid: a.uid,
                    gid: a.gid,
                    atime: a.atime,
                    mtime: a.mtime,
                    ctime: a.ctime,
                    content,
                },
            );
            if let Inode::DirectoryInode(d) = node {
                for child in &d.contents {
                    let c = fs.get_inode(*child).expect("child in tree");
                    assert_eq!(c.parent(), ino);
                    let p = Path::new(&path)
                        .join(c.name())
                        .to_string_lossy()
                        .to_string();
                    walk(fs, *child, p, out);
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(fs, 1, "/".to_string(), &mut out);
        out
    }

    fn add_file(fs: &mut TreeFilesystem, parent: u64, name: &str, data: &[u8], mode: u16) -> u64 {
        let path = Path::new(fs.get_inode(parent).unwrap().path())
            .join(name)
            .to_string_lossy()
            .to_string();
        let ino = fs
            .create_inode(
                path,
                FileType::RegularFile,
                mode,
                0,
                1000,
                1000,
                parent,
                String::new(),
            )
            .inode_num();
        set_file_data(fs, ino, data);
        ino
    }

    fn set_file_data(fs: &mut TreeFilesystem, ino: u64, data: &[u8]) {
        let mut node = fs.get_inode(ino).unwrap().clone();
        node.set_data(data.to_vec()).unwrap();
        let mut a = *node.attrs();
        a.size = data.len() as u64;
        node.set_attrs(a);
        fs.set_inode(ino, node);
    }

    fn add_dir(fs: &mut TreeFilesystem, parent: u64, name: &str) -> u64 {
        let path = Path::new(fs.get_inode(parent).unwrap().path())
            .join(name)
            .to_string_lossy()
            .to_string();
        fs.create_inode(
            path,
            FileType::Directory,
            0o750,
            0,
            1000,
            1000,
            parent,
            String::new(),
        )
        .inode_num()
    }

    fn add_link(fs: &mut TreeFilesystem, parent: u64, name: &str, target: &str) -> u64 {
        let path = Path::new(fs.get_inode(parent).unwrap().path())
            .join(name)
            .to_string_lossy()
            .to_string();
        fs.create_symlink(
            path,
            0o777,
            target.len() as u64,
            1000,
            1000,
            parent,
            target.to_string(),
        )
        .inode_num()
    }

    fn store_of(snap: &dnsfs_rs::store::Snapshot) -> BlobStore {
        BlobStore {
            blobs: snap
                .new_blobs
                .iter()
                .map(|b| (b.id.clone(), b.bytes.clone()))
                .collect(),
        }
    }

    fn sample() -> (TreeFilesystem, u64) {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let big: Vec<u8> = (0..20 * 1024).map(|i| (i * 7 % 256) as u8).collect();
        add_file(&mut fs, 1, "empty", b"", 0o600);
        let big_ino = add_file(&mut fs, 1, "big", &big, 0o644);
        add_file(&mut fs, 1, "a.b", b"dots", 0o640);
        add_file(&mut fs, 1, "Upper", b"UP", 0o644);
        add_file(&mut fs, 1, "with space", b"sp ace", 0o755);
        add_file(&mut fs, 1, "üñí", "ünicode".as_bytes(), 0o644);
        let d1 = add_dir(&mut fs, 1, "d1");
        let d2 = add_dir(&mut fs, d1, "d2");
        add_file(&mut fs, d2, "deep", b"deep data", 0o644);
        add_link(&mut fs, d2, "up", "../x");
        add_link(&mut fs, 1, "abs", "/etc/passwd");
        (fs, big_ino)
    }

    #[test]
    fn empty_snapshot_then_load_roundtrip() {
        let mut fs = TreeFilesystem::empty(1234, 5678);
        assert!(fs.is_dirty());
        let snap = fs.snapshot(&HashSet::new()).unwrap();
        assert!(!fs.is_dirty());
        assert_eq!(snap.new_blobs.len(), 1);
        assert_eq!(snap.reachable.len(), 1);
        let root_id = BlobId {
            kind: Kind::Node,
            hash: snap.root.clone(),
        };
        assert!(snap.reachable.contains(&root_id));
        let loaded = TreeFilesystem::from_objects(&snap.root, &store_of(&snap)).unwrap();
        assert!(!loaded.is_dirty());
        let d = dump(&loaded);
        assert_eq!(d.len(), 1);
        let root = &d["/"];
        assert_eq!(root.kind, FileType::Directory);
        assert_eq!((root.perm, root.uid, root.gid), (0o755, 1234, 5678));
        assert_eq!(dump(&fs), d);
    }

    #[test]
    fn tree_roundtrip() {
        let (mut fs, _) = sample();
        let snap = fs.snapshot(&HashSet::new()).unwrap();
        let mut loaded = TreeFilesystem::from_objects(&snap.root, &store_of(&snap)).unwrap();
        assert_eq!(dump(&fs), dump(&loaded));
        assert_eq!(dump(&loaded)["/d1/d2/up"].content, b"../x");
        assert_eq!(dump(&loaded)["/big"].content.len(), 20 * 1024);
        // loaded tree snapshots to the same root without new blobs
        let again = loaded.snapshot(&snap.reachable).unwrap();
        assert_eq!(again.root, snap.root);
        assert!(again.new_blobs.is_empty());
        assert_eq!(again.reachable, snap.reachable);
        // new inode numbers continue after the highest assigned
        let max = *loaded.tree.keys().max().unwrap();
        let n = add_file(&mut loaded, 1, "new", b"n", 0o644);
        assert_eq!(n, max + 1);
    }

    #[test]
    fn unchanged_tree_snapshot_has_no_new_blobs() {
        let (mut fs, _) = sample();
        let first = fs.snapshot(&HashSet::new()).unwrap();
        // every reachable blob is uploaded exactly once
        let ids: HashSet<BlobId> = first.new_blobs.iter().map(|b| b.id.clone()).collect();
        assert_eq!(ids.len(), first.new_blobs.len());
        assert_eq!(ids, first.reachable);
        let second = fs.snapshot(&first.reachable).unwrap();
        assert_eq!(second.root, first.root);
        assert!(second.new_blobs.is_empty());
        assert_eq!(second.reachable, first.reachable);
    }

    #[test]
    fn cached_blobs_missing_from_known_are_reuploaded() {
        let (mut fs, _) = sample();
        let first = fs.snapshot(&HashSet::new()).unwrap();
        let second = fs.snapshot(&HashSet::new()).unwrap();
        assert_eq!(second.root, first.root);
        let a: HashSet<BlobId> = first.new_blobs.iter().map(|b| b.id.clone()).collect();
        let b: HashSet<BlobId> = second.new_blobs.iter().map(|b| b.id.clone()).collect();
        assert_eq!(a, b);
        for blob in &second.new_blobs {
            assert_eq!(dnsfs_rs::store::hash_bytes(&blob.bytes), blob.id.hash);
        }
    }

    #[test]
    fn modifying_one_file_changes_only_its_path() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let d1 = add_dir(&mut fs, 1, "d1");
        let d2 = add_dir(&mut fs, d1, "d2");
        let mut data: Vec<u8> = (0..20 * 1024).map(|i| (i % 251) as u8).collect();
        let f = add_file(&mut fs, d2, "f", &data, 0o644);
        add_file(&mut fs, d1, "other", b"other", 0o644);
        add_file(&mut fs, 1, "top", b"top", 0o644);
        let first = fs.snapshot(&HashSet::new()).unwrap();
        assert!(!fs.is_dirty());

        data[9000] ^= 0xff; // inside the second chunk
        set_file_data(&mut fs, f, &data);
        fs.mark_dirty(f);
        assert!(fs.is_dirty());
        let second = fs.snapshot(&first.reachable).unwrap();
        assert_ne!(second.root, first.root);

        let new_chunk = chunk_data(&data)[1].id.clone();
        let node_of = |fs: &TreeFilesystem, ino: u64| BlobId {
            kind: Kind::Node,
            hash: fs.hash_cache[&ino].clone(),
        };
        let expected: HashSet<BlobId> = [
            new_chunk,
            node_of(&fs, f),
            node_of(&fs, d2),
            node_of(&fs, d1),
            node_of(&fs, 1),
        ]
        .into_iter()
        .collect();
        let got: HashSet<BlobId> = second.new_blobs.iter().map(|b| b.id.clone()).collect();
        assert_eq!(got, expected);
        assert_eq!(second.new_blobs.len(), 5);
        // reachable still covers the unchanged blobs
        for c in chunk_data(&data) {
            assert!(second.reachable.contains(&c.id));
        }
        assert_eq!(second.reachable.len(), first.reachable.len());
        let mut store = store_of(&first);
        store.blobs.extend(store_of(&second).blobs);
        let loaded = TreeFilesystem::from_objects(&second.root, &store).unwrap();
        assert_eq!(dump(&loaded), dump(&fs));
    }

    /// Timestamps that SystemTime cannot hold are a decode error, not a panic.
    #[test]
    fn out_of_range_times_fail_load_cleanly() {
        use dnsfs_rs::store::encode_object;
        for t in [
            (i64::MIN, 0),
            (i64::MIN + 1, 999_999_999),
            (i64::MAX, 999_999_999),
        ] {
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
            let dmeta = Meta {
                mode: 0o755,
                ..meta
            };
            let entries = BTreeMap::from([("f".to_string(), file.id.hash.clone())]);
            let root = encode_object(&Object::Dir {
                v: 1,
                meta: dmeta,
                entries,
            })
            .unwrap();
            let store = BlobStore {
                blobs: [file, root.clone()]
                    .into_iter()
                    .map(|b| (b.id, b.bytes))
                    .collect(),
            };
            match TreeFilesystem::from_objects(&root.id.hash, &store) {
                Err(StoreError::Decode(m)) => assert!(m.contains("time"), "{m}"),
                // representable after all: it must round-trip
                Ok(mut fs) => {
                    let f = fs.find_child(1, OsStr::new("f")).unwrap();
                    assert_eq!(time_to_pair(fs.get_inode(f).unwrap().attrs().mtime), t);
                    fs.mark_dirty(f);
                    fs.snapshot(&HashSet::new()).unwrap();
                }
                Err(e) => panic!("{t:?}: {e}"),
            }
        }
    }

    #[test]
    fn missing_object_fails_load() {
        let (mut fs, _) = sample();
        let snap = fs.snapshot(&HashSet::new()).unwrap();
        let full = store_of(&snap);
        assert!(TreeFilesystem::from_objects(&"0".repeat(32), &full).is_err());
        for id in &snap.reachable {
            let mut s = BlobStore {
                blobs: full.blobs.clone(),
            };
            s.blobs.remove(id);
            assert!(
                TreeFilesystem::from_objects(&snap.root, &s).is_err(),
                "missing {:?}",
                id
            );
        }
        // corrupted bytes are rejected too
        let mut s = BlobStore {
            blobs: full.blobs.clone(),
        };
        let any_chunk = snap
            .reachable
            .iter()
            .find(|i| i.kind == Kind::Data)
            .unwrap();
        s.blobs.insert(any_chunk.clone(), b"AAAA".to_vec());
        assert!(TreeFilesystem::from_objects(&snap.root, &s).is_err());
    }

    #[test]
    fn oversized_dir_snapshot_errors() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        for i in 0..2000 {
            add_file(&mut fs, 1, &format!("{:040}", i), b"", 0o644);
        }
        assert!(matches!(
            fs.snapshot(&HashSet::new()),
            Err(StoreError::TooLarge(_))
        ));
        assert_eq!(fs.too_large_dir(), Some(true));
    }

    fn data_of(fs: &TreeFilesystem, ino: u64) -> Vec<u8> {
        fs.get_inode(ino).unwrap().data().clone()
    }

    fn child(fs: &TreeFilesystem, parent: u64, name: &str) -> Option<u64> {
        fs.find_child(parent, OsStr::new(name))
    }

    #[test]
    fn write_past_eof_zero_fills() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let f = add_file(&mut fs, 1, "f", b"abc", 0o644);
        assert_eq!(fs.op_write(f, 6, b"xy"), Ok(2));
        assert_eq!(data_of(&fs, f), b"abc\0\0\0xy");
        assert_eq!(fs.get_inode(f).unwrap().attrs().size, 8);
        // overwriting inside the file keeps the rest
        assert_eq!(fs.op_write(f, 1, b"Z"), Ok(1));
        assert_eq!(data_of(&fs, f), b"aZc\0\0\0xy");
        assert_eq!(fs.get_inode(f).unwrap().attrs().size, 8);
        // a write spanning EOF extends
        assert_eq!(fs.op_write(f, 7, b"123"), Ok(3));
        assert_eq!(data_of(&fs, f), b"aZc\0\0\0x123");
        // not a file
        let d = add_dir(&mut fs, 1, "d");
        assert_eq!(fs.op_write(d, 0, b"x"), Err(libc::EISDIR));
        assert_eq!(fs.op_write(999, 0, b"x"), Err(libc::ENOENT));
    }

    #[test]
    fn truncate_shorter_and_longer() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let f = add_file(&mut fs, 1, "f", b"hello world", 0o644);
        assert_eq!(fs.op_truncate(f, 5), Ok(()));
        assert_eq!(data_of(&fs, f), b"hello");
        assert_eq!(fs.get_inode(f).unwrap().attrs().size, 5);
        assert_eq!(fs.op_truncate(f, 8), Ok(()));
        assert_eq!(data_of(&fs, f), b"hello\0\0\0");
        assert_eq!(fs.get_inode(f).unwrap().attrs().size, 8);
        assert_eq!(fs.op_truncate(f, 0), Ok(()));
        assert!(data_of(&fs, f).is_empty());
        // the snapshot stores what was truncated
        let snap = fs.snapshot(&HashSet::new()).unwrap();
        let loaded = TreeFilesystem::from_objects(&snap.root, &store_of(&snap)).unwrap();
        assert_eq!(dump(&loaded)["/f"].content, b"");
        let d = add_dir(&mut fs, 1, "d");
        assert_eq!(fs.op_truncate(d, 0), Err(libc::EISDIR));
    }

    #[test]
    fn rmdir_nonempty_enotempty() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let d = fs
            .op_mkdir(1, OsStr::new("d"), 0o777, 0o022, 1000, 1000)
            .unwrap()
            .ino;
        assert_eq!(fs.get_inode(d).unwrap().attrs().perm, 0o755);
        assert_eq!(
            fs.op_mkdir(1, OsStr::new("d"), 0o755, 0, 1000, 1000)
                .map(|a| a.ino),
            Err(libc::EEXIST)
        );
        let f = add_file(&mut fs, d, "f", b"x", 0o644);
        assert_eq!(
            fs.op_rmdir(1, OsStr::new("d"), 1000, 1000),
            Err(libc::ENOTEMPTY)
        );
        assert_eq!(
            fs.op_rmdir(d, OsStr::new("f"), 1000, 1000),
            Err(libc::ENOTDIR)
        );
        assert_eq!(
            fs.op_rmdir(1, OsStr::new("nope"), 1000, 1000),
            Err(libc::ENOENT)
        );
        assert_eq!(fs.op_unlink(d, OsStr::new("f"), 1000, 1000), Ok(()));
        assert!(fs.get_inode(f).is_none());
        assert_eq!(fs.op_rmdir(1, OsStr::new("d"), 1000, 1000), Ok(()));
        assert!(fs.get_inode(d).is_none());
        assert_eq!(child(&fs, 1, "d"), None);
        assert!(fs.get_inode(1).unwrap().contents().is_empty());
        // unlink refuses directories
        fs.op_mkdir(1, OsStr::new("e"), 0o755, 0, 1000, 1000)
            .unwrap();
        assert_eq!(
            fs.op_unlink(1, OsStr::new("e"), 1000, 1000),
            Err(libc::EISDIR)
        );
        assert_eq!(
            fs.op_unlink(1, OsStr::new("nope"), 1000, 1000),
            Err(libc::ENOENT)
        );
    }

    #[test]
    fn mkdir_nlink_and_parent_times() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let before = fs.get_inode(1).unwrap().attrs().nlink;
        let old_mtime = UNIX_EPOCH;
        let mut a = *fs.get_inode(1).unwrap().attrs();
        a.mtime = old_mtime;
        a.ctime = old_mtime;
        fs.get_inode_mut(1).unwrap().set_attrs(a);
        let d = fs
            .op_mkdir(1, OsStr::new("d"), 0o755, 0, 1000, 1000)
            .unwrap();
        assert_eq!(d.kind, FileType::Directory);
        assert_eq!(d.nlink, 2);
        let root = *fs.get_inode(1).unwrap().attrs();
        assert_eq!(root.nlink, before + 1);
        assert!(root.mtime > old_mtime && root.ctime > old_mtime);
        fs.op_rmdir(1, OsStr::new("d"), 1000, 1000).unwrap();
        assert_eq!(fs.get_inode(1).unwrap().attrs().nlink, before);
    }

    #[test]
    fn rename_dir_updates_descendant_paths() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let a = add_dir(&mut fs, 1, "a");
        let b = add_dir(&mut fs, a, "b");
        add_file(&mut fs, b, "f", b"x", 0o644);
        let c = add_dir(&mut fs, 1, "c");
        fs.op_rename(1, OsStr::new("a"), c, OsStr::new("z"), 1000, 1000)
            .unwrap();
        let d = dump(&fs); // asserts stored paths match the walk
        assert!(d.contains_key("/c/z/b/f"));
        // the moved subtree can still be renamed by name
        fs.op_rename(b, OsStr::new("f"), 1, OsStr::new("g"), 1000, 1000)
            .unwrap();
        assert!(dump(&fs).contains_key("/g"));
        assert_eq!(
            fs.op_rename(1, OsStr::new("nope"), 1, OsStr::new("x"), 1000, 1000),
            Err(libc::ENOENT)
        );
    }

    /// Every mutation leaves the changed inode and all its ancestors (and the
    /// old parent of a moved/removed inode) without a cached hash.
    #[test]
    fn mutation_marks_ancestors_dirty() {
        let setup = || {
            let mut fs = TreeFilesystem::empty(1000, 1000);
            let a = add_dir(&mut fs, 1, "a");
            let b = add_dir(&mut fs, a, "b");
            let f = add_file(&mut fs, b, "f", b"data", 0o644);
            let other = add_dir(&mut fs, 1, "other");
            fs.snapshot(&HashSet::new()).unwrap();
            assert!(!fs.is_dirty());
            (fs, a, b, f, other)
        };
        let check = |fs: &TreeFilesystem, inos: &[u64], what: &str| {
            assert!(fs.is_dirty(), "{what}: tree not dirty");
            for i in inos {
                assert!(
                    !fs.hash_cache.contains_key(i),
                    "{what}: inode {i} still cached"
                );
            }
        };

        let (mut fs, a, b, f, _) = setup();
        fs.op_write(f, 0, b"X").unwrap();
        check(&fs, &[f, b, a, 1], "write");

        let (mut fs, a, b, f, _) = setup();
        fs.op_truncate(f, 1).unwrap();
        check(&fs, &[f, b, a, 1], "truncate");

        let (mut fs, a, b, f, _) = setup();
        fs.op_setattr(
            f,
            Some(0o600),
            None,
            None,
            None,
            None,
            None,
            None,
            1000,
            1000,
        )
        .unwrap();
        check(&fs, &[f, b, a, 1], "chmod");

        let (mut fs, a, b, _, _) = setup();
        fs.op_create(b, OsStr::new("new"), 0o644, 0, 1000, 1000)
            .unwrap();
        check(&fs, &[b, a, 1], "create");

        let (mut fs, a, b, _, _) = setup();
        fs.op_unlink(b, OsStr::new("f"), 1000, 1000).unwrap();
        check(&fs, &[b, a, 1], "unlink");

        let (mut fs, a, b, _, other) = setup();
        fs.op_rename(b, OsStr::new("f"), other, OsStr::new("g"), 1000, 1000)
            .unwrap();
        check(&fs, &[b, a, other, 1], "rename");

        let (mut fs, a, b, _, _) = setup();
        fs.op_symlink(b, OsStr::new("l"), Path::new("f"), 1000, 1000)
            .unwrap();
        check(&fs, &[b, a, 1], "symlink");

        let (mut fs, a, b, _, _) = setup();
        fs.op_mkdir(b, OsStr::new("m"), 0o755, 0, 1000, 1000)
            .unwrap();
        check(&fs, &[b, a, 1], "mkdir");

        let (mut fs, a, _, _, _) = setup();
        fs.op_unlink(
            fs.find_child(a, OsStr::new("b")).unwrap(),
            OsStr::new("f"),
            1000,
            1000,
        )
        .unwrap();
        fs.snapshot(&HashSet::new()).unwrap();
        fs.op_rmdir(a, OsStr::new("b"), 1000, 1000).unwrap();
        check(&fs, &[a, 1], "rmdir");

        // and the next snapshot reflects the change
        let (mut fs, _, _, f, _) = setup();
        let before = fs.snapshot(&HashSet::new()).unwrap().root;
        fs.op_write(f, 0, b"Y").unwrap();
        assert_ne!(fs.snapshot(&HashSet::new()).unwrap().root, before);
    }

    #[test]
    fn read_only_ops_do_not_mark_dirty() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let f = add_file(&mut fs, 1, "f", b"data", 0o644);
        fs.snapshot(&HashSet::new()).unwrap();
        assert_eq!(fs.op_read(f, 0, 100), Ok(b"data".to_vec()));
        assert_eq!(fs.op_read(f, 2, 100), Ok(b"ta".to_vec()));
        assert_eq!(fs.op_read(f, 100, 10), Ok(Vec::new()));
        assert!(!fs.is_dirty());
        // failed mutations do not either
        assert!(fs
            .op_mkdir(1, OsStr::new("f"), 0o755, 0, 1000, 1000)
            .is_err());
        assert!(fs.op_rmdir(1, OsStr::new("missing"), 1000, 1000).is_err());
        assert!(!fs.is_dirty());
    }

    #[test]
    fn zero_length_write_is_noop() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let f = add_file(&mut fs, 1, "f", b"abc", 0o644);
        fs.snapshot(&HashSet::new()).unwrap();
        assert_eq!(fs.op_write(f, 100, b""), Ok(0));
        assert_eq!(data_of(&fs, f), b"abc");
        assert_eq!(fs.get_inode(f).unwrap().attrs().size, 3);
        assert!(!fs.is_dirty());
        let d = add_dir(&mut fs, 1, "d");
        assert_eq!(fs.op_write(d, 0, b""), Err(libc::EISDIR));
    }

    #[test]
    fn ftruncate_on_write_handle_ignores_permission_bits() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let f = add_file(&mut fs, 1, "ro", b"hello", 0o444);
        // truncate(2) by path needs write permission
        assert_eq!(
            fs.op_setattr(f, None, None, None, Some(1), None, None, None, 1000, 1000)
                .map(|a| a.size),
            Err(libc::EACCES)
        );
        let read_fh = fs.new_file_handle(true, false);
        assert_eq!(
            fs.op_setattr(
                f,
                None,
                None,
                None,
                Some(1),
                None,
                None,
                Some(read_fh),
                1000,
                1000
            )
            .map(|a| a.size),
            Err(libc::EACCES)
        );
        // ftruncate(2) on an fd opened for writing succeeds
        let write_fh = fs.new_file_handle(false, true);
        assert_eq!(
            fs.op_setattr(
                f,
                None,
                None,
                None,
                Some(2),
                None,
                None,
                Some(write_fh),
                1000,
                1000
            )
            .map(|a| a.size),
            Ok(2)
        );
        assert_eq!(data_of(&fs, f), b"he");
    }

    #[test]
    fn statfs_values() {
        let s = TreeFilesystem::empty(1000, 1000).statfs_values();
        assert_eq!(s.bsize, 8192);
        assert_eq!(s.namelen, 255);
        assert!(s.blocks >= s.bfree && s.bfree >= s.bavail);
    }

    /// A file can grow to MAX_FILE_BYTES, and its object still encodes;
    /// past that, writes and truncates fail with EFBIG at once.
    #[test]
    fn file_size_limit_is_enforced_at_write_time() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let f = fs
            .op_create(1, OsStr::new("f"), 0o644, 0, 1000, 1000)
            .unwrap()
            .ino;
        assert_eq!(fs.op_write(f, 16 << 20, b"x"), Err(libc::EFBIG));
        assert_eq!(fs.op_truncate(f, 16 << 20), Err(libc::EFBIG));
        assert_eq!(fs.op_write(f, MAX_FILE_BYTES - 1, b"x"), Ok(1));
        assert_eq!(fs.op_write(f, MAX_FILE_BYTES, b"x"), Err(libc::EFBIG));
        assert_eq!(fs.op_write(f, MAX_FILE_BYTES - 1, b"xy"), Err(libc::EFBIG));
        assert_eq!(fs.op_truncate(f, MAX_FILE_BYTES + 1), Err(libc::EFBIG));
        assert_eq!(fs.get_inode(f).unwrap().attrs().size, MAX_FILE_BYTES);
        // extreme metadata makes the object as large as it gets
        let mut a = *fs.get_inode(f).unwrap().attrs();
        a.uid = u32::MAX;
        a.gid = u32::MAX;
        a.perm = 0o7777;
        a.atime = UNIX_EPOCH - Duration::from_secs(i64::MAX as u64 / 2);
        a.mtime = a.atime;
        a.ctime = a.atime;
        fs.get_inode_mut(f).unwrap().set_attrs(a);
        fs.mark_dirty(f);
        let snap = fs
            .snapshot(&HashSet::new())
            .expect("a maximum-size file fits");
        let loaded = TreeFilesystem::from_objects(&snap.root, &store_of(&snap)).unwrap();
        assert_eq!(dump(&loaded)["/f"].content.len() as u64, MAX_FILE_BYTES);
    }

    /// Creating an entry that would push a directory object past the size
    /// limit fails with ENOSPC; the directory stays committable.
    #[test]
    fn dir_entry_budget_is_enforced_at_create_time() {
        for name_char in ['n', '\u{1}'] {
            let mut fs = TreeFilesystem::empty(1000, 1000);
            let d = fs
                .op_mkdir(1, OsStr::new("d"), 0o755, 0, 1000, 1000)
                .unwrap()
                .ino;
            let name = |i: usize, c: char| format!("{i:05}{}", c.to_string().repeat(250));
            let mut n = 0;
            let err = loop {
                match fs.op_create(d, OsStr::new(&name(n, name_char)), 0o644, 0, 1000, 1000) {
                    Ok(_) => n += 1,
                    Err(e) => break e,
                }
                assert!(n < 5000, "no ENOSPC after {n} entries");
            };
            assert_eq!(err, libc::ENOSPC);
            assert!(n > 0);
            assert_eq!(fs.get_inode(d).unwrap().contents().len(), n);
            // the other entry kinds and renames into the full dir are refused too
            assert_eq!(
                fs.op_mkdir(d, OsStr::new(&name(n, name_char)), 0o755, 0, 1000, 1000)
                    .map(|_| ()),
                Err(libc::ENOSPC)
            );
            assert_eq!(
                fs.op_symlink(
                    d,
                    OsStr::new(&name(n, name_char)),
                    Path::new("t"),
                    1000,
                    1000
                )
                .map(|_| ()),
                Err(libc::ENOSPC)
            );
            fs.op_create(1, OsStr::new("outside"), 0o644, 0, 1000, 1000)
                .unwrap();
            assert_eq!(
                fs.op_rename(
                    1,
                    OsStr::new("outside"),
                    d,
                    OsStr::new(&name(n, name_char)),
                    1000,
                    1000
                ),
                Err(libc::ENOSPC)
            );
            // replacing an entry, or renaming inside the dir to a name of the same length, is fine
            assert_eq!(
                fs.op_rename(
                    1,
                    OsStr::new("outside"),
                    d,
                    OsStr::new(&name(0, name_char)),
                    1000,
                    1000
                ),
                Ok(())
            );
            assert_eq!(
                fs.op_rename(
                    d,
                    OsStr::new(&name(1, name_char)),
                    d,
                    OsStr::new(&name(n, name_char)),
                    1000,
                    1000
                ),
                Ok(())
            );
            fs.snapshot(&HashSet::new())
                .expect("the full directory still encodes");
            // removing an entry makes room again
            fs.op_unlink(d, OsStr::new(&name(2, name_char)), 1000, 1000)
                .unwrap();
            fs.op_create(d, OsStr::new(&name(2, name_char)), 0o644, 0, 1000, 1000)
                .unwrap();
            fs.snapshot(&HashSet::new()).unwrap();
        }
    }

    #[test]
    fn overlong_symlink_target_is_enametoolong() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let long = "a".repeat(SYMLINK_MAX + 1);
        assert_eq!(
            fs.op_symlink(1, OsStr::new("l"), Path::new(&long), 1000, 1000)
                .map(|_| ()),
            Err(libc::ENAMETOOLONG)
        );
        let ok = "a".repeat(SYMLINK_MAX);
        assert_eq!(
            fs.op_symlink(1, OsStr::new("l"), Path::new(&ok), 1000, 1000)
                .unwrap()
                .size,
            SYMLINK_MAX as u64
        );
    }

    /// The recovery backstop: a tree holding an object over the limit (built
    /// directly, bypassing the checks) still snapshots without the cap.
    #[test]
    fn uncapped_snapshot_encodes_oversized_objects() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        for i in 0..2000 {
            add_file(&mut fs, 1, &format!("{:040}", i), b"", 0o644);
        }
        assert!(matches!(
            fs.snapshot(&HashSet::new()),
            Err(StoreError::TooLarge(_))
        ));
        let snap = fs.snapshot_uncapped(&HashSet::new()).unwrap();
        let root = snap
            .new_blobs
            .iter()
            .find(|b| b.id.hash == snap.root)
            .unwrap();
        assert!(root.bytes.len() > dnsfs_rs::store::MAX_OBJECT_BYTES);
        let loaded = TreeFilesystem::from_objects(&snap.root, &store_of(&snap)).unwrap();
        assert_eq!(loaded.get_inode(1).unwrap().contents().len(), 2000);
        // and the capped snapshot still refuses it afterwards
        fs.mark_dirty(1);
        assert!(matches!(
            fs.snapshot(&HashSet::new()),
            Err(StoreError::TooLarge(_))
        ));
    }

    /// Names and symlink targets are stored as UTF-8 strings: other bytes are
    /// refused (EINVAL) instead of being stored lossily.
    #[test]
    fn non_utf8_names_and_targets_are_einval() {
        use std::os::unix::ffi::OsStrExt;
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let bad = OsStr::from_bytes(b"a\xff");
        // a name that a lossy conversion of `bad` would collide with
        fs.op_create(1, OsStr::new("a\u{fffd}"), 0o644, 0, 1000, 1000)
            .unwrap();
        assert_eq!(fs.op_lookup(1, bad).map(|_| ()), Err(libc::ENOENT));
        assert_eq!(fs.find_child(1, bad), None);
        assert_eq!(
            fs.op_create(1, bad, 0o644, 0, 1000, 1000).map(|_| ()),
            Err(libc::EINVAL)
        );
        assert_eq!(
            fs.op_create(1, OsStr::from_bytes(b"b\xff"), 0o644, 0, 1000, 1000)
                .map(|_| ()),
            Err(libc::EINVAL)
        );
        assert_eq!(
            fs.op_mkdir(1, OsStr::from_bytes(b"b\xff"), 0o755, 0, 1000, 1000)
                .map(|_| ()),
            Err(libc::EINVAL)
        );
        assert_eq!(
            fs.op_symlink(1, OsStr::from_bytes(b"b\xff"), Path::new("t"), 1000, 1000)
                .map(|_| ()),
            Err(libc::EINVAL)
        );
        let bad_target = Path::new(OsStr::from_bytes(b"t\xfe\xff"));
        assert_eq!(
            fs.op_symlink(1, OsStr::new("l"), bad_target, 1000, 1000)
                .map(|_| ()),
            Err(libc::EINVAL)
        );
        assert_eq!(
            fs.op_rename(
                1,
                OsStr::new("a\u{fffd}"),
                1,
                OsStr::from_bytes(b"c\xff"),
                1000,
                1000
            ),
            Err(libc::EINVAL)
        );
        let names: Vec<String> = fs
            .op_readdir(1, 2)
            .unwrap()
            .into_iter()
            .map(|e| e.3)
            .collect();
        assert_eq!(names, vec!["a\u{fffd}".to_string()]);
    }

    #[test]
    fn symlink_target_is_literal() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        let l = add_link(&mut fs, 1, "l", "../x");
        match fs.get_inode(l).unwrap() {
            Inode::LinkInode(li) => assert_eq!(li.target_path, "../x"),
            _ => panic!("not a link"),
        }
        assert_eq!(fs.get_inode(l).unwrap().attrs().size, 4);
    }
}
