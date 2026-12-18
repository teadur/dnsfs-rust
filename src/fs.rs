use log::{info,debug,error,warn};
use crate::inode::{Inode, DirectoryInode, FileInode, LinkInode, InodeTrait};
use std::env;
use std::path::Path;
use std::ffi::OsStr;
use libc::c_int;
use libc::{EBADF, EPERM, EACCES, S_ISGID, ENOENT, ENOSYS, EINVAL, EEXIST};
use libc::{W_OK, R_OK, X_OK, O_RDONLY, O_WRONLY, O_RDWR, O_ACCMODE};
use std::time::{SystemTime, Duration};
use fuser::{TimeOrNow, FileAttr, FileType, Filesystem, Request, ReplyAttr, ReplyData, ReplyEntry, ReplyDirectory, ReplyEmpty, ReplyOpen, ReplyWrite, ReplyCreate, MountOption, ReplyStatfs};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::UNIX_EPOCH;
use crate::store::{
    chunk_data, decode_chunk, decode_object, encode_object, Blob, BlobId, BlobStore, Hash, Kind,
    Meta, Object, Snapshot, StoreError, CHUNK_SIZE,
};

const FILE_HANDLE_READ_BIT: u64 = 1 << 63;
const FILE_HANDLE_WRITE_BIT: u64 = 1 << 62;

const FMODE_EXEC: i32 = 0x20;

const ROOT_INO: u64 = 1;
/// Preferred I/O size reported in `st_blksize` (one data chunk).
const BLKSIZE: u32 = CHUNK_SIZE as u32;
const OBJECT_VERSION: u8 = 1;

#[derive(Debug)]
pub struct TreeFilesystem {
    tree: BTreeMap<u64, Inode>, 
    cur_inode: u64,
    block_size: u32,
    file_handles: BTreeMap<u64, u64>,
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
            file_handles: BTreeMap::new(),
            hash_cache: HashMap::new(),
            chunk_cache: HashMap::new(),
        }
    }

    pub fn new(contents: &BTreeMap<String, String>) -> TreeFilesystem {
        let mut fs = TreeFilesystem::empty(1000, 1000);

        for (name, data) in contents {
            let _ = fs.create_inode(name.clone(), FileType::RegularFile, 0o644, data.to_string().len() as u64, 1000, 1000, 1, data.to_string());
        }
        dbg!(fs.tree.clone());
        fs
    }

    /// A filesystem holding only the root directory (ino 1, mode 0o755).
    pub fn empty(uid: u32, gid: u32) -> Self {
        let mut fs = TreeFilesystem::blank();
        let _ = fs.create_inode("/".to_string(), FileType::Directory, 0o755, 0, uid, gid, 0, "".to_string());
        fs
    }

}

// Object (DNS backend) API; callers arrive with the backend/mount wiring.
#[allow(dead_code)]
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
    fn load_node(&mut self, hash: &Hash, store: &BlobStore, path: String, name: String, parent: u64) -> Result<u64, StoreError> {
        let obj = decode_object(&store.get(&BlobId { kind: Kind::Node, hash: hash.clone() })?)?;
        self.cur_inode += 1;
        let ino = self.cur_inode;
        let inode = match obj {
            Object::File { meta, size, chunks, .. } => {
                let mut data = Vec::with_capacity(size.min(64 << 20) as usize);
                for c in &chunks {
                    data.extend(decode_chunk(&store.get(&BlobId { kind: Kind::Data, hash: c.clone() })?)?);
                }
                if data.len() as u64 != size {
                    return Err(StoreError::Decode(format!("file {hash}: size {size} but chunks hold {}", data.len())));
                }
                self.chunk_cache.insert(ino, chunks);
                let attrs = self.attrs_from_meta(ino, FileType::RegularFile, &meta, size, 1);
                Inode::FileInode(FileInode { inode_num: ino, attrs, path, data, num_links: 1, name, parent })
            }
            Object::Symlink { meta, target, .. } => {
                let attrs = self.attrs_from_meta(ino, FileType::Symlink, &meta, target.len() as u64, 1);
                Inode::LinkInode(LinkInode { inode_num: ino, attrs, path, name, parent, num_links: 1, target_path: target })
            }
            Object::Dir { meta, entries, .. } => {
                // Insert the dir first so children can refer to it, then fill in contents.
                let attrs = self.attrs_from_meta(ino, FileType::Directory, &meta, 0, 2);
                self.set_inode(ino, Inode::DirectoryInode(DirectoryInode {
                    inode_num: ino, attrs, path: path.clone(), contents: Vec::new(), num_links: 2, parent, name,
                }));
                let mut contents = Vec::with_capacity(entries.len());
                let mut subdirs = 0;
                for (child_name, child_hash) in &entries {
                    if child_name.is_empty() || child_name == "." || child_name == ".." || child_name.contains('/') || child_name.contains('\0') {
                        return Err(StoreError::Decode(format!("dir {hash}: invalid entry name {child_name:?}")));
                    }
                    let child_path = Path::new(&path).join(child_name).to_string_lossy().to_string();
                    let child = self.load_node(child_hash, store, child_path, child_name.clone(), ino)?;
                    if matches!(self.get_inode(child), Some(Inode::DirectoryInode(_))) {
                        subdirs += 1;
                    }
                    contents.push(child);
                }
                let Some(Inode::DirectoryInode(mut d)) = self.tree.remove(&ino) else { unreachable!() };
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

    fn attrs_from_meta(&self, ino: u64, kind: FileType, meta: &Meta, size: u64, nlink: u32) -> FileAttr {
        let ctime = time_from_pair(meta.ctime);
        FileAttr {
            ino,
            size,
            blocks: (size + self.block_size as u64 - 1) / self.block_size as u64,
            atime: time_from_pair(meta.atime),
            mtime: time_from_pair(meta.mtime),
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
        }
    }

    /// Serialise the tree. Only inodes without a cached hash are re-encoded;
    /// blobs whose id is absent from `known` are (re)produced in `new_blobs`.
    pub fn snapshot(&mut self, known: &HashSet<BlobId>) -> Result<Snapshot, StoreError> {
        let mut acc = SnapAcc { known, reachable: HashSet::new(), new_blobs: Vec::new() };
        let root = self.snap_node(ROOT_INO, &mut acc)?;
        Ok(Snapshot { root, reachable: acc.reachable, new_blobs: acc.new_blobs })
    }

    fn snap_node(&mut self, ino: u64, acc: &mut SnapAcc) -> Result<Hash, StoreError> {
        let node = self.tree.get(&ino)
            .ok_or_else(|| StoreError::Decode(format!("inode {ino} missing from tree")))?;
        let meta = meta_from_attrs(node.attrs());
        // Children first: their hashes go into this dir's object, and every
        // descendant blob must land in `reachable` even when unchanged.
        let obj = match node {
            Inode::FileInode(f) => {
                let all_known = |hs: &Vec<Hash>| {
                    hs.iter().all(|h| acc.known.contains(&BlobId { kind: Kind::Data, hash: h.clone() }))
                };
                let chunks = match self.chunk_cache.get(&ino).filter(|hs| all_known(hs)) {
                    Some(hs) => {
                        for h in hs {
                            acc.reachable.insert(BlobId { kind: Kind::Data, hash: h.clone() });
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
                Object::File { v: OBJECT_VERSION, meta, size: f.data.len() as u64, chunks }
            }
            Inode::LinkInode(l) => Object::Symlink { v: OBJECT_VERSION, meta, target: l.target_path.clone() },
            Inode::DirectoryInode(d) => {
                let children = d.contents.clone();
                let mut entries = BTreeMap::new();
                for child in children {
                    let h = self.snap_node(child, acc)?;
                    let name = self.tree.get(&child).map(|c| c.name().clone()).unwrap_or_default();
                    if entries.insert(name.clone(), h).is_some() {
                        return Err(StoreError::Decode(format!("duplicate entry {name:?} in inode {ino}")));
                    }
                }
                Object::Dir { v: OBJECT_VERSION, meta, entries }
            }
        };
        if let Some(h) = self.hash_cache.get(&ino) {
            let id = BlobId { kind: Kind::Node, hash: h.clone() };
            if acc.known.contains(&id) {
                acc.reachable.insert(id);
                return Ok(h.clone());
            }
        }
        let blob = encode_object(&obj)?;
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

    /// True iff some inode lacks a cached hash, i.e. the root's hash is not cached.
    pub fn is_dirty(&self) -> bool {
        !self.hash_cache.contains_key(&ROOT_INO)
    }
}

impl TreeFilesystem {    
    fn create_inode(&mut self, path: String, ino_type: FileType, mode: u16, size: u64, uid: u32, gid: u32, parent: u64, data: String) -> &Inode {
        let curtime = SystemTime::now();
        self.cur_inode += 1;
        let attr = FileAttr{
            ino: self.cur_inode,
            size: size,
            blocks: (size + self.block_size as u64 - 1) / self.block_size as u64,
            atime: curtime,
            mtime: curtime,
            ctime: curtime,
            crtime: curtime,
            kind: ino_type,
            perm: mode,
            nlink: 1,
            uid: uid,
            gid: gid,
            rdev: 0,
            flags: 0,
            blksize: BLKSIZE,
        };

        let mut name = path.clone();
        if path != "/" {
            name = Path::new(&path).file_name().unwrap().to_str().unwrap().to_string();
        }
        let inode: Inode = match ino_type {
            FileType::RegularFile => 
                Inode::FileInode(FileInode{
                    inode_num: self.cur_inode,
                    attrs: attr,
                    path: path.clone(),
                    data: data.clone().into(),
                    num_links: attr.nlink,
                    parent: parent,
                    name: name,
                }),
            FileType::Directory =>
                Inode::DirectoryInode(DirectoryInode{
                    inode_num: self.cur_inode,
                    attrs: attr,
                    path: path.clone(),
                    contents: Vec::new(),
                    num_links: attr.nlink,
                    parent: parent,
                    name: name,
                }),
            _ => todo!(),
        };

        // Update the contents of the parent here!
        if self.cur_inode != 1 {
            let mut parent_inode = self.get_inode(parent).unwrap().clone();
            let mut pcontents = parent_inode.contents().clone();
            pcontents.push(self.cur_inode);
            parent_inode.set_contents(pcontents);
            self.set_inode(parent_inode.inode_num(), parent_inode);
        }

        self.set_inode(self.cur_inode, inode);
        self.get_inode(self.cur_inode).unwrap()
    }

    fn create_symlink(&mut self, path: String, mode: u16, size: u64, uid: u32, gid: u32, parent: u64, target_path: String) -> &Inode {
        let curtime = SystemTime::now();
        self.cur_inode += 1;
        let attr = FileAttr{
            ino: self.cur_inode,
            size: size,
            blocks: (size + self.block_size as u64 - 1) / self.block_size as u64,
            atime: curtime,
            mtime: curtime,
            ctime: curtime,
            crtime: curtime,
            kind: FileType::Symlink,
            perm: mode,
            nlink: 1,
            uid: uid,
            gid: gid,
            rdev: 0,
            flags: 0,
            blksize: BLKSIZE,
        };

        let mut name = path.clone();
        if path != "/" {
            name = Path::new(&path).file_name().unwrap().to_str().unwrap().to_string();
        }

        let inode = Inode::LinkInode(LinkInode{
            inode_num: self.cur_inode,
            attrs: attr,
            path: path.clone(),
            num_links: attr.nlink,
            parent: parent,
            name: name,
            target_path: target_path,
        });

        // Update the contents of the parent here!
        if self.cur_inode != 1 {
            let mut parent_inode = self.get_inode(parent).unwrap().clone();
            let mut pcontents = parent_inode.contents().clone();
            pcontents.push(self.cur_inode);
            parent_inode.set_contents(pcontents);
            self.set_inode(parent_inode.inode_num(), parent_inode);
        }

        self.set_inode(self.cur_inode, inode);
        self.get_inode(self.cur_inode).unwrap()
    }

    fn remove_inode(&mut self, ino: u64) {
        info!("remove_inode(ino={})",ino);
        self.tree.remove(&ino);
    }

    fn set_inode(&mut self, ino: u64, inode_data: Inode) {
        self.tree.insert(ino, inode_data);
    }

    fn get_inode(&self, ino: u64) -> Option<&Inode> {
        self.tree.get(&ino)
    }

    fn get_inode_by_path(&self, path: String) -> Option<&Inode> {
        for (_ino_num, ino_data) in &self.tree {
            if path == *ino_data.path() {
                return Some(ino_data);
            }
        }
        return None;
    }

    fn allocate_file_handle(&mut self, ino: u64, can_read: bool, can_write: bool) -> u64 {
        let fh_num: u64;
        if let Some(curfh) = self.file_handles.get(&ino) {
            fh_num = curfh + 1;
        } else {
            fh_num = 1;
        }
        info!("allocate_file_handle: ino={}, fh_num={}", ino, fh_num);


        let mut fh = fh_num;
        // panic if we have run out of file handles
        assert!(fh < FILE_HANDLE_READ_BIT.min(FILE_HANDLE_WRITE_BIT));

        self.file_handles.insert(ino, fh_num);

        if can_read {
            fh |= FILE_HANDLE_READ_BIT;
        }
        if can_write {
            fh |= FILE_HANDLE_WRITE_BIT;
        }
        fh
    }

    fn release_file_handle(&mut self, ino: u64) {
        let fh_num = self.file_handles.get(&ino).unwrap();
        info!("release_file_handle: ino={}, fh_num={}", &ino, fh_num - 1);
        if fh_num.clone() != 0 {
            self.file_handles.insert(ino, fh_num - 1);
        }
    }

    fn can_read(&self, mode: u16, uid: u32, gid: u32, req_uid: u32, req_gid: u32) -> bool {
        let is_owner = req_uid == uid;
        let is_in_grp = req_gid == gid;

        // Check octal permissions
        let can_owner_read = mode & 0o400 != 0;
        let can_grp_read = mode & 0o040 != 0;
        let can_other_read = mode & 0o004 != 0;

        if (can_owner_read && is_owner) || (can_grp_read && is_in_grp) || can_other_read || (req_uid == 0 && req_gid == 0) {
            return true;
        }
        false
    }

    fn can_write(&self, mode: u16, uid: u32, gid: u32, req_uid: u32, req_gid: u32) -> bool {
        let is_owner = req_uid == uid;
        let is_in_grp = req_gid == gid;

        // Check octal permissions
        let can_owner_write = mode & 0o200 != 0;
        let can_grp_write = mode & 0o020 != 0;
        let can_other_write = mode & 0o002 != 0;

        if (can_owner_write && is_owner) || (can_grp_write && is_in_grp) || can_other_write || (req_uid == 0 && req_gid == 0) {
            return true;
        }
        false
    }

    fn can_execute(&self, mode: u16, uid: u32, gid: u32, req_uid: u32, req_gid: u32) -> bool {
        let is_owner = req_uid == uid;
        let is_in_grp = req_gid == gid;

        // Check octal permissions
        let can_owner_exec = mode & 0o100 != 0;
        let can_grp_exec = mode & 0o010 != 0;
        let can_other_exec = mode & 0o001 != 0;

        if (can_owner_exec && is_owner) || (can_grp_exec && is_in_grp) || can_other_exec || (req_uid == 0 && req_gid == 0) {
            return true;
        }
        false
    }

}

/// Accumulates blobs while walking the tree in `snapshot`.
struct SnapAcc<'a> {
    known: &'a HashSet<BlobId>,
    reachable: HashSet<BlobId>,
    new_blobs: Vec<Blob>,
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
fn time_to_pair(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            if d.subsec_nanos() == 0 {
                (-(d.as_secs() as i64), 0)
            } else {
                (-(d.as_secs() as i64) - 1, 1_000_000_000 - d.subsec_nanos())
            }
        }
    }
}

fn time_from_pair((secs, nanos): (i64, u32)) -> SystemTime {
    let nanos = Duration::from_nanos(nanos.min(999_999_999) as u64);
    if secs >= 0 {
        UNIX_EPOCH + Duration::from_secs(secs as u64) + nanos
    } else {
        UNIX_EPOCH - Duration::from_secs(secs.unsigned_abs()) + nanos
    }
}

impl Filesystem for TreeFilesystem {
    fn getattr(&mut self, __req: &Request, ino: u64, reply: ReplyAttr) {
        info!("getattr(ino={})", ino);
        let attrs = match self.get_inode(ino) {
            Some(a) => *a.attrs(),
            None => {
                reply.error(ENOENT);
                return;
            },
        };
        let ttl = Duration::from_secs(1);
        reply.attr(&ttl, &attrs);
    }

    fn readdir(&mut self, _req: &Request, ino: u64, fh: u64, offset: i64, mut reply: ReplyDirectory) {
        info!("readdir(ino={}, fh={}, offset={})", ino, fh, offset);
        // TODO: Add permissions checks to readdir. 
        // Must have execute on dir for either owner (and be owner), group (and be in group), or
        // other 
        //TODO: Fix this by inferring . and .. based upon tree
        let dir_inode = self.get_inode(ino).unwrap();//match self.get_inode(ino).unwrap() {
        //dbg!(dir_inode);
        let dir_contents = dir_inode.contents().clone();
        if offset == 0 {
            let _ = reply.add(dir_inode.inode_num(), 0, FileType::Directory, &Path::new("."));
            let _ = reply.add(dir_inode.inode_num(), 1, FileType::Directory, &Path::new(".."));

            for (idx, cur_ino) in dir_contents.iter().skip(offset as usize).enumerate() {
                let ino_data = match self.get_inode(*cur_ino) {
                    Some(a) => a.clone(),
                    None => todo!(),
                };
                //dbg!(ino_data.clone());
                info!("\tkey={}, inode={}, offset={}", ino_data.name(), ino_data.inode_num(), offset);
                let _ = reply.add(ino_data.inode_num(), (idx as i64) + 2, ino_data.attrs().kind, &Path::new(ino_data.name()));
            }
        }
        reply.ok();
    }

    fn lookup(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEntry) {
        info!("lookup(parent={}, name={})", parent, name.to_string_lossy());

        let parent_ino = match self.get_inode(parent) {
            Some(a) => match a {
                Inode::FileInode(ref b) => Inode::FileInode(b.clone()),
                Inode::DirectoryInode(ref c) => Inode::DirectoryInode(c.clone()),
		Inode::LinkInode(ref c) => Inode::LinkInode(c.clone()),
            },
            None => {
                info!("Could not find parent during lookup");
                reply.error(ENOENT);
                return;
            },
        };

        //TODO Add permissions check here

        for child_ino in parent_ino.contents() {
            let child = match self.get_inode(*child_ino) {
                Some(a) => a.clone(),
                None => continue,
            };

            if *child.name() == name.to_string_lossy() {
                let ttl = Duration::from_secs(1);
                reply.entry(&ttl, child.attrs(), 0);
                return;
            }
        }
        reply.error(ENOENT);
    }

    fn read(&mut self, req: &Request, ino: u64, fh: u64, offset: i64, size: u32, flags: i32, _lock: Option<u64>, reply: ReplyData) {
        info!("read(ino={}, fh={}, offset={}, size={}, flags={})", ino, fh, offset, size, flags);

        // Symlinks are never read here: the kernel resolves them via readlink.
        let ino_data = match self.get_inode(ino) {
            Some(a) => a.clone(),
            None => {
                info!("EPERM");
                reply.error(EPERM);
                return;
            },
        };


        if self.can_read(ino_data.attrs().perm, ino_data.attrs().uid, ino_data.attrs().gid, req.uid(), req.gid()) {
            let file_data = ino_data.data().as_slice();
            let mut end = (offset + (size as i64)) as usize;
            if (file_data.len()) < end   {
                end = file_data.len();
            }
            reply.data(&file_data[(offset as usize)..end]);
        } else {
            reply.error(EACCES);
            info!("Can't read")
        }
    }

    fn open(&mut self, req: &Request, inode: u64, flags: i32, reply: ReplyOpen) {
        info!("Open started");
        let acc = flags & O_ACCMODE;
        let mut mode: c_int;

        let (read_allowed, write_allowed, exec_allowed) = match acc {
            O_RDONLY => {
                let r = true;
                mode = R_OK;
                // This is undefined behavior; so we bail
                if flags & libc::O_TRUNC != 0 {
                    reply.error(EACCES);
                    return;
                }
                if flags & FMODE_EXEC != 0{
                    mode = X_OK;
                }
                (r, false, false)
            },
            O_WRONLY => {
                mode = W_OK;
                (false, true, false)
            },
            O_RDWR => {
                mode = R_OK | W_OK;
                (true, true, false)
            },
            _ => {
                reply.error(EINVAL);
                return;
            }
        };

        info!("open(inode={}, flags={}, mode={}, acc={})", inode, flags, mode, acc);

        let ino_data = match self.get_inode(inode) {
            Some(Inode::LinkInode(_)) => {
                // The kernel follows symlinks itself; opening the link inode is O_PATH-like.
                reply.error(libc::ELOOP);
                return;
            },
            Some(a) => a.clone(),
            None => {
                reply.error(ENOSYS);
                return;
            },
        };

        let mut perms_match = true;
        if read_allowed {
            if !self.can_read(ino_data.attrs().perm, ino_data.attrs().uid, ino_data.attrs().gid, req.uid(), req.gid()) {
                perms_match = false;
            }
        }

        if write_allowed {
            if !self.can_write(ino_data.attrs().perm, ino_data.attrs().uid, ino_data.attrs().gid, req.uid(), req.gid()) {
                perms_match = false;
            }
        }

        if exec_allowed {
            if !self.can_execute(ino_data.attrs().perm, ino_data.attrs().uid, ino_data.attrs().gid, req.uid(), req.gid()) {
                perms_match = false;
            }
        }
        
        if perms_match {
            // Using FOPEN_DIRECT_IO seems to cause an infinite loop when catting a file. Its
            // weird
            //reply.opened(self.allocate_file_handle(inode, read_allowed, write_allowed), FOPEN_DIRECT_IO);
            reply.opened(self.allocate_file_handle(inode, read_allowed, write_allowed), 0);
            return;
        }
        reply.error(EACCES);
    }

    fn write(&mut self, _req: &Request, inode: u64, fh: u64, offset: i64, data: &[u8], _write_flags: u32,flags: i32, _lock_owner: Option<u64>, reply: ReplyWrite) {
        info!("write(inode={}, fh={}, offset={}, len(data)={}, flags={})", inode, fh, offset, data.len(), flags);
        // Check if we can write:
        if (fh & FILE_HANDLE_WRITE_BIT) == 0 {
            reply.error(EACCES);
            return;
        }

        let mut ino_data = match self.get_inode(inode) {
            Some(a) => match a {
		Inode::FileInode(ref a) => Inode::FileInode(a.clone()),
		Inode::DirectoryInode(ref b) => Inode::DirectoryInode(b.clone()),
                _ => todo!(),
	    },
            None => {
                reply.error(EBADF);
                return;
            },
        };

        //let cur_data = ino_data.data().as_slice();
        //TODO: We're copying the entire buffer each time write is called; this is probably killing
        //performance
        // - maybe change this to directly modify the underlying data vec of the inode, instead of
        //   copying with each block
        // - This could be due to the fact we copy the inode, modify it, then replace it in the
        //   'tree'
        //let mut new_data: Vec<u8> = ino_data.data().clone();
        //Do not define the end of the range, because this will allow it to overwrite. If you
        //define the range as offset..offset, then it will *insert* the whole slice at offset

        //new_data.splice((offset as usize).., data.iter().copied());
        //info!("new_data.len == {}", new_data.len());

        ino_data.write_data(data, offset as usize);
        let new_length = ino_data.data().len();
        //ino_data.set_data(new_data);

        let now = SystemTime::now();
        let mut attrs = ino_data.attrs().clone();
        attrs.mtime = now;
        attrs.atime = now;
        attrs.size = new_length as u64;
        attrs.blocks = (attrs.size + self.block_size as u64 - 1) / self.block_size as u64;
        ino_data.set_attrs(attrs);

        self.set_inode(inode, ino_data.clone());

        reply.written(data.len() as u32);
        return;
    }

    fn release(&mut self, _req: &Request<'_>, inode: u64, fh: u64, flags: i32, _lock_owner: Option<u64>, flush: bool, reply: ReplyEmpty) {
        info!("release(inode={}, fh={}, flags={}, flush={})", inode, fh, flags, flush);
        self.release_file_handle(inode);
        reply.ok();
    }

    fn unlink(&mut self, req: &Request, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        info!("unlink(parent={}, name={:?})", parent, name);
        let mut ino_data = match self.get_inode(parent) {
            Some(a) => match a {
                Inode::FileInode(ref a) => Inode::FileInode(a.clone()),
                Inode::DirectoryInode(ref b) => Inode::DirectoryInode(b.clone()),
                _ => todo!(),
            },
            None => {
                reply.error(EBADF);
                return;
            }
        };
        if self.can_write(ino_data.attrs().perm, ino_data.attrs().uid, ino_data.attrs().gid, req.uid(), req.gid()) {

            // Infer the path for the target
            //let parent_path = self.get_path_by_inode(parent);
            //let target_path = Path::new(&parent_path).join(name.to_str().expect("")).into_os_string().into_string().unwrap();
            let now = SystemTime::now();
            let mut ino_attrs = ino_data.attrs().clone();
            let mut ino_contents = ino_data.contents().clone();

            for ino in ino_data.contents() {
                let cur = match self.get_inode(*ino) {
                    Some(a) => a.clone(),
                    None => todo!(),
                };

                if cur.name().clone() == name.to_string_lossy() {
                    self.remove_inode(*ino);
                     if let Some(index) = ino_contents.iter().position(|x| *x == *ino) {
                        ino_contents.remove(index);
                    }
                    break;
                }
            }
            //
            // Update the metadata for the parent
            ino_attrs.mtime = now;
            ino_attrs.atime = now;
            ino_data.set_attrs(ino_attrs);
            ino_data.set_contents(ino_contents);

            //Update the inode in the tree
            self.set_inode(parent, ino_data.clone());
            // Remove the target inode
            reply.ok();
            return;
        } else {
            reply.error(EACCES);
            return;
        }
    }

    fn create(&mut self, req: &Request, parent: u64, name: &OsStr, mode: u32, umask: u32, flags: i32, reply: ReplyCreate) {
        info!("create(parent={}, name={}, mode={}, umask={} flags={})", parent, name.to_str().unwrap(), mode, umask, flags);
        //TODO: Add multi-level path support
        //let parent_path = self.get_path_by_inode(parent);
        //let target_path = Path::new(parent_path).join(name.to_str().unwrap())
        //    .into_os_string()
        //    .into_string()
        //    .unwrap();
        let mut parent_inode = match self.get_inode(parent) {
            Some(a) => a.clone(),//match a {
	//	Inode::FileInode(ref a) => Inode::FileInode(a.clone()),
	//	Inode::DirectoryInode(ref b) => Inode::DirectoryInode(b.clone()),
	//    },
            None => {
                reply.error(EEXIST);
                return;
            },
        };

        let tmp_target_path = Path::new(parent_inode.path()).join(name);
        let target_path = tmp_target_path.to_string_lossy();
        
        // Check if path exists
        for ino in parent_inode.contents() {
            let cur = match self.get_inode(*ino) {
                Some(a) => a.clone(),
                //    Inode::FileInode(b) => Inode::FileInode(b.clone()),
                //    Inode::DirectoryInode(c) => Inode::DirectoryInode(c.clone()),
                //},
                None => todo!(),
            };

            if cur.path().clone() == *target_path {
                reply.error(EEXIST);
                return;
            }
        }

        // Check flags for read/write (idk why yet)
        let (read, write) = match flags & O_ACCMODE {
            O_RDONLY => (true, false),
            O_WRONLY => (false, true),
            O_RDWR => (true, true),
            _ => {
                reply.error(EINVAL);
                return;
            }
        };

        // Update parent mtime and atime
        let mut parent_attrs = parent_inode.attrs().clone();
        let now = SystemTime::now();
        parent_attrs.mtime = now;
        parent_attrs.atime = now;
        parent_inode.set_attrs(parent_attrs);

        if self.can_write(parent_inode.attrs().perm, parent_inode.attrs().uid, parent_inode.attrs().gid, req.uid(), req.gid()) {
            let target_ino = match self.create_inode(target_path.to_string(), FileType::RegularFile, mode.try_into().unwrap(), 0, req.uid(), req.gid(), parent_inode.inode_num().clone(), "".to_string()) {
                Inode::FileInode(ref a) => Inode::FileInode(a.clone()),
                Inode::DirectoryInode(ref b) => Inode::DirectoryInode(b.clone()),
                _ => todo!(),
            };
            // Update the parent's contents
            let mut parent_contents = parent_inode.contents().clone();
            parent_contents.push(target_ino.inode_num());
            parent_inode.set_contents(parent_contents);
            self.set_inode(parent, parent_inode.clone());

            let fh = self.allocate_file_handle(target_ino.inode_num().clone(), read, write);

            reply.created(
                &Duration::new(0,0), 
                &target_ino.attrs(), 
                0, 
                fh.clone(), 
                0,
            );
            return;
        } else {
            reply.error(EACCES);
            return;
        }
    }

    fn rename(&mut self, req: &Request, parent: u64, name: &OsStr, new_parent: u64, new_name: &OsStr, flags: u32, reply: ReplyEmpty) {
        info!("rename(parent={}, name={}, new_parent={}, new_name={}, flags={})", parent, name.to_string_lossy(), new_parent, new_name.to_string_lossy(), flags);
        //check can_read 'name's inode
        // check can_write new_parent
        //let parent_path = self.get_path_by_inode(parent);
        //let target_path = Path::new(parent_path).join(name.to_str().unwrap())
        //    .into_os_string()
        //    .into_string()
        //    .unwrap();
        //let source_path = Path::new(parent_path).join(name.to_str().unwrap())
        //    .into_os_string()
        //    .into_string()
        //    .unwrap();
        let mut parent_inode = match self.get_inode(parent) {
            Some(a) => match a {
                Inode::FileInode(ref a) => Inode::FileInode(a.clone()),
                Inode::DirectoryInode(ref b) => Inode::DirectoryInode(b.clone()),
                _ => todo!(),
            },
            None => {
                reply.error(EPERM);
                return;
            },
        };
        let mut new_parent_inode = match self.get_inode(new_parent) {
            Some(a) => match a {
                Inode::FileInode(ref a) => Inode::FileInode(a.clone()),
                Inode::DirectoryInode(ref b) => Inode::DirectoryInode(b.clone()),
                _ => todo!(),
            },
            None => {
                reply.error(EPERM);
                return;
            },
        };

        let tmp_source_path = Path::new(&parent_inode.path()).join(name);
        let source_path = tmp_source_path.to_string_lossy();
        let tmp_target_path = Path::new(&new_parent_inode.path()).join(new_name);
        let target_path = tmp_target_path.to_string_lossy();

        let mut source_ino = match self.get_inode_by_path(source_path.to_string()) {
            Some(a) => match a {
                Inode::FileInode(ref a) => Inode::FileInode(a.clone()),
                Inode::DirectoryInode(ref b) => Inode::DirectoryInode(b.clone()),
                _ => todo!(),
            },
            None => {
                reply.error(EPERM);
                return;
            },
        };

        // Make sure target path doesn't exist
        if self.get_inode_by_path(target_path.to_string()) != None {
            reply.error(EINVAL);
            return;
        }

        // Check that we can read the source, and write to the new parent
        if !self.can_read(source_ino.attrs().perm, source_ino.attrs().uid, source_ino.attrs().gid, req.uid(), req.gid()) ||
            !self.can_write(new_parent_inode.attrs().perm, new_parent_inode.attrs().uid, new_parent_inode.attrs().gid, req.uid(), req.gid()) {
            reply.error(EPERM);
            return;
        }

        //update the mtime/atime of the old and new parents
        let now = SystemTime::now();
        let mut source_attrs = source_ino.attrs().clone();
        let mut parent_attrs = parent_inode.attrs().clone();
        let mut new_parent_attrs = new_parent_inode.attrs().clone();

        source_attrs.mtime = now;
        source_attrs.atime = now;
        parent_attrs.mtime = now;
        parent_attrs.atime = now;
        new_parent_attrs.mtime = now;
        new_parent_attrs.atime = now;

        source_ino.set_attrs(source_attrs);
        parent_inode.set_attrs(parent_attrs);
        new_parent_inode.set_attrs(new_parent_attrs);

        //Remove from the parent_inode's contents
        // we use source_ino here b/c the inode number will not change
        let mut parent_contents = parent_inode.contents().clone();
        let mut new_parent_contents = new_parent_inode.contents().clone();
        let source_ino_num = source_ino.inode_num().clone();
        if let Some(index) = parent_contents.iter().position(|value| *value == source_ino_num) {
            parent_contents.remove(index);
        }
        //Remove the old inode
        self.remove_inode(source_ino_num);
        // Add inode to the new parent only if it doesn't exist. We have to check this here in case 
        // the source and target parents are the same, and the way we pull the separate vec's at
        // the same time. Also its 1a and i dont feel like fixing this better
        match new_parent_contents.iter().position(|value| *value == source_ino_num) {
            None => new_parent_contents.push(source_ino.inode_num().clone().try_into().unwrap()),
            Some(_) => (),
        }

        // Change the source_ino's parent
        source_ino.set_parent(new_parent_inode.inode_num().clone());
        // Update the path and name in the inode
        source_ino.set_path(target_path.to_string());
        source_ino.set_name(new_name.to_string_lossy().to_string());

        // set the parent's contents
        parent_inode.set_contents(parent_contents);
        new_parent_inode.set_contents(new_parent_contents);

        //Update the parents'inodes
        self.set_inode(parent_inode.inode_num().clone(), parent_inode.clone());
        self.set_inode(new_parent_inode.inode_num().clone(), new_parent_inode.clone());
        // Insert the updated inode
        self.set_inode(source_ino.inode_num().clone(), source_ino.clone());

        reply.ok();

    }

    fn setattr(&mut self, req: &Request, inode: u64, mode: Option<u32>, uid: Option<u32>, gid: Option<u32>, size: Option<u64>, atime: Option<TimeOrNow>, mtime: Option<TimeOrNow>, _ctime: Option<SystemTime>, fh: Option<u64>, _crtime: Option<SystemTime>, _chgtime: Option<SystemTime>, _bkuptime: Option<SystemTime>, _flags: Option<u32>, reply: ReplyAttr) {
       info!("setattr(inode={:?}, mode={:?}, uid={:?}, gid={:?}, size={:?}, atime={:?}, mtime={:?}, fh={:?})", inode, mode, uid, gid, size, atime, mtime, fh);
       let mut ino_data = match self.get_inode(inode) {
           Some(a) => match a {
               Inode::FileInode(ref a) => Inode::FileInode(a.clone()),
               Inode::DirectoryInode(ref b) => Inode::DirectoryInode(b.clone()),
                _ => todo!(),
           },
           None => {
               reply.error(EPERM);
               return;
           },
       };

       // Check that we can write to the file
       if !self.can_write(ino_data.attrs().perm, ino_data.attrs().uid, ino_data.attrs().gid, req.uid(), req.gid()) {
           reply.error(EPERM);
           return;
       }

       let mut attrs = ino_data.attrs().clone();
       if let Some(m) = mode {
           attrs.perm = (m & !S_ISGID as u32) as u16;
       }
       if let Some(u) = uid {
           attrs.uid = u;
       }
       if let Some(g) = gid {
           attrs.gid = g;
       }
       if let Some(s) = size {
           attrs.size = s;
       }
       if let Some(a) = atime {
           if let TimeOrNow::Now = a {
               attrs.atime = SystemTime::now();
           } else if let TimeOrNow::SpecificTime(time) = a {
               attrs.atime = time;
           }
       }
       if let Some(t) = mtime {
           if let TimeOrNow::Now = t {
               attrs.mtime = SystemTime::now();
           } else if let TimeOrNow::SpecificTime(time) = t {
               attrs.mtime = time;
           }
       }

       ino_data.set_attrs(attrs.clone());

       self.set_inode(ino_data.inode_num(), ino_data.clone());
       reply.attr(&Duration::new(0, 0), &ino_data.attrs());
    }

    fn symlink(&mut self, req: &Request, parent: u64, link_name: &OsStr, target: &Path, reply: ReplyEntry) {
        info!("symlink(parent={}, link_name={}, target={})", parent, link_name.to_string_lossy(), target.to_string_lossy());
        if let Some(parent_ino) = self.get_inode(parent) {
            if self.can_write(parent_ino.attrs().perm, parent_ino.attrs().uid, parent_ino.attrs().gid, req.uid(), req.gid()) {
                let path = Path::new(parent_ino.path()).join(link_name);
                // POSIX: the target is stored verbatim and never resolved here.
                let target_text = target.to_string_lossy().to_string();
                let link = self.create_symlink(path.to_string_lossy().to_string(),
                                               0o777,
                                               target_text.len() as u64,
                                               req.uid(),
                                               req.gid(),
                                               parent,
                                               target_text,
                );
                reply.entry(&Duration::new(0, 0), &link.attrs(), 0);
            } else {
                reply.error(EACCES);
            }
        } else {
            info!("Could not find parent of symlink");
            reply.error(EPERM);
        }
    }

    fn readlink(&mut self, _req: &Request, inode: u64, reply: ReplyData) {
        info!("readlink(inode={})", inode);
        match self.get_inode(inode) {
            Some(Inode::LinkInode(l)) => reply.data(l.target_path.as_bytes()),
            Some(_) => reply.error(EINVAL),
            None => reply.error(ENOENT),
        }
    }


    //fn link(&mut self, _req: &Request, inode: u64, new_parent: u64, new_name: &OsStr, reply: ReplyEntry) {
    //    info!("link(inode={}, new_parent={}, new_name={})", inode, new_parent, new_name.to_string_lossy());
    //    reply.error(ENOSYS);
    //}


    //fn rmdir(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEmpty) {
    //    info!("rmdir(parent={}, name={})", parent, name.to_string_lossy());
    //    reply.error(ENOSYS);
    //}

    //fn mkdir(&mut self, _req: &Request, parent: u64, name: &OsStr, mut mode: u32, _umask: u32, reply: ReplyEntry) {
    //    info!("mkdir(parent={}, name={}, mode={})", parent, name.to_string_lossy(), mode);
    //    reply.error(ENOSYS);
    //}

    //fn access(&mut self, _req: &Request, inode: u64, mask: i32, reply: ReplyEmpty) {
    //    info!("access(inode={}, mask={})", inode, mask);
    //    reply.error(ENOSYS);
    //}

    //fn opendir(&mut self, __req: &Request, inode: u64, flags: i32, reply: ReplyOpen) {
    //    info!("opendir(inode={}, flags={})", inode, flags);
    //    reply.error(ENOSYS);
    //}

    //fn releasedir(&mut self, __req: &Request<'_>, inode: u64, _fh: u64, _flags: i32, reply: ReplyEmpty) {
    //    info!("releasedir(inode={})", inode);
    //    reply.error(ENOSYS);
    //}

    //fn statfs(&mut self, __req: &Request, ino: u64, reply: ReplyStatfs) {
    //    info!("statfs(inode={})", ino);
    //    reply.error(ENOSYS);
    //}

    //fn fallocate(&mut self, __req: &Request<'_>, inode: u64, _fh: u64, offset: i64, length: i64, mode: i32, reply: ReplyEmpty) {
    //    info!("fallocate(inode={}, offset={}, length={}, mode={})", inode, offset, length, mode);
    //    reply.error(ENOSYS);
    //}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{chunk_data, BlobId, BlobStore, Kind};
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
            out.insert(path.clone(), Entry {
                kind: a.kind, perm: a.perm, uid: a.uid, gid: a.gid,
                atime: a.atime, mtime: a.mtime, ctime: a.ctime, content,
            });
            if let Inode::DirectoryInode(d) = node {
                for child in &d.contents {
                    let c = fs.get_inode(*child).expect("child in tree");
                    assert_eq!(c.parent(), ino);
                    let p = Path::new(&path).join(c.name()).to_string_lossy().to_string();
                    walk(fs, *child, p, out);
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(fs, 1, "/".to_string(), &mut out);
        out
    }

    fn add_file(fs: &mut TreeFilesystem, parent: u64, name: &str, data: &[u8], mode: u16) -> u64 {
        let path = Path::new(fs.get_inode(parent).unwrap().path()).join(name).to_string_lossy().to_string();
        let ino = fs.create_inode(path, FileType::RegularFile, mode, 0, 1000, 1000, parent, String::new()).inode_num();
        set_file_data(fs, ino, data);
        ino
    }

    fn set_file_data(fs: &mut TreeFilesystem, ino: u64, data: &[u8]) {
        let mut node = fs.get_inode(ino).unwrap().clone();
        node.set_data(data.to_vec());
        let mut a = *node.attrs();
        a.size = data.len() as u64;
        node.set_attrs(a);
        fs.set_inode(ino, node);
    }

    fn add_dir(fs: &mut TreeFilesystem, parent: u64, name: &str) -> u64 {
        let path = Path::new(fs.get_inode(parent).unwrap().path()).join(name).to_string_lossy().to_string();
        fs.create_inode(path, FileType::Directory, 0o750, 0, 1000, 1000, parent, String::new()).inode_num()
    }

    fn add_link(fs: &mut TreeFilesystem, parent: u64, name: &str, target: &str) -> u64 {
        let path = Path::new(fs.get_inode(parent).unwrap().path()).join(name).to_string_lossy().to_string();
        fs.create_symlink(path, 0o777, target.len() as u64, 1000, 1000, parent, target.to_string()).inode_num()
    }

    fn store_of(snap: &crate::store::Snapshot) -> BlobStore {
        BlobStore { blobs: snap.new_blobs.iter().map(|b| (b.id.clone(), b.bytes.clone())).collect() }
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
        let root_id = BlobId { kind: Kind::Node, hash: snap.root.clone() };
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
            assert_eq!(crate::store::hash_bytes(&blob.bytes), blob.id.hash);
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
        let node_of = |fs: &TreeFilesystem, ino: u64| BlobId { kind: Kind::Node, hash: fs.hash_cache[&ino].clone() };
        let expected: HashSet<BlobId> = [new_chunk, node_of(&fs, f), node_of(&fs, d2), node_of(&fs, d1), node_of(&fs, 1)]
            .into_iter().collect();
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

    #[test]
    fn missing_object_fails_load() {
        let (mut fs, _) = sample();
        let snap = fs.snapshot(&HashSet::new()).unwrap();
        let full = store_of(&snap);
        assert!(TreeFilesystem::from_objects(&"0".repeat(32), &full).is_err());
        for id in &snap.reachable {
            let mut s = BlobStore { blobs: full.blobs.clone() };
            s.blobs.remove(id);
            assert!(TreeFilesystem::from_objects(&snap.root, &s).is_err(), "missing {:?}", id);
        }
        // corrupted bytes are rejected too
        let mut s = BlobStore { blobs: full.blobs.clone() };
        let any_chunk = snap.reachable.iter().find(|i| i.kind == Kind::Data).unwrap();
        s.blobs.insert(any_chunk.clone(), b"AAAA".to_vec());
        assert!(TreeFilesystem::from_objects(&snap.root, &s).is_err());
    }

    #[test]
    fn oversized_dir_snapshot_errors() {
        let mut fs = TreeFilesystem::empty(1000, 1000);
        for i in 0..2000 {
            add_file(&mut fs, 1, &format!("{:040}", i), b"", 0o644);
        }
        assert!(matches!(fs.snapshot(&HashSet::new()), Err(StoreError::TooLarge(_))));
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
