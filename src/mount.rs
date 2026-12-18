//! Mounting: the FUSE adapter (`DnsFs`) around the in-memory tree and the DNS
//! backend, flushing (`flush_now`), the background flush and lease threads,
//! and `run_mount`.
//!
//! Locking: everything lives in one `Shared` behind `Arc<Mutex<_>>`. FUSE
//! requests (fuser runs them on one thread), the flush timer and the lease
//! thread all take that lock. A flush holds it while it talks to DNS: the
//! filesystem has a single writer and the tree must not change between
//! snapshot and commit. The lease thread also holds it for its renew call; a
//! renewal therefore waits for a running flush. Flushes are bounded by the
//! DNS timeouts per batch, so with the default lease (60 s, renewed every
//! 20 s) this leaves a wide margin; a renewal that cannot get through before
//! our own expiry turns the mount read-only (`LeaseLost`). No thread sleeps
//! while holding the lock.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fuser::{
    FileAttr, Filesystem, KernelConfig, MountOption, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow,
};
use libc::{c_int, EEXIST, EFBIG, EINVAL, EIO, ENOSPC, EROFS};
use log::{debug, error, info, warn};

use dnsfs_rs::backend::{Access, Backend, CommitError, State};
use dnsfs_rs::dns::{parse_key_file, DnsClient};
use dnsfs_rs::recovery::{self, Applied};
use dnsfs_rs::store::{BlobStore, Hash, StoreError};

use crate::fs::TreeFilesystem;

/// How long `destroy` keeps retrying the final flush.
const FINAL_FLUSH_WINDOW: Duration = Duration::from_secs(30);
const FINAL_FLUSH_BACKOFF: Duration = Duration::from_secs(1);
/// Attribute/entry cache time handed to the kernel.
const TTL: Duration = Duration::from_secs(1);
/// Granularity at which background threads notice they should stop.
const STOP_POLL: Duration = Duration::from_millis(100);
const RENAME_NOREPLACE: u32 = 1;

pub struct MountOptions {
    pub mountpoint: PathBuf,
    pub server: String,
    pub zone: String,
    pub key_file: PathBuf,
    pub read_only: bool,
    pub force: bool,
    pub flush_interval: Duration,
    pub lease: Duration,
    pub allow_other: bool,
}

/// State shared by the FUSE thread, the flush timer and the lease thread.
pub struct Shared {
    pub tree: TreeFilesystem,
    pub backend: Backend,
    /// Process exit code once unmounted: 1 if changes could not be saved.
    pub exit_code: i32,
    pub last_error: Option<String>,
    /// A snapshot was taken (so the tree reads clean) but its commit failed.
    needs_commit: bool,
    /// File handles that wrote since their last `flush`.
    written: HashSet<u64>,
    recovery_dir: PathBuf,
    /// The recovery file written for the unsaved changes, if any (written once).
    recovery_written: Option<PathBuf>,
    /// `DnsFs::shutdown` (destroy) has run: final flush done, lease released.
    destroyed: bool,
}

impl Shared {
    pub fn new(tree: TreeFilesystem, backend: Backend, recovery_dir: PathBuf) -> Self {
        Shared {
            tree,
            backend,
            exit_code: 0,
            last_error: None,
            needs_commit: false,
            written: HashSet::new(),
            recovery_dir,
            recovery_written: None,
            destroyed: false,
        }
    }

    /// True if the tree holds changes that are not committed.
    pub fn unsaved(&self) -> bool {
        self.tree.is_dirty() || self.needs_commit
    }

    fn check_writable(&self) -> Result<(), c_int> {
        match self.backend.state {
            State::Writable => Ok(()),
            State::ReadOnly | State::LeaseLost => Err(EROFS),
        }
    }

    /// Write the unsaved changes to a recovery file (once per mount) and report
    /// its path at error level and on stderr. Sets `exit_code` to 1.
    pub fn save_recovery(&mut self) -> Option<PathBuf> {
        if let Some(p) = &self.recovery_written {
            return Some(p.clone());
        }
        if !self.unsaved() {
            return None;
        }
        self.exit_code = 1;
        // Empty `known`: the file must carry every object of the tree, since
        // another writer may garbage-collect what we uploaded. Uncapped: an
        // object too large for DNS must not cost the user all unsaved work.
        let snap = match self.tree.snapshot_uncapped(&HashSet::new()) {
            Ok(s) => s,
            Err(e) => {
                error!("cannot save unsaved changes: {e}");
                eprintln!("dnsfs: cannot save unsaved changes: {e}");
                return None;
            }
        };
        self.needs_commit = true; // the snapshot made the tree read clean
        let file = self.backend.recovery_file(&snap);
        match recovery::write(&self.recovery_dir, &file) {
            Ok(p) => {
                error!("unsaved changes written to recovery file {}", p.display());
                eprintln!("dnsfs: unsaved changes written to recovery file {}", p.display());
                self.recovery_written = Some(p.clone());
                Some(p)
            }
            Err(e) => {
                error!("cannot write recovery file in {}: {e}", self.recovery_dir.display());
                eprintln!("dnsfs: cannot write recovery file in {}: {e}", self.recovery_dir.display());
                None
            }
        }
    }
}

#[derive(Debug)]
pub enum FlushError {
    Commit(CommitError),
    /// An object would exceed the size limit.
    TooLarge { dir: bool },
    Store(StoreError),
}

impl FlushError {
    pub fn errno(&self) -> c_int {
        match self {
            FlushError::TooLarge { dir: true } => ENOSPC,
            FlushError::TooLarge { dir: false } => EFBIG,
            FlushError::Commit(CommitError::ReadOnly | CommitError::LeaseLost) => EROFS,
            FlushError::Commit(_) | FlushError::Store(_) => EIO,
        }
    }

    /// Worth retrying later (network/server trouble).
    fn retryable(&self) -> bool {
        matches!(self, FlushError::Commit(CommitError::Dns(_) | CommitError::Io(_)))
    }
}

impl fmt::Display for FlushError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlushError::Commit(e) => e.fmt(f),
            FlushError::TooLarge { dir: true } => f.write_str("a directory has too many entries to store"),
            FlushError::TooLarge { dir: false } => f.write_str("a file is too large to store"),
            FlushError::Store(e) => e.fmt(f),
        }
    }
}

/// Commit the tree if it has unsaved changes: snapshot, upload, commit `_root`,
/// then GC (a GC failure is only logged). On failure the changes stay unsaved
/// and the next flush retries; on a lost lease they go to a recovery file.
pub fn flush_now(shared: &mut Shared) -> Result<(), FlushError> {
    if !shared.unsaved() {
        return Ok(());
    }
    match shared.backend.state {
        State::Writable => {}
        State::LeaseLost => {
            shared.save_recovery();
            return Err(FlushError::Commit(CommitError::LeaseLost));
        }
        State::ReadOnly => return Err(FlushError::Commit(CommitError::ReadOnly)),
    }
    let snap = match shared.tree.snapshot(&shared.backend.known) {
        Ok(s) => s,
        Err(e) => {
            shared.needs_commit = true;
            shared.last_error = Some(e.to_string());
            return Err(match e {
                StoreError::TooLarge(_) => FlushError::TooLarge { dir: shared.tree.too_large_dir().unwrap_or(false) },
                e => FlushError::Store(e),
            });
        }
    };
    match shared.backend.commit(&snap) {
        Ok(()) => {
            shared.needs_commit = false;
            shared.last_error = None;
            debug!("committed root {}", snap.root);
            if let Err(e) = shared.backend.gc(&snap.reachable) {
                warn!("garbage collection after commit failed: {e}");
            }
            Ok(())
        }
        Err(e) => {
            shared.needs_commit = true;
            shared.last_error = Some(e.to_string());
            if matches!(e, CommitError::LeaseLost) {
                error!("write lease on zone {} lost; the mount is read-only now", shared.backend.zone);
                shared.save_recovery();
            }
            Err(FlushError::Commit(e))
        }
    }
}

fn lock(m: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Sleep for `d` unless `stop` is raised first; true if stopped.
fn sleep_or_stop(stop: &AtomicBool, d: Duration) -> bool {
    let end = Instant::now() + d;
    loop {
        if stop.load(Ordering::SeqCst) {
            return true;
        }
        let now = Instant::now();
        if now >= end {
            return false;
        }
        thread::sleep(STOP_POLL.min(end - now));
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn flush_timer(shared: Arc<Mutex<Shared>>, stop: Arc<AtomicBool>, interval: Duration) {
    while !sleep_or_stop(&stop, interval) {
        let mut sh = lock(&shared);
        if sh.backend.state == State::Writable && sh.unsaved() {
            if let Err(e) = flush_now(&mut sh) {
                warn!("background flush failed: {e}");
            }
        }
    }
}

/// One lease-thread tick: renew; on loss (or our own expiry passing without a
/// renewal) turn read-only and save unsaved changes. Returns false once the
/// lease is gone for good.
fn lease_tick(sh: &mut Shared) -> bool {
    match sh.backend.state {
        State::Writable => {}
        State::LeaseLost => {
            sh.save_recovery();
            return false;
        }
        State::ReadOnly => return false,
    }
    match sh.backend.renew_lease() {
        Ok(()) => {
            debug!("lease renewed");
            true
        }
        Err(CommitError::LeaseLost) => {
            error!("write lease on zone {} lost; the mount is read-only now", sh.backend.zone);
            sh.save_recovery();
            false
        }
        Err(e) => {
            warn!("renewing the write lease failed: {e}");
            let expires = sh.backend.lease.as_ref().map(|l| l.expires).unwrap_or(0);
            if unix_now() >= expires {
                error!("write lease on zone {} expired without renewal; the mount is read-only now", sh.backend.zone);
                sh.backend.state = State::LeaseLost;
                sh.save_recovery();
                return false;
            }
            true
        }
    }
}

fn lease_keeper(shared: Arc<Mutex<Shared>>, stop: Arc<AtomicBool>, every: Duration) {
    while !sleep_or_stop(&stop, every) {
        if !lease_tick(&mut lock(&shared)) {
            break;
        }
    }
}

/// The mounted filesystem: FUSE requests → `TreeFilesystem`, guarded by the
/// backend state, with flushing on `fsync`/`flush`/`destroy` and two threads.
pub struct DnsFs {
    shared: Arc<Mutex<Shared>>,
    flush_interval: Duration,
    timer_stop: Arc<AtomicBool>,
    lease_stop: Arc<AtomicBool>,
    timer: Option<JoinHandle<()>>,
    lease: Option<JoinHandle<()>>,
}

impl DnsFs {
    pub fn new(shared: Arc<Mutex<Shared>>, flush_interval: Duration) -> Self {
        DnsFs {
            shared,
            flush_interval,
            timer_stop: Arc::new(AtomicBool::new(false)),
            lease_stop: Arc::new(AtomicBool::new(false)),
            timer: None,
            lease: None,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        lock(&self.shared)
    }

    /// Run a mutating op: EROFS unless writable.
    fn mutate<T>(&self, f: impl FnOnce(&mut Shared) -> Result<T, c_int>) -> Result<T, c_int> {
        let mut sh = self.lock();
        sh.check_writable()?;
        f(&mut sh)
    }

    fn stop_thread(flag: &AtomicBool, handle: Option<JoinHandle<()>>) {
        flag.store(true, Ordering::SeqCst);
        if let Some(h) = handle {
            if h.join().is_err() {
                error!("a background thread panicked");
            }
        }
    }

    /// Final flush with retries, then recovery file if needed, then release the lease.
    fn shutdown(&mut self) {
        DnsFs::stop_thread(&self.timer_stop, self.timer.take());
        // The lease thread keeps renewing while the final flush retries.
        let deadline = Instant::now() + FINAL_FLUSH_WINDOW;
        let mut failed = false;
        loop {
            let mut sh = self.lock();
            if sh.backend.state != State::Writable {
                break;
            }
            match flush_now(&mut sh) {
                Ok(()) => break,
                Err(e) if e.retryable() && Instant::now() + FINAL_FLUSH_BACKOFF < deadline => {
                    warn!("final flush failed ({e}); retrying");
                    drop(sh);
                    thread::sleep(FINAL_FLUSH_BACKOFF);
                }
                Err(e) => {
                    error!("final flush failed: {e}");
                    eprintln!("dnsfs: final flush failed: {e}");
                    failed = true;
                    break;
                }
            }
        }
        DnsFs::stop_thread(&self.lease_stop, self.lease.take());
        let mut sh = self.lock();
        if failed || (sh.backend.state == State::LeaseLost && sh.unsaved()) {
            sh.save_recovery();
            sh.exit_code = 1;
        }
        if let Err(e) = sh.backend.close() {
            warn!("releasing the write lease: {e}");
        }
        sh.destroyed = true;
    }
}

impl Filesystem for DnsFs {
    fn init(&mut self, _req: &Request<'_>, _config: &mut KernelConfig) -> Result<(), c_int> {
        let writable = self.lock().backend.state == State::Writable;
        if writable {
            let (s, stop, every) = (self.shared.clone(), self.timer_stop.clone(), self.flush_interval);
            self.timer = Some(thread::spawn(move || flush_timer(s, stop, every)));
            let every = (self.lock().backend.lease_ttl() / 3).max(Duration::from_secs(1));
            let (s, stop) = (self.shared.clone(), self.lease_stop.clone());
            self.lease = Some(thread::spawn(move || lease_keeper(s, stop, every)));
        }
        Ok(())
    }

    fn destroy(&mut self) {
        info!("unmounting");
        self.shutdown();
    }

    fn getattr(&mut self, _req: &Request, ino: u64, reply: ReplyAttr) {
        match self.lock().tree.op_getattr(ino) {
            Ok(a) => reply.attr(&TTL, &a),
            Err(e) => reply.error(e),
        }
    }

    fn lookup(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEntry) {
        match self.lock().tree.op_lookup(parent, name) {
            Ok(a) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }

    fn readdir(&mut self, _req: &Request, ino: u64, _fh: u64, offset: i64, mut reply: ReplyDirectory) {
        match self.lock().tree.op_readdir(ino, offset) {
            Ok(entries) => {
                for (ino, next, kind, name) in entries {
                    if reply.add(ino, next, kind, &name) {
                        break; // buffer full; the kernel asks again from `next`
                    }
                }
                reply.ok();
            }
            Err(e) => reply.error(e),
        }
    }

    fn open(&mut self, req: &Request, ino: u64, flags: i32, reply: ReplyOpen) {
        let mut sh = self.lock();
        let wants_write = flags & libc::O_ACCMODE != libc::O_RDONLY || flags & libc::O_TRUNC != 0;
        if wants_write {
            if let Err(e) = sh.check_writable() {
                return reply.error(e);
            }
        }
        match sh.tree.op_open(ino, flags, req.uid(), req.gid()) {
            Ok(fh) => reply.opened(fh, 0),
            Err(e) => reply.error(e),
        }
    }

    fn read(&mut self, _req: &Request, ino: u64, _fh: u64, offset: i64, size: u32, _flags: i32, _lock: Option<u64>, reply: ReplyData) {
        if offset < 0 {
            return reply.error(EINVAL);
        }
        match self.lock().tree.op_read(ino, offset as u64, size) {
            Ok(d) => reply.data(&d),
            Err(e) => reply.error(e),
        }
    }

    fn readlink(&mut self, _req: &Request, ino: u64, reply: ReplyData) {
        match self.lock().tree.op_readlink(ino) {
            Ok(d) => reply.data(&d),
            Err(e) => reply.error(e),
        }
    }

    fn write(&mut self, _req: &Request, ino: u64, fh: u64, offset: i64, data: &[u8], _write_flags: u32, _flags: i32, _lock_owner: Option<u64>, reply: ReplyWrite) {
        if fh & crate::fs::FILE_HANDLE_WRITE_BIT == 0 {
            return reply.error(libc::EBADF);
        }
        if offset < 0 {
            return reply.error(EINVAL);
        }
        let r = self.mutate(|sh| {
            let n = sh.tree.op_write(ino, offset as u64, data)?;
            sh.written.insert(fh);
            Ok(n)
        });
        match r {
            Ok(n) => reply.written(n),
            Err(e) => reply.error(e),
        }
    }

    fn flush(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _lock_owner: u64, reply: ReplyEmpty) {
        let mut sh = self.lock();
        if !sh.written.remove(&fh) {
            return reply.ok();
        }
        match flush_now(&mut sh) {
            Ok(()) => reply.ok(),
            Err(e) => {
                warn!("flush on close failed: {e}");
                reply.error(e.errno())
            }
        }
    }

    fn fsync(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _datasync: bool, reply: ReplyEmpty) {
        let mut sh = self.lock();
        sh.written.remove(&fh);
        match flush_now(&mut sh) {
            Ok(()) => reply.ok(),
            Err(e) => {
                warn!("fsync failed: {e}");
                reply.error(e.errno())
            }
        }
    }

    fn fsyncdir(&mut self, _req: &Request<'_>, _ino: u64, _fh: u64, _datasync: bool, reply: ReplyEmpty) {
        match flush_now(&mut self.lock()) {
            Ok(()) => reply.ok(),
            Err(e) => {
                warn!("fsync on a directory failed: {e}");
                reply.error(e.errno())
            }
        }
    }

    fn release(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _flags: i32, _lock_owner: Option<u64>, _flush: bool, reply: ReplyEmpty) {
        // The kernel ignores release errors; `flush` already reported any.
        self.lock().written.remove(&fh);
        reply.ok();
    }

    fn create(&mut self, req: &Request, parent: u64, name: &OsStr, mode: u32, umask: u32, flags: i32, reply: ReplyCreate) {
        let (read, write) = match flags & libc::O_ACCMODE {
            libc::O_RDONLY => (true, false),
            libc::O_WRONLY => (false, true),
            libc::O_RDWR => (true, true),
            _ => return reply.error(EINVAL),
        };
        let r = self.mutate(|sh| {
            let a = sh.tree.op_create(parent, name, mode, umask, req.uid(), req.gid())?;
            let fh = sh.tree.new_file_handle(read, write);
            // Closing the new file commits it, like closing after a write.
            sh.written.insert(fh);
            Ok((a, fh))
        });
        match r {
            Ok((a, fh)) => reply.created(&TTL, &a, 0, fh, 0),
            Err(e) => reply.error(e),
        }
    }

    fn mkdir(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, mode: u32, umask: u32, reply: ReplyEntry) {
        match self.mutate(|sh| sh.tree.op_mkdir(parent, name, mode, umask, req.uid(), req.gid())) {
            Ok(a) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        match self.mutate(|sh| sh.tree.op_rmdir(parent, name, req.uid(), req.gid())) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&mut self, req: &Request, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        match self.mutate(|sh| sh.tree.op_unlink(parent, name, req.uid(), req.gid())) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rename(&mut self, req: &Request, parent: u64, name: &OsStr, new_parent: u64, new_name: &OsStr, flags: u32, reply: ReplyEmpty) {
        let r = self.mutate(|sh| {
            if flags & !RENAME_NOREPLACE != 0 {
                return Err(EINVAL); // RENAME_EXCHANGE / RENAME_WHITEOUT
            }
            if flags & RENAME_NOREPLACE != 0 && sh.tree.find_child(new_parent, new_name).is_some() {
                return Err(EEXIST);
            }
            sh.tree.op_rename(parent, name, new_parent, new_name, req.uid(), req.gid())
        });
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn symlink(&mut self, req: &Request, parent: u64, link_name: &OsStr, target: &Path, reply: ReplyEntry) {
        match self.mutate(|sh| sh.tree.op_symlink(parent, link_name, target, req.uid(), req.gid())) {
            Ok(a) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }

    fn setattr(&mut self, req: &Request, ino: u64, mode: Option<u32>, uid: Option<u32>, gid: Option<u32>, size: Option<u64>, atime: Option<TimeOrNow>, mtime: Option<TimeOrNow>, _ctime: Option<SystemTime>, fh: Option<u64>, _crtime: Option<SystemTime>, _chgtime: Option<SystemTime>, _bkuptime: Option<SystemTime>, _flags: Option<u32>, reply: ReplyAttr) {
        let r = self.mutate(|sh| {
            let a: FileAttr = sh.tree.op_setattr(ino, mode, uid, gid, size, atime, mtime, fh, req.uid(), req.gid())?;
            if let Some(fh) = fh {
                sh.written.insert(fh);
            }
            Ok(a)
        });
        match r {
            Ok(a) => reply.attr(&TTL, &a),
            Err(e) => reply.error(e),
        }
    }

    fn access(&mut self, req: &Request<'_>, ino: u64, mask: i32, reply: ReplyEmpty) {
        let sh = self.lock();
        if mask & libc::W_OK != 0 && sh.check_writable().is_err() {
            return reply.error(EROFS);
        }
        match sh.tree.op_access(ino, mask, req.uid(), req.gid()) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        let s = self.lock().tree.statfs_values();
        reply.statfs(s.blocks, s.bfree, s.bavail, s.files, s.ffree, s.bsize, s.namelen, s.frsize);
    }
}

/// The warning for a read-only mount of `zone` while a recovery file is pending.
fn pending_recovery_notice(recovery_dir: &Path, zone: &str) -> Option<String> {
    recovery::pending(recovery_dir, zone).map(|p| {
        format!(
            "recovery file {} holds unsaved changes for this zone; it is not applied on a read-only mount \
             (this mount shows the committed tree); mount read-write to apply it",
            p.display()
        )
    })
}

/// After `Backend::open`: apply a pending recovery file (writable only, once),
/// load the tree and run GC. A recovery file that cannot be applied (other
/// than a conflict) fails the mount and stays in place. On error the caller
/// should release the lease (`open_and_prepare` does).
pub fn prepare(backend: &mut Backend, mut root: Hash, mut store: BlobStore, recovery_dir: &Path) -> Result<TreeFilesystem, String> {
    let writable = backend.state == State::Writable;
    if !writable {
        if let Some(msg) = pending_recovery_notice(recovery_dir, &backend.zone) {
            warn!("{msg}");
            eprintln!("dnsfs: {msg}");
        }
    }
    if writable {
        if let Some(path) = recovery::pending(recovery_dir, &backend.zone) {
            match recovery::apply(backend, &path) {
                Ok(Applied::Applied { root: r, blobs }) => {
                    for b in blobs {
                        store.blobs.insert(b.id, b.bytes);
                    }
                    root = r.root;
                    info!("recovered unsaved changes from {}", path.display());
                    eprintln!("dnsfs: recovered unsaved changes from {}", path.display());
                }
                Ok(Applied::Conflict(kept)) => {
                    warn!(
                        "the zone changed since recovery file {} was written; not applied, kept as {} \
                         (extract it with `dnsfs-rs recover`)",
                        path.display(),
                        kept.display()
                    );
                    eprintln!("dnsfs: recovery file not applied (zone changed); kept as {}", kept.display());
                }
                Err(e) => {
                    // Never serve (and later commit) the pre-recovery tree: an
                    // uncertain apply commit would be settled by the first
                    // flush and then overwritten, reverting the recovered changes.
                    let p = path.display();
                    let msg = format!(
                        "recovery file {p} could not be applied: {e}; the file is kept at {p}; retry the mount, \
                         or inspect it with `dnsfs-rs recover {p} <dir>`"
                    );
                    error!("{msg}");
                    return Err(msg);
                }
            }
        }
    }
    let mut tree = TreeFilesystem::from_objects(&root, &store).map_err(|e| format!("the zone's filesystem is damaged: {e}"))?;
    drop(store);
    if writable {
        // Leftovers of a writer that crashed between upload and commit.
        match tree.snapshot(&backend.known) {
            Ok(snap) => {
                if let Err(e) = backend.gc(&snap.reachable) {
                    warn!("garbage collection at mount failed: {e}");
                }
            }
            Err(e) => warn!("skipping garbage collection at mount: {e}"),
        }
    }
    Ok(tree)
}

/// `Backend::open` + `prepare`. If `prepare` fails the lease is released.
pub fn open_and_prepare(client: DnsClient, zone: &str, access: Access, lease: Duration, dir: PathBuf) -> Result<Shared, String> {
    let (mut backend, root, store) = Backend::open(client, zone, access, lease).map_err(|e| e.to_string())?;
    match prepare(&mut backend, root, store, &dir) {
        Ok(tree) => Ok(Shared::new(tree, backend, dir)),
        Err(e) => {
            if let Err(ce) = backend.close() {
                warn!("releasing the write lease: {ce}");
            }
            Err(e)
        }
    }
}

/// Mount and serve until unmounted. Returns the process exit code.
pub fn run_mount(opts: MountOptions) -> i32 {
    let key_text = match std::fs::read_to_string(&opts.key_file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("dnsfs: cannot read key file {}: {e}", opts.key_file.display());
            return 1;
        }
    };
    let client = match parse_key_file(&key_text).and_then(|k| DnsClient::new(&opts.server, &opts.zone, k)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dnsfs: {e}");
            return 1;
        }
    };
    let access = if opts.read_only { Access::ReadOnly } else { Access::ReadWrite { force: opts.force } };
    let shared = match open_and_prepare(client, &opts.zone, access, opts.lease, recovery::recovery_dir()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dnsfs: {e}");
            return 1;
        }
    };
    let zone = shared.backend.zone.clone();
    let writable = shared.backend.state == State::Writable;
    let shared = Arc::new(Mutex::new(shared));

    let mut options = vec![MountOption::FSName("dnsfs".to_string()), MountOption::Subtype("dnsfs".to_string())];
    options.push(if writable { MountOption::RW } else { MountOption::RO });
    if opts.allow_other {
        options.push(MountOption::AllowOther);
        options.push(MountOption::AutoUnmount);
    }
    info!("mounting zone {zone} on {}{}", opts.mountpoint.display(), if writable { "" } else { " (read-only)" });
    let fs = DnsFs::new(shared.clone(), opts.flush_interval);
    if let Err(e) = fuser::mount2(fs, &opts.mountpoint, &options) {
        let mut sh = lock(&shared);
        if sh.destroyed {
            // The session ran and `destroy` already flushed and closed.
            error!("the FUSE session ended with an error: {e}");
            eprintln!("dnsfs: the FUSE session ended with an error: {e}");
            return sh.exit_code.max(1);
        }
        if e.kind() == std::io::ErrorKind::PermissionDenied && opts.allow_other {
            eprintln!("dnsfs: mount failed: {e} (--allow-other needs 'user_allow_other' in /etc/fuse.conf)");
        } else {
            eprintln!("dnsfs: mount failed: {e}");
        }
        if let Err(e) = sh.backend.close() {
            warn!("releasing the write lease: {e}");
        }
        return 1;
    }
    // Bind before returning: the guard must drop before `shared`.
    let code = lock(&shared).exit_code;
    code
}

/// Against the BIND test server (`scripts/test-dns.sh up`); run with
/// `cargo test --bin dnsfs-rs -- --ignored --test-threads=1`.
#[cfg(test)]
mod tests {
    use super::*;
    use dnsfs_rs::backend::RootValue;
    use dnsfs_rs::dns::{pack_ops, Op, Update};
    use dnsfs_rs::lease::LockValue;

    const SERVER: &str = "127.0.0.1:5353";
    const ZONE: &str = "fs.test.";
    const LEASE: Duration = Duration::from_secs(60);

    fn client_for(server: &str) -> DnsClient {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bind/dnsfs-test.key");
        let key = parse_key_file(&std::fs::read_to_string(path).unwrap()).unwrap();
        DnsClient::new(server, ZONE, key).unwrap()
    }

    fn client() -> DnsClient {
        client_for(SERVER)
    }

    fn reset_zone() {
        let c = client();
        let ops: Vec<Op> = c.axfr().unwrap().into_keys().map(|name| Op::DeleteRrset { name }).collect();
        for batch in pack_ops(ops, 60_000, ZONE, &[]) {
            c.update(&Update { prereqs: vec![], ops: batch }).unwrap();
        }
    }

    /// Open + prepare, like `run_mount` without the kernel.
    fn mount(read_only: bool, force: bool, dir: &Path) -> Shared {
        let access = if read_only { Access::ReadOnly } else { Access::ReadWrite { force } };
        let (mut b, root, store) = Backend::open(client(), ZONE, access, LEASE).expect("open");
        let tree = prepare(&mut b, root, store, dir).expect("prepare");
        Shared::new(tree, b, dir.to_path_buf())
    }

    fn steal_lock() {
        let other = LockValue { holder: "other:1:00".into(), expires: unix_now() + 600 };
        client()
            .update(&Update {
                prereqs: vec![],
                ops: vec![
                    Op::DeleteRrset { name: "_lock".into() },
                    Op::AddTxt { name: "_lock".into(), value: other.to_txt(), ttl: 0 },
                ],
            })
            .unwrap();
    }

    fn release_foreign_lock() {
        client().update(&Update { prereqs: vec![], ops: vec![Op::DeleteRrset { name: "_lock".into() }] }).unwrap();
    }

    fn read_file(t: &TreeFilesystem, path: &[&str]) -> Option<Vec<u8>> {
        let mut ino = 1;
        for p in path {
            ino = t.find_child(ino, OsStr::new(p))?;
        }
        t.op_read(ino, 0, u32::MAX).ok()
    }

    fn write_file(t: &mut TreeFilesystem, parent: u64, name: &str, data: &[u8]) -> u64 {
        let a = t.op_create(parent, OsStr::new(name), 0o644, 0, 1000, 1000).unwrap();
        t.op_write(a.ino, 0, data).unwrap();
        a.ino
    }

    fn root_in_zone() -> Option<RootValue> {
        client().get_txt("_root").unwrap().as_ref().and_then(RootValue::parse)
    }

    #[test]
    #[ignore]
    fn flush_commits_and_survives_remount() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        assert!(!sh.unsaved());
        flush_now(&mut sh).unwrap(); // nothing to do
        let d = sh.tree.op_mkdir(1, OsStr::new("d"), 0o755, 0, 1000, 1000).unwrap().ino;
        write_file(&mut sh.tree, d, "f", b"hello");
        sh.tree.op_symlink(1, OsStr::new("l"), Path::new("d/f"), 1000, 1000).unwrap();
        assert!(sh.unsaved());
        flush_now(&mut sh).unwrap();
        assert!(!sh.unsaved());
        let committed = root_in_zone().unwrap();
        // overwrite: the old file content becomes garbage and is collected
        let f = sh.tree.find_child(d, OsStr::new("f")).unwrap();
        sh.tree.op_truncate(f, 0).unwrap();
        sh.tree.op_write(f, 0, b"bye").unwrap();
        flush_now(&mut sh).unwrap();
        assert_eq!(root_in_zone().unwrap().generation, committed.generation + 1);
        sh.backend.close().unwrap();

        let ro = mount(true, false, dir.path());
        assert_eq!(read_file(&ro.tree, &["d", "f"]).unwrap(), b"bye");
        let l = ro.tree.find_child(1, OsStr::new("l")).unwrap();
        assert_eq!(ro.tree.op_readlink(l).unwrap(), b"d/f");
        // the zone holds exactly the reachable objects (GC ran)
        let names = client().axfr().unwrap();
        let objects = names.keys().filter(|n| !n.starts_with('_')).count();
        let mut t = ro.tree;
        assert_eq!(objects, t.snapshot(&HashSet::new()).unwrap().reachable.len());
    }

    #[test]
    #[ignore]
    fn failed_commit_stays_unsaved_and_retries() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        write_file(&mut sh.tree, 1, "f", b"data");
        let good = std::mem::replace(&mut sh.backend.client, client_for("127.0.0.1:1"));
        let e = flush_now(&mut sh).unwrap_err();
        assert_eq!(e.errno(), EIO);
        assert!(sh.unsaved(), "a failed commit must leave the tree unsaved");
        assert!(sh.last_error.is_some());
        assert!(sh.tree.op_getattr(1).is_ok());
        sh.backend.client = good;
        flush_now(&mut sh).unwrap();
        assert!(!sh.unsaved());
        assert!(sh.last_error.is_none());
        sh.backend.close().unwrap();
        let ro = mount(true, false, dir.path());
        assert_eq!(read_file(&ro.tree, &["f"]).unwrap(), b"data");
        assert!(recovery::pending(dir.path(), ZONE).is_none());
    }

    /// A directory refuses the entry that would make its object too large
    /// (ENOSPC at create time); everything else keeps committing.
    #[test]
    #[ignore]
    fn too_large_dir_is_enospc() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        let name = |i: usize| format!("{i:05}{}", "n".repeat(250));
        let mut n = 0;
        let err = loop {
            match sh.tree.op_create(1, OsStr::new(&name(n)), 0o644, 0, 1000, 1000) {
                Ok(_) => n += 1,
                Err(e) => break e,
            }
            assert!(n < 5000);
        };
        assert_eq!(err, ENOSPC);
        flush_now(&mut sh).unwrap();
        sh.tree.op_unlink(1, OsStr::new(&name(0)), 1000, 1000).unwrap();
        let sub = sh.tree.op_mkdir(1, OsStr::new("sub"), 0o755, 0, 1000, 1000).unwrap().ino;
        write_file(&mut sh.tree, sub, "f", b"still committing");
        flush_now(&mut sh).unwrap();
        assert!(!sh.unsaved());
        sh.backend.close().unwrap();
        let ro = mount(true, false, dir.path());
        assert_eq!(ro.tree.op_readdir(1, 0).unwrap().len(), 2 + n);
        assert_eq!(read_file(&ro.tree, &["sub", "f"]).unwrap(), b"still committing");
    }

    /// A file can grow to MAX_FILE_BYTES (its object, the largest a file can
    /// have, is uploaded and committed); a write past that is EFBIG and the
    /// mount keeps committing other changes.
    #[test]
    #[ignore]
    fn file_size_limit_is_efbig_and_mount_keeps_committing() {
        use crate::fs::MAX_FILE_BYTES;
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        let f = write_file(&mut sh.tree, 1, "big", b"start");
        assert_eq!(sh.tree.op_write(f, MAX_FILE_BYTES - 3, b"end"), Ok(3));
        assert_eq!(sh.tree.op_write(f, MAX_FILE_BYTES, b"x"), Err(EFBIG));
        flush_now(&mut sh).unwrap();
        write_file(&mut sh.tree, 1, "other", b"after the big one");
        flush_now(&mut sh).unwrap();
        assert!(!sh.unsaved());
        sh.backend.close().unwrap();
        let ro = mount(true, false, dir.path());
        let big = read_file(&ro.tree, &["big"]).unwrap();
        assert_eq!(big.len() as u64, MAX_FILE_BYTES);
        assert!(big.starts_with(b"start") && big.ends_with(b"end"));
        assert_eq!(read_file(&ro.tree, &["other"]).unwrap(), b"after the big one");
    }

    /// A read-only mount leaves a pending recovery file alone (it mounts the
    /// committed tree) but warns about it, naming the file.
    #[test]
    #[ignore]
    fn read_only_mount_warns_about_pending_recovery_file() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut w = mount(false, false, dir.path());
        write_file(&mut w.tree, 1, "committed", b"c");
        flush_now(&mut w).unwrap();
        write_file(&mut w.tree, 1, "unsaved", b"u");
        let path = w.save_recovery().unwrap();
        w.backend.close().unwrap();
        assert!(pending_recovery_notice(dir.path(), "other.test.").is_none());
        let notice = pending_recovery_notice(dir.path(), ZONE).expect("notice");
        assert!(notice.contains(&path.display().to_string()), "{notice}");
        let ro = mount(true, false, dir.path());
        assert!(read_file(&ro.tree, &["committed"]).is_some());
        assert!(read_file(&ro.tree, &["unsaved"]).is_none());
        assert!(path.exists());
    }

    /// Backstop: an object over the size limit (injected through a tree
    /// built directly) makes commits fail, but the recovery file is still
    /// written and extractable; applying it fails and refuses the mount.
    #[test]
    #[ignore]
    fn oversized_object_still_goes_to_recovery_file() {
        use dnsfs_rs::store::{encode_object, encode_object_uncapped, Meta, Object, MAX_OBJECT_BYTES};
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        let meta = Meta { mode: 0o755, uid: 1000, gid: 1000, atime: (1, 0), mtime: (1, 0), ctime: (1, 0) };
        let empty = encode_object(&Object::File { v: 1, meta: meta.clone(), size: 0, chunks: vec![] }).unwrap();
        let entries = (0..2000).map(|i| (format!("{i:040}"), empty.id.hash.clone())).collect();
        let root = encode_object_uncapped(&Object::Dir { v: 1, meta, entries }).unwrap();
        assert!(root.bytes.len() > MAX_OBJECT_BYTES);
        let store = BlobStore {
            blobs: [(empty.id.clone(), empty.bytes.clone()), (root.id.clone(), root.bytes.clone())].into_iter().collect(),
        };
        sh.tree = TreeFilesystem::from_objects(&root.id.hash, &store).unwrap();
        sh.tree.op_setattr(1, Some(0o700), None, None, None, None, None, None, 1000, 1000).unwrap();
        assert_eq!(flush_now(&mut sh).unwrap_err().errno(), ENOSPC);
        let path = sh.save_recovery().expect("recovery file written");
        assert_eq!(sh.exit_code, 1);
        let base = sh.backend.committed.clone();
        sh.backend.close().unwrap();

        let f = recovery::read(&path).unwrap();
        let out = dir.path().join("out");
        recovery::extract(&f, &client(), &out).unwrap();
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2000);

        let err = open_and_prepare(client(), ZONE, Access::ReadWrite { force: false }, LEASE, dir.path().to_path_buf())
            .err()
            .expect("mount must be refused");
        assert!(err.contains(&path.display().to_string()), "{err}");
        assert!(err.contains("over the 64000-byte limit"), "{err}");
        assert!(path.exists(), "recovery file stays");
        assert!(client().get_txt("_lock").unwrap().is_none(), "lease released");
        assert_eq!(root_in_zone(), base, "zone unchanged");
    }

    #[test]
    #[ignore]
    fn lease_loss_on_commit_writes_recovery_and_remount_applies_it() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        write_file(&mut sh.tree, 1, "keep", b"precious");
        steal_lock();
        let e = flush_now(&mut sh).unwrap_err();
        assert_eq!(e.errno(), EROFS);
        assert_eq!(sh.backend.state, State::LeaseLost);
        assert_eq!(sh.check_writable(), Err(EROFS));
        let path = sh.recovery_written.clone().expect("recovery file written");
        assert!(path.starts_with(dir.path()));
        assert_eq!(sh.exit_code, 1);
        // only once
        assert_eq!(flush_now(&mut sh).unwrap_err().errno(), EROFS);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

        release_foreign_lock();
        let sh2 = mount(false, false, dir.path());
        assert_eq!(read_file(&sh2.tree, &["keep"]).unwrap(), b"precious");
        assert!(recovery::pending(dir.path(), ZONE).is_none());
        let mut sh2 = sh2;
        sh2.backend.close().unwrap();
    }

    /// A recovery file that cannot be applied (here: an object is missing,
    /// so the completeness check fails) refuses the mount, releases the lease
    /// and stays in place.
    #[test]
    #[ignore]
    fn failing_recovery_apply_refuses_mount_and_keeps_file() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        let base = sh.backend.committed.clone();
        sh.backend.close().unwrap();
        // a tree whose file object is left out of the recovery file
        let mut t = TreeFilesystem::from_objects(&base.as_ref().unwrap().root, &BlobStore {
            blobs: client().axfr().unwrap().into_iter()
                .filter_map(|(n, txt)| dnsfs_rs::store::parse_record_name(&n).map(|id| (id, dnsfs_rs::store::join_txt(&txt))))
                .collect(),
        }).unwrap();
        write_file(&mut t, 1, "f", b"recovered?");
        let snap = t.snapshot(&HashSet::new()).unwrap();
        let root_only: Vec<_> = snap.new_blobs.iter().filter(|b| b.id.hash == snap.root).cloned().collect();
        let f = recovery::RecoveryFile::new(ZONE, base.clone(), snap.root.clone(), &root_only).unwrap();
        let path = recovery::write(dir.path(), &f).unwrap();

        let r = open_and_prepare(client(), ZONE, Access::ReadWrite { force: false }, LEASE, dir.path().to_path_buf());
        let err = r.err().expect("mount must be refused");
        assert!(err.contains(&path.display().to_string()), "message names the file: {err}");
        let p = path.display();
        assert!(err.contains(&format!("the file is kept at {p}; retry the mount, or inspect it with `dnsfs-rs recover {p} <dir>`")), "{err}");
        assert!(path.exists(), "recovery file stays");
        assert_eq!(recovery::pending(dir.path(), ZONE).as_deref(), Some(path.as_path()));
        assert!(client().get_txt("_lock").unwrap().is_none(), "lease released");
        assert_eq!(root_in_zone(), base, "zone unchanged");
    }

    #[test]
    #[ignore]
    fn lease_tick_detects_loss_and_saves() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        assert!(lease_tick(&mut sh), "renewal of our own lease succeeds");
        assert!(recovery::pending(dir.path(), ZONE).is_none());
        write_file(&mut sh.tree, 1, "x", b"unsaved");
        steal_lock();
        assert!(!lease_tick(&mut sh));
        assert_eq!(sh.backend.state, State::LeaseLost);
        let p = recovery::pending(dir.path(), ZONE).expect("recovery file");
        assert_eq!(sh.recovery_written.as_deref(), Some(p.as_path()));
        assert!(!lease_tick(&mut sh));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        release_foreign_lock();
    }

    #[test]
    #[ignore]
    fn lease_tick_expiry_without_renewal_turns_read_only() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        write_file(&mut sh.tree, 1, "x", b"unsaved");
        let good = std::mem::replace(&mut sh.backend.client, client_for("127.0.0.1:1"));
        assert!(lease_tick(&mut sh), "a failed renewal before expiry keeps going");
        assert_eq!(sh.backend.state, State::Writable);
        let held = sh.backend.lease.clone();
        sh.backend.lease.as_mut().unwrap().expires = unix_now() - 1;
        assert!(!lease_tick(&mut sh));
        assert_eq!(sh.backend.state, State::LeaseLost);
        assert!(recovery::pending(dir.path(), ZONE).is_some());
        sh.backend.client = good;
        sh.backend.lease = held; // so close() releases the real lock
        sh.backend.close().unwrap();
    }

    #[test]
    #[ignore]
    fn shutdown_flushes_and_releases_lease() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        write_file(&mut sh.tree, 1, "f", b"on unmount");
        let shared = Arc::new(Mutex::new(sh));
        let mut fs = DnsFs::new(shared.clone(), Duration::from_secs(5));
        fs.shutdown();
        let sh = lock(&shared);
        assert!(sh.destroyed);
        assert_eq!(sh.exit_code, 0);
        assert!(!sh.unsaved());
        assert!(sh.backend.lease.is_none());
        assert!(client().get_txt("_lock").unwrap().is_none(), "lease released");
        let ro = mount(true, false, dir.path());
        assert_eq!(read_file(&ro.tree, &["f"]).unwrap(), b"on unmount");
    }

    #[test]
    #[ignore]
    fn shutdown_after_lease_loss_writes_recovery_and_exit_1() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut sh = mount(false, false, dir.path());
        write_file(&mut sh.tree, 1, "f", b"lost");
        sh.backend.state = State::LeaseLost;
        let shared = Arc::new(Mutex::new(sh));
        let mut fs = DnsFs::new(shared.clone(), Duration::from_secs(5));
        fs.shutdown();
        let sh = lock(&shared);
        assert_eq!(sh.exit_code, 1);
        assert!(recovery::pending(dir.path(), ZONE).is_some());
        drop(sh);
        reset_zone();
    }

    #[test]
    #[ignore]
    fn read_only_mount_shutdown_just_closes() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let mut w = mount(false, false, dir.path());
        w.backend.close().unwrap();
        let ro = mount(true, false, dir.path());
        assert_eq!(ro.check_writable(), Err(EROFS));
        let shared = Arc::new(Mutex::new(ro));
        DnsFs::new(shared.clone(), Duration::from_secs(5)).shutdown();
        assert_eq!(lock(&shared).exit_code, 0);
    }
}
