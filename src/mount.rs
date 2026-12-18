//! Mounting: the FUSE adapter (`DnsFs`) around the in-memory tree and the DNS
//! backend, flushing (`flush_now`), the background flush, lease and fsync
//! threads, and `run_mount`.
//!
//! Locking: `Shared` holds two locks.
//!
//! - `fs` (`FsState`): the tree, plus a copy of the backend state for the
//!   read-only checks. FUSE requests take only this lock, and nobody talks
//!   to DNS while holding it, so the filesystem stays responsive while the
//!   server is slow or down.
//! - `dns` (`DnsState`): the backend. Every DNS call (commit, GC, lease
//!   renewal, release) runs under this lock, which serialises them.
//!
//! Lock order: `dns` before `fs`, never the other way round. A flush holds
//! `dns` throughout and takes `fs` only briefly: to snapshot the tree (the
//! snapshot reads `backend.known`, which only changes under `dns`, so no
//! upload or GC can slip in between), then again to record the outcome.
//! Changes made while a commit is in flight mark the tree dirty again and go
//! out with the next flush.
//!
//! fuser serves requests on one thread, so `fsync`, `fsyncdir` and the flush
//! on `close` hand their reply to a flush worker instead of committing
//! inline; requests queued while a flush runs share the next one.
//!
//! The lease thread's renewal waits for a running flush (both need `dns`).
//! It raises `renewal_waiting` while it waits, and `flush_now` does not start
//! while that is set; the mutex itself is not fair, so back-to-back flushes
//! could otherwise starve it. This is not strict priority: a flush that
//! checked the flag just before it was raised may still get the lock first,
//! so a renewal waits for at most one more flush per flushing thread.
//! Flushes are bounded by the DNS timeouts per batch, so with the default
//! lease (60 s, renewed every 20 s) this leaves a wide margin; a renewal that
//! cannot get through before our own expiry turns the mount read-only
//! (`LeaseLost`). No thread sleeps while holding a lock.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fuser::{
    FileAttr, Filesystem, KernelConfig, MountOption, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow,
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
/// How often a flush held back by a waiting lease renewal checks again.
const RENEWAL_POLL: Duration = Duration::from_millis(10);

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

/// The tree side of `Shared`: everything FUSE requests touch.
pub struct FsState {
    pub tree: TreeFilesystem,
    /// `backend.state` as of the last DNS call; updated under both locks.
    pub state: State,
    /// A snapshot was taken (so the tree reads clean) but is not committed:
    /// its commit is running or failed.
    needs_commit: bool,
    /// File handles with writes that may not be committed, each with the
    /// number of its latest write (see `note_write`).
    written: HashMap<u64, u64>,
    /// Number of the latest write through a file handle.
    write_seq: u64,
}

impl FsState {
    /// True if the tree holds changes that are not committed.
    pub fn unsaved(&self) -> bool {
        self.tree.is_dirty() || self.needs_commit
    }

    /// Record a write through `fh`: until a commit covers it, closing `fh`
    /// must flush.
    fn note_write(&mut self, fh: u64) {
        self.write_seq += 1;
        self.written.insert(fh, self.write_seq);
    }

    /// A commit of a snapshot taken at `write_seq == seq` landed: handles
    /// whose writes all came before it have nothing left to flush.
    fn committed_through(&mut self, seq: u64) {
        self.written.retain(|_, w| *w > seq);
    }

    fn check_writable(&self) -> Result<(), c_int> {
        match self.state {
            State::Writable => Ok(()),
            State::ReadOnly | State::LeaseLost => Err(EROFS),
        }
    }
}

/// The DNS side of `Shared`: the backend and what the mount reports at exit.
pub struct DnsState {
    pub backend: Backend,
    /// Process exit code once unmounted: 1 if changes could not be saved.
    pub exit_code: i32,
    pub last_error: Option<String>,
    recovery_dir: PathBuf,
    /// The recovery file written for the unsaved changes, if any (written once).
    recovery_written: Option<PathBuf>,
    /// `DnsFs::shutdown` (destroy) has run: final flush done, lease released.
    destroyed: bool,
}

impl DnsState {
    /// Write the unsaved changes of `fs` to a recovery file (once per mount)
    /// and report its path at error level and on stderr. Sets `exit_code` to 1.
    pub fn save_recovery(&mut self, fs: &mut FsState) -> Option<PathBuf> {
        if let Some(p) = &self.recovery_written {
            return Some(p.clone());
        }
        if !fs.unsaved() {
            return None;
        }
        self.exit_code = 1;
        // Empty `known`: the file must carry every object of the tree, since
        // another writer may garbage-collect what we uploaded. Uncapped: an
        // object too large for DNS must not cost the user all unsaved work.
        let snap = match fs.tree.snapshot_uncapped(&HashSet::new()) {
            Ok(s) => s,
            Err(e) => {
                error!("cannot save unsaved changes: {e}");
                eprintln!("dnsfs: cannot save unsaved changes: {e}");
                return None;
            }
        };
        fs.needs_commit = true; // the snapshot made the tree read clean
        let file = self.backend.recovery_file(&snap);
        match recovery::write(&self.recovery_dir, &file) {
            Ok(p) => {
                error!("unsaved changes written to recovery file {}", p.display());
                eprintln!(
                    "dnsfs: unsaved changes written to recovery file {}",
                    p.display()
                );
                self.recovery_written = Some(p.clone());
                Some(p)
            }
            Err(e) => {
                error!(
                    "cannot write recovery file in {}: {e}",
                    self.recovery_dir.display()
                );
                eprintln!(
                    "dnsfs: cannot write recovery file in {}: {e}",
                    self.recovery_dir.display()
                );
                None
            }
        }
    }
}

/// State shared by the FUSE thread and the flush timer, lease and fsync
/// threads. See the module docs for the locking rules.
pub struct Shared {
    fs: Mutex<FsState>,
    dns: Mutex<DnsState>,
    /// The lease thread wants `dns`; flushes that have not started wait.
    renewal_waiting: AtomicBool,
}

impl Shared {
    pub fn new(tree: TreeFilesystem, backend: Backend, recovery_dir: PathBuf) -> Self {
        Shared {
            fs: Mutex::new(FsState {
                tree,
                state: backend.state,
                needs_commit: false,
                written: HashMap::new(),
                write_seq: 0,
            }),
            dns: Mutex::new(DnsState {
                backend,
                exit_code: 0,
                last_error: None,
                recovery_dir,
                recovery_written: None,
                destroyed: false,
            }),
            renewal_waiting: AtomicBool::new(false),
        }
    }

    /// The tree lock. Never take `dns` while holding it.
    pub fn fs(&self) -> MutexGuard<'_, FsState> {
        self.fs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The DNS lock; may wait for a running DNS call.
    pub fn dns(&self) -> MutexGuard<'_, DnsState> {
        self.dns.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Write a recovery file for the unsaved changes (see `DnsState::save_recovery`).
    #[cfg(test)]
    pub fn save_recovery(&self) -> Option<PathBuf> {
        let mut d = self.dns();
        let r = d.save_recovery(&mut self.fs());
        r
    }
}

#[derive(Debug)]
pub enum FlushError {
    Commit(CommitError),
    /// An object would exceed the size limit.
    TooLarge {
        dir: bool,
    },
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
        matches!(
            self,
            FlushError::Commit(CommitError::Dns(_) | CommitError::Io(_))
        )
    }
}

impl fmt::Display for FlushError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlushError::Commit(e) => e.fmt(f),
            FlushError::TooLarge { dir: true } => {
                f.write_str("a directory has too many entries to store")
            }
            FlushError::TooLarge { dir: false } => f.write_str("a file is too large to store"),
            FlushError::Store(e) => e.fmt(f),
        }
    }
}

/// Commit the tree if it has unsaved changes: snapshot, upload, commit `_root`,
/// then GC (a GC failure is only logged). On failure the changes stay unsaved
/// and the next flush retries; on a lost lease they go to a recovery file.
///
/// The tree lock is held only for the snapshot and to record the outcome;
/// the DNS calls run with just the DNS lock held.
pub fn flush_now(shared: &Shared) -> Result<(), FlushError> {
    while shared.renewal_waiting.load(Ordering::SeqCst) {
        thread::sleep(RENEWAL_POLL);
    }
    let mut d = shared.dns();
    let (snap, snap_seq) = {
        let mut f = shared.fs();
        f.state = d.backend.state;
        if !f.unsaved() {
            // Everything acknowledged so far is committed.
            f.written.clear();
            return Ok(());
        }
        match d.backend.state {
            State::Writable => {}
            State::LeaseLost => {
                d.save_recovery(&mut f);
                return Err(FlushError::Commit(CommitError::LeaseLost));
            }
            State::ReadOnly => return Err(FlushError::Commit(CommitError::ReadOnly)),
        }
        // Until the commit lands, the tree is unsaved even though it reads clean.
        f.needs_commit = true;
        match f.tree.snapshot(&d.backend.known) {
            Ok(s) => (s, f.write_seq),
            Err(e) => {
                d.last_error = Some(e.to_string());
                return Err(match e {
                    StoreError::TooLarge(_) => FlushError::TooLarge {
                        dir: f.tree.too_large_dir().unwrap_or(false),
                    },
                    e => FlushError::Store(e),
                });
            }
        }
    };
    let result = match d.backend.commit(&snap) {
        Ok(()) => {
            // Changes made meanwhile have marked the tree dirty again, and
            // their handles keep a write number above `snap_seq`.
            let mut f = shared.fs();
            f.needs_commit = false;
            f.committed_through(snap_seq);
            drop(f);
            d.last_error = None;
            debug!("committed root {}", snap.root);
            if let Err(e) = d.backend.gc(&snap.reachable) {
                warn!("garbage collection after commit failed: {e}");
            }
            Ok(())
        }
        Err(e) => {
            d.last_error = Some(e.to_string());
            if matches!(e, CommitError::LeaseLost) {
                error!(
                    "write lease on zone {} lost; the mount is read-only now",
                    d.backend.zone
                );
                let mut f = shared.fs();
                f.state = d.backend.state;
                d.save_recovery(&mut f);
            }
            Err(FlushError::Commit(e))
        }
    };
    shared.fs().state = d.backend.state;
    result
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
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn flush_timer(shared: Arc<Shared>, stop: Arc<AtomicBool>, interval: Duration) {
    while !sleep_or_stop(&stop, interval) {
        let due = {
            let f = shared.fs();
            f.state == State::Writable && f.unsaved()
        };
        if due {
            if let Err(e) = flush_now(&shared) {
                warn!("background flush failed: {e}");
            }
        }
    }
}

/// One lease-thread tick: renew; on loss (or our own expiry passing without a
/// renewal) turn read-only and save unsaved changes. Returns false once the
/// lease is gone for good.
fn lease_tick(shared: &Shared) -> bool {
    shared.renewal_waiting.store(true, Ordering::SeqCst);
    let mut d = shared.dns();
    shared.renewal_waiting.store(false, Ordering::SeqCst);
    let keep = match d.backend.state {
        State::Writable => match d.backend.renew_lease() {
            Ok(()) => {
                debug!("lease renewed");
                true
            }
            Err(CommitError::LeaseLost) => {
                error!(
                    "write lease on zone {} lost; the mount is read-only now",
                    d.backend.zone
                );
                false
            }
            Err(e) => {
                warn!("renewing the write lease failed: {e}");
                let expires = d.backend.lease.as_ref().map(|l| l.expires).unwrap_or(0);
                if unix_now() >= expires {
                    error!(
                        "write lease on zone {} expired without renewal; the mount is read-only now",
                        d.backend.zone
                    );
                    d.backend.state = State::LeaseLost;
                    false
                } else {
                    true
                }
            }
        },
        State::LeaseLost | State::ReadOnly => false,
    };
    let mut f = shared.fs();
    f.state = d.backend.state;
    if d.backend.state == State::LeaseLost {
        d.save_recovery(&mut f);
    }
    keep
}

fn lease_keeper(shared: Arc<Shared>, stop: Arc<AtomicBool>, every: Duration) {
    while !sleep_or_stop(&stop, every) {
        if !lease_tick(&shared) {
            break;
        }
    }
}

/// A flush requested by `fsync`, `fsyncdir` or `close`, answered once a
/// flush started after the request has finished.
struct FlushJob {
    reply: ReplyEmpty,
    what: &'static str,
}

/// Reply to `job` with the outcome `r`. A failed flush leaves `written`
/// alone, so a later close of the same open file flushes (and reports) again.
fn answer(job: FlushJob, r: &Result<(), FlushError>) {
    match r {
        Ok(()) => job.reply.ok(),
        Err(e) => {
            warn!("{} failed: {e}", job.what);
            job.reply.error(e.errno())
        }
    }
}

/// Runs flushes for queued jobs off the FUSE thread. Every job waiting when
/// a flush starts is answered with that flush's outcome: the snapshot is
/// taken after they were queued, so it covers their writes.
fn flush_worker(shared: Arc<Shared>, rx: Receiver<FlushJob>) {
    while let Ok(first) = rx.recv() {
        let jobs: Vec<FlushJob> = std::iter::once(first).chain(rx.try_iter()).collect();
        let r = flush_now(&shared);
        for job in jobs {
            answer(job, &r);
        }
    }
}

/// The mounted filesystem: FUSE requests → `TreeFilesystem`, guarded by the
/// backend state, with flushing on `fsync`/`flush`/`destroy` and three threads.
pub struct DnsFs {
    shared: Arc<Shared>,
    flush_interval: Duration,
    timer_stop: Arc<AtomicBool>,
    lease_stop: Arc<AtomicBool>,
    timer: Option<JoinHandle<()>>,
    lease: Option<JoinHandle<()>>,
    flush_tx: Option<Sender<FlushJob>>,
    flusher: Option<JoinHandle<()>>,
}

impl DnsFs {
    pub fn new(shared: Arc<Shared>, flush_interval: Duration) -> Self {
        let (tx, rx) = mpsc::channel();
        let s = shared.clone();
        DnsFs {
            shared,
            flush_interval,
            timer_stop: Arc::new(AtomicBool::new(false)),
            lease_stop: Arc::new(AtomicBool::new(false)),
            timer: None,
            lease: None,
            flush_tx: Some(tx),
            flusher: Some(thread::spawn(move || flush_worker(s, rx))),
        }
    }

    fn fs(&self) -> MutexGuard<'_, FsState> {
        self.shared.fs()
    }

    /// Run a mutating op: EROFS unless writable.
    fn mutate<T>(&self, f: impl FnOnce(&mut FsState) -> Result<T, c_int>) -> Result<T, c_int> {
        let mut fs = self.fs();
        fs.check_writable()?;
        f(&mut fs)
    }

    /// Hand a flush to the worker; if it is gone, flush here.
    fn queue_flush(&self, reply: ReplyEmpty, what: &'static str) {
        let job = FlushJob { reply, what };
        let job = match &self.flush_tx {
            Some(tx) => match tx.send(job) {
                Ok(()) => return,
                Err(mpsc::SendError(job)) => job,
            },
            None => job,
        };
        answer(job, &flush_now(&self.shared));
    }

    fn stop_thread(flag: &AtomicBool, handle: Option<JoinHandle<()>>) {
        flag.store(true, Ordering::SeqCst);
        DnsFs::join(handle);
    }

    fn join(handle: Option<JoinHandle<()>>) {
        if let Some(h) = handle {
            if h.join().is_err() {
                error!("a background thread panicked");
            }
        }
    }

    /// Final flush with retries, then recovery file if needed, then release the lease.
    fn shutdown(&mut self) {
        DnsFs::stop_thread(&self.timer_stop, self.timer.take());
        // Answers any queued fsync/close first.
        drop(self.flush_tx.take());
        DnsFs::join(self.flusher.take());
        // The lease thread keeps renewing while the final flush retries.
        let deadline = Instant::now() + FINAL_FLUSH_WINDOW;
        let mut failed = false;
        while self.shared.dns().backend.state == State::Writable {
            match flush_now(&self.shared) {
                Ok(()) => break,
                Err(e) if e.retryable() && Instant::now() + FINAL_FLUSH_BACKOFF < deadline => {
                    warn!("final flush failed ({e}); retrying");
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
        let mut d = self.shared.dns();
        let mut f = self.shared.fs();
        if failed || (d.backend.state == State::LeaseLost && f.unsaved()) {
            d.save_recovery(&mut f);
            d.exit_code = 1;
        }
        if let Err(e) = d.backend.close() {
            warn!("releasing the write lease: {e}");
        }
        f.state = d.backend.state;
        d.destroyed = true;
    }
}

impl Filesystem for DnsFs {
    fn init(&mut self, _req: &Request<'_>, _config: &mut KernelConfig) -> Result<(), c_int> {
        let writable = self.fs().state == State::Writable;
        if writable {
            let (s, stop, every) = (
                self.shared.clone(),
                self.timer_stop.clone(),
                self.flush_interval,
            );
            self.timer = Some(thread::spawn(move || flush_timer(s, stop, every)));
            let every = (self.shared.dns().backend.lease_ttl() / 3).max(Duration::from_secs(1));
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
        match self.fs().tree.op_getattr(ino) {
            Ok(a) => reply.attr(&TTL, &a),
            Err(e) => reply.error(e),
        }
    }

    fn lookup(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEntry) {
        match self.fs().tree.op_lookup(parent, name) {
            Ok(a) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        match self.fs().tree.op_readdir(ino, offset) {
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
        let mut fs = self.fs();
        let wants_write = flags & libc::O_ACCMODE != libc::O_RDONLY || flags & libc::O_TRUNC != 0;
        if wants_write {
            if let Err(e) = fs.check_writable() {
                return reply.error(e);
            }
        }
        match fs.tree.op_open(ino, flags, req.uid(), req.gid()) {
            Ok(fh) => reply.opened(fh, 0),
            Err(e) => reply.error(e),
        }
    }

    fn read(
        &mut self,
        _req: &Request,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 {
            return reply.error(EINVAL);
        }
        match self.fs().tree.op_read(ino, offset as u64, size) {
            Ok(d) => reply.data(&d),
            Err(e) => reply.error(e),
        }
    }

    fn readlink(&mut self, _req: &Request, ino: u64, reply: ReplyData) {
        match self.fs().tree.op_readlink(ino) {
            Ok(d) => reply.data(&d),
            Err(e) => reply.error(e),
        }
    }

    fn write(
        &mut self,
        _req: &Request,
        ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        if fh & crate::fs::FILE_HANDLE_WRITE_BIT == 0 {
            return reply.error(libc::EBADF);
        }
        if offset < 0 {
            return reply.error(EINVAL);
        }
        let r = self.mutate(|fs| {
            let n = fs.tree.op_write(ino, offset as u64, data)?;
            fs.note_write(fh);
            Ok(n)
        });
        match r {
            Ok(n) => reply.written(n),
            Err(e) => reply.error(e),
        }
    }

    fn flush(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _lock_owner: u64,
        reply: ReplyEmpty,
    ) {
        // Only writes not yet covered by a commit need a flush; a file whose
        // data is committed closes at once, whatever else is unsaved.
        if !self.fs().written.contains_key(&fh) {
            return reply.ok();
        }
        self.queue_flush(reply, "flush on close");
    }

    fn fsync(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        // A successful flush clears `fh` from `written`; a failed one leaves
        // it, so closing the file flushes (and fails) again.
        self.queue_flush(reply, "fsync");
    }

    fn fsyncdir(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        self.queue_flush(reply, "fsync on a directory");
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        // The kernel ignores release errors; `flush` already reported any.
        self.fs().written.remove(&fh);
        reply.ok();
    }

    fn create(
        &mut self,
        req: &Request,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let (read, write) = match flags & libc::O_ACCMODE {
            libc::O_RDONLY => (true, false),
            libc::O_WRONLY => (false, true),
            libc::O_RDWR => (true, true),
            _ => return reply.error(EINVAL),
        };
        let r = self.mutate(|fs| {
            let a = fs
                .tree
                .op_create(parent, name, mode, umask, req.uid(), req.gid())?;
            let fh = fs.tree.new_file_handle(read, write);
            // Closing the new file commits it, like closing after a write.
            fs.note_write(fh);
            Ok((a, fh))
        });
        match r {
            Ok((a, fh)) => reply.created(&TTL, &a, 0, fh, 0),
            Err(e) => reply.error(e),
        }
    }

    fn mkdir(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    ) {
        match self.mutate(|fs| {
            fs.tree
                .op_mkdir(parent, name, mode, umask, req.uid(), req.gid())
        }) {
            Ok(a) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        match self.mutate(|fs| fs.tree.op_rmdir(parent, name, req.uid(), req.gid())) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&mut self, req: &Request, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        match self.mutate(|fs| fs.tree.op_unlink(parent, name, req.uid(), req.gid())) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rename(
        &mut self,
        req: &Request,
        parent: u64,
        name: &OsStr,
        new_parent: u64,
        new_name: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        let r = self.mutate(|fs| {
            if flags & !RENAME_NOREPLACE != 0 {
                return Err(EINVAL); // RENAME_EXCHANGE / RENAME_WHITEOUT
            }
            if flags & RENAME_NOREPLACE != 0 && fs.tree.find_child(new_parent, new_name).is_some() {
                return Err(EEXIST);
            }
            fs.tree
                .op_rename(parent, name, new_parent, new_name, req.uid(), req.gid())
        });
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn symlink(
        &mut self,
        req: &Request,
        parent: u64,
        link_name: &OsStr,
        target: &Path,
        reply: ReplyEntry,
    ) {
        match self.mutate(|fs| {
            fs.tree
                .op_symlink(parent, link_name, target, req.uid(), req.gid())
        }) {
            Ok(a) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }

    fn setattr(
        &mut self,
        req: &Request,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let r = self.mutate(|fs| {
            let a: FileAttr = fs.tree.op_setattr(
                ino,
                mode,
                uid,
                gid,
                size,
                atime,
                mtime,
                fh,
                req.uid(),
                req.gid(),
            )?;
            if let Some(fh) = fh {
                fs.note_write(fh);
            }
            Ok(a)
        });
        match r {
            Ok(a) => reply.attr(&TTL, &a),
            Err(e) => reply.error(e),
        }
    }

    fn access(&mut self, req: &Request<'_>, ino: u64, mask: i32, reply: ReplyEmpty) {
        let fs = self.fs();
        if mask & libc::W_OK != 0 && fs.check_writable().is_err() {
            return reply.error(EROFS);
        }
        match fs.tree.op_access(ino, mask, req.uid(), req.gid()) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        let s = self.fs().tree.statfs_values();
        reply.statfs(
            s.blocks, s.bfree, s.bavail, s.files, s.ffree, s.bsize, s.namelen, s.frsize,
        );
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
pub fn prepare(
    backend: &mut Backend,
    mut root: Hash,
    mut store: BlobStore,
    recovery_dir: &Path,
) -> Result<TreeFilesystem, String> {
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
                    eprintln!(
                        "dnsfs: recovery file not applied (zone changed); kept as {}",
                        kept.display()
                    );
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
    let mut tree = TreeFilesystem::from_objects(&root, &store)
        .map_err(|e| format!("the zone's filesystem is damaged: {e}"))?;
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
pub fn open_and_prepare(
    client: DnsClient,
    zone: &str,
    access: Access,
    lease: Duration,
    dir: PathBuf,
) -> Result<Shared, String> {
    let (mut backend, root, store) =
        Backend::open(client, zone, access, lease).map_err(|e| e.to_string())?;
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
            eprintln!(
                "dnsfs: cannot read key file {}: {e}",
                opts.key_file.display()
            );
            return 1;
        }
    };
    let client =
        match parse_key_file(&key_text).and_then(|k| DnsClient::new(&opts.server, &opts.zone, k)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("dnsfs: {e}");
                return 1;
            }
        };
    let access = if opts.read_only {
        Access::ReadOnly
    } else {
        Access::ReadWrite { force: opts.force }
    };
    let shared = match open_and_prepare(
        client,
        &opts.zone,
        access,
        opts.lease,
        recovery::recovery_dir(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dnsfs: {e}");
            return 1;
        }
    };
    let (zone, writable) = {
        let d = shared.dns();
        (d.backend.zone.clone(), d.backend.state == State::Writable)
    };
    let shared = Arc::new(shared);

    let mut options = vec![
        MountOption::FSName("dnsfs".to_string()),
        MountOption::Subtype("dnsfs".to_string()),
    ];
    options.push(if writable {
        MountOption::RW
    } else {
        MountOption::RO
    });
    if opts.allow_other {
        options.push(MountOption::AllowOther);
        options.push(MountOption::AutoUnmount);
    }
    info!(
        "mounting zone {zone} on {}{}",
        opts.mountpoint.display(),
        if writable { "" } else { " (read-only)" }
    );
    let fs = DnsFs::new(shared.clone(), opts.flush_interval);
    if let Err(e) = fuser::mount2(fs, &opts.mountpoint, &options) {
        let mut sh = shared.dns();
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
    let code = shared.dns().exit_code;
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
        let ops: Vec<Op> = c
            .axfr()
            .unwrap()
            .into_keys()
            .map(|name| Op::DeleteRrset { name })
            .collect();
        for batch in pack_ops(ops, 60_000, ZONE, &[]) {
            c.update(&Update {
                prereqs: vec![],
                ops: batch,
            })
            .unwrap();
        }
    }

    /// Open + prepare, like `run_mount` without the kernel.
    fn mount(read_only: bool, force: bool, dir: &Path) -> Shared {
        let access = if read_only {
            Access::ReadOnly
        } else {
            Access::ReadWrite { force }
        };
        let (mut b, root, store) = Backend::open(client(), ZONE, access, LEASE).expect("open");
        let tree = prepare(&mut b, root, store, dir).expect("prepare");
        Shared::new(tree, b, dir.to_path_buf())
    }

    fn steal_lock() {
        let other = LockValue {
            holder: "other:1:00".into(),
            expires: unix_now() + 600,
        };
        client()
            .update(&Update {
                prereqs: vec![],
                ops: vec![
                    Op::DeleteRrset {
                        name: "_lock".into(),
                    },
                    Op::AddTxt {
                        name: "_lock".into(),
                        value: other.to_txt(),
                        ttl: 0,
                    },
                ],
            })
            .unwrap();
    }

    fn release_foreign_lock() {
        client()
            .update(&Update {
                prereqs: vec![],
                ops: vec![Op::DeleteRrset {
                    name: "_lock".into(),
                }],
            })
            .unwrap();
    }

    fn read_file(t: &TreeFilesystem, path: &[&str]) -> Option<Vec<u8>> {
        let mut ino = 1;
        for p in path {
            ino = t.find_child(ino, OsStr::new(p))?;
        }
        t.op_read(ino, 0, u32::MAX).ok()
    }

    fn write_file(t: &mut TreeFilesystem, parent: u64, name: &str, data: &[u8]) -> u64 {
        let a = t
            .op_create(parent, OsStr::new(name), 0o644, 0, 1000, 1000)
            .unwrap();
        t.op_write(a.ino, 0, data).unwrap();
        a.ino
    }

    fn root_in_zone() -> Option<RootValue> {
        client()
            .get_txt("_root")
            .unwrap()
            .as_ref()
            .and_then(RootValue::parse)
    }

    #[test]
    #[ignore]
    fn flush_commits_and_survives_remount() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = mount(false, false, dir.path());
        assert!(!sh.fs().unsaved());
        flush_now(&sh).unwrap(); // nothing to do
        let d = sh
            .fs()
            .tree
            .op_mkdir(1, OsStr::new("d"), 0o755, 0, 1000, 1000)
            .unwrap()
            .ino;
        write_file(&mut sh.fs().tree, d, "f", b"hello");
        sh.fs()
            .tree
            .op_symlink(1, OsStr::new("l"), Path::new("d/f"), 1000, 1000)
            .unwrap();
        assert!(sh.fs().unsaved());
        flush_now(&sh).unwrap();
        assert!(!sh.fs().unsaved());
        let committed = root_in_zone().unwrap();
        // overwrite: the old file content becomes garbage and is collected
        let f = sh.fs().tree.find_child(d, OsStr::new("f")).unwrap();
        sh.fs().tree.op_truncate(f, 0).unwrap();
        sh.fs().tree.op_write(f, 0, b"bye").unwrap();
        flush_now(&sh).unwrap();
        assert_eq!(root_in_zone().unwrap().generation, committed.generation + 1);
        sh.dns().backend.close().unwrap();

        let ro = mount(true, false, dir.path());
        assert_eq!(read_file(&ro.fs().tree, &["d", "f"]).unwrap(), b"bye");
        let l = ro.fs().tree.find_child(1, OsStr::new("l")).unwrap();
        assert_eq!(ro.fs().tree.op_readlink(l).unwrap(), b"d/f");
        // the zone holds exactly the reachable objects (GC ran)
        let names = client().axfr().unwrap();
        let objects = names.keys().filter(|n| !n.starts_with('_')).count();
        assert_eq!(
            objects,
            ro.fs()
                .tree
                .snapshot(&HashSet::new())
                .unwrap()
                .reachable
                .len()
        );
    }

    /// While a commit waits on a server that never answers, the tree lock is
    /// free: reads and writes go on. Changes made during the stalled commit
    /// stay unsaved and go out with the next flush.
    #[test]
    #[ignore]
    fn tree_stays_usable_while_commit_stalls() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = Arc::new(mount(false, false, dir.path()));
        write_file(&mut sh.fs().tree, 1, "before", b"queued for commit");
        // Accepts connections (the kernel completes the handshake) but never replies.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap().to_string();
        let good = std::mem::replace(&mut sh.dns().backend.client, client_for(&addr));

        let flusher = {
            let sh = sh.clone();
            thread::spawn(move || flush_now(&sh).map_err(|e| e.errno()))
        };
        let started = Instant::now();
        while sh.dns.try_lock().is_ok() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "flush did not start"
            );
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(200)); // well inside the stalled commit

        let t = Instant::now();
        {
            let mut f = sh.fs();
            assert_eq!(
                read_file(&f.tree, &["before"]).unwrap(),
                b"queued for commit"
            );
            write_file(&mut f.tree, 1, "during", b"written while the commit stalls");
            assert!(f.unsaved());
        }
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "tree lock held across DNS I/O: {:?}",
            t.elapsed()
        );
        assert!(
            !flusher.is_finished(),
            "the commit should still be waiting on the silent server"
        );

        assert_eq!(flusher.join().unwrap(), Err(EIO));
        assert!(sh.fs().unsaved());
        sh.dns().backend.client = good;
        flush_now(&sh).unwrap();
        assert!(!sh.fs().unsaved());
        sh.dns().backend.close().unwrap();
        let ro = mount(true, false, dir.path());
        assert_eq!(
            read_file(&ro.fs().tree, &["before"]).unwrap(),
            b"queued for commit"
        );
        assert_eq!(
            read_file(&ro.fs().tree, &["during"]).unwrap(),
            b"written while the commit stalls"
        );
    }

    /// A TCP proxy to the test server that holds every connection for
    /// `delay` before forwarding it. Stops accepting when dropped.
    struct SlowProxy {
        addr: String,
        stop: Arc<AtomicBool>,
        acceptor: Option<JoinHandle<()>>,
    }

    impl Drop for SlowProxy {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(&self.addr); // wake the acceptor
            if let Some(h) = self.acceptor.take() {
                let _ = h.join();
            }
        }
    }

    fn slow_proxy(delay: Duration) -> SlowProxy {
        use std::net::{Shutdown, TcpListener, TcpStream};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let acceptor = thread::spawn(move || {
            for c in l.incoming() {
                if stopped.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(mut c) = c else { return };
                thread::spawn(move || {
                    thread::sleep(delay);
                    let Ok(mut s) = TcpStream::connect(SERVER) else {
                        return;
                    };
                    let (mut c2, mut s2) = (c.try_clone().unwrap(), s.try_clone().unwrap());
                    let up = thread::spawn(move || {
                        let _ = std::io::copy(&mut c2, &mut s2);
                        let _ = s2.shutdown(Shutdown::Write);
                    });
                    let _ = std::io::copy(&mut s, &mut c);
                    let _ = c.shutdown(Shutdown::Both);
                    let _ = up.join();
                });
            }
        });
        SlowProxy {
            addr,
            stop,
            acceptor: Some(acceptor),
        }
    }

    /// A commit that succeeds while the tree changes underneath it: the
    /// change made during the commit is not part of it, so the tree stays
    /// unsaved and the next flush commits it.
    #[test]
    #[ignore]
    fn change_during_successful_commit_goes_out_next() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = Arc::new(mount(false, false, dir.path()));
        {
            let mut f = sh.fs();
            write_file(&mut f.tree, 1, "before", b"in the first commit");
            f.note_write(10); // a handle that wrote before the snapshot
        }
        let proxy = slow_proxy(Duration::from_millis(400));
        let good = std::mem::replace(&mut sh.dns().backend.client, client_for(&proxy.addr));

        let flusher = {
            let sh = sh.clone();
            thread::spawn(move || flush_now(&sh).map_err(|e| e.errno()))
        };
        let started = Instant::now();
        while sh.dns.try_lock().is_ok() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "flush did not start"
            );
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(100)); // inside the delayed commit
        {
            let mut f = sh.fs();
            write_file(&mut f.tree, 1, "during", b"after the snapshot");
            f.note_write(11); // a handle that wrote during the commit
        }
        assert!(
            !flusher.is_finished(),
            "the commit should still be in flight"
        );

        assert_eq!(flusher.join().unwrap(), Ok(()));
        assert!(
            sh.fs().unsaved(),
            "a change made during a successful commit must stay unsaved"
        );
        let pending: Vec<u64> = sh.fs().written.keys().copied().collect();
        assert_eq!(
            pending,
            [11],
            "only the handle whose write the commit did not cover still needs a flush"
        );
        {
            let ro = mount(true, false, dir.path());
            assert!(read_file(&ro.fs().tree, &["before"]).is_some());
            assert!(
                read_file(&ro.fs().tree, &["during"]).is_none(),
                "not part of the first commit"
            );
        }
        sh.dns().backend.client = good;
        drop(proxy);
        flush_now(&sh).unwrap();
        assert!(!sh.fs().unsaved());
        assert!(sh.fs().written.is_empty());
        sh.dns().backend.close().unwrap();
        let ro = mount(true, false, dir.path());
        assert_eq!(
            read_file(&ro.fs().tree, &["during"]).unwrap(),
            b"after the snapshot"
        );
    }

    /// A waiting lease renewal goes ahead of flushes that have not started.
    #[test]
    #[ignore]
    fn flush_holds_back_while_renewal_waits() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = Arc::new(mount(false, false, dir.path()));
        write_file(&mut sh.fs().tree, 1, "f", b"x");
        /// Lowers the flag even if the test fails, so the flusher cannot spin forever.
        struct Lower(Arc<Shared>);
        impl Drop for Lower {
            fn drop(&mut self) {
                self.0.renewal_waiting.store(false, Ordering::SeqCst);
            }
        }
        let _lower = Lower(sh.clone());
        sh.renewal_waiting.store(true, Ordering::SeqCst);
        let flusher = {
            let sh = sh.clone();
            thread::spawn(move || flush_now(&sh).map_err(|e| e.errno()))
        };
        thread::sleep(Duration::from_millis(300));
        assert!(!flusher.is_finished(), "flush must wait for the renewal");
        assert!(
            sh.dns.try_lock().is_ok(),
            "the held-back flush must not hold the DNS lock"
        );
        assert!(lease_tick(&sh), "the renewal gets through");
        assert_eq!(flusher.join().unwrap(), Ok(()));
        assert!(!sh.fs().unsaved());
        sh.dns().backend.close().unwrap();
    }

    #[test]
    #[ignore]
    fn failed_commit_stays_unsaved_and_retries() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = mount(false, false, dir.path());
        write_file(&mut sh.fs().tree, 1, "f", b"data");
        let good = std::mem::replace(&mut sh.dns().backend.client, client_for("127.0.0.1:1"));
        let e = flush_now(&sh).unwrap_err();
        assert_eq!(e.errno(), EIO);
        assert!(
            sh.fs().unsaved(),
            "a failed commit must leave the tree unsaved"
        );
        assert!(sh.dns().last_error.is_some());
        assert!(sh.fs().tree.op_getattr(1).is_ok());
        sh.dns().backend.client = good;
        flush_now(&sh).unwrap();
        assert!(!sh.fs().unsaved());
        assert!(sh.dns().last_error.is_none());
        sh.dns().backend.close().unwrap();
        let ro = mount(true, false, dir.path());
        assert_eq!(read_file(&ro.fs().tree, &["f"]).unwrap(), b"data");
        assert!(recovery::pending(dir.path(), ZONE).is_none());
    }

    /// A directory refuses the entry that would make its object too large
    /// (ENOSPC at create time); everything else keeps committing.
    #[test]
    #[ignore]
    fn too_large_dir_is_enospc() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = mount(false, false, dir.path());
        let name = |i: usize| format!("{i:05}{}", "n".repeat(250));
        let mut n = 0;
        let err = loop {
            match sh
                .fs()
                .tree
                .op_create(1, OsStr::new(&name(n)), 0o644, 0, 1000, 1000)
            {
                Ok(_) => n += 1,
                Err(e) => break e,
            }
            assert!(n < 5000);
        };
        assert_eq!(err, ENOSPC);
        flush_now(&sh).unwrap();
        sh.fs()
            .tree
            .op_unlink(1, OsStr::new(&name(0)), 1000, 1000)
            .unwrap();
        let sub = sh
            .fs()
            .tree
            .op_mkdir(1, OsStr::new("sub"), 0o755, 0, 1000, 1000)
            .unwrap()
            .ino;
        write_file(&mut sh.fs().tree, sub, "f", b"still committing");
        flush_now(&sh).unwrap();
        assert!(!sh.fs().unsaved());
        sh.dns().backend.close().unwrap();
        let ro = mount(true, false, dir.path());
        assert_eq!(ro.fs().tree.op_readdir(1, 0).unwrap().len(), 2 + n);
        assert_eq!(
            read_file(&ro.fs().tree, &["sub", "f"]).unwrap(),
            b"still committing"
        );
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
        let sh = mount(false, false, dir.path());
        let f = write_file(&mut sh.fs().tree, 1, "big", b"start");
        assert_eq!(sh.fs().tree.op_write(f, MAX_FILE_BYTES - 3, b"end"), Ok(3));
        assert_eq!(sh.fs().tree.op_write(f, MAX_FILE_BYTES, b"x"), Err(EFBIG));
        flush_now(&sh).unwrap();
        write_file(&mut sh.fs().tree, 1, "other", b"after the big one");
        flush_now(&sh).unwrap();
        assert!(!sh.fs().unsaved());
        sh.dns().backend.close().unwrap();
        let ro = mount(true, false, dir.path());
        let big = read_file(&ro.fs().tree, &["big"]).unwrap();
        assert_eq!(big.len() as u64, MAX_FILE_BYTES);
        assert!(big.starts_with(b"start") && big.ends_with(b"end"));
        assert_eq!(
            read_file(&ro.fs().tree, &["other"]).unwrap(),
            b"after the big one"
        );
    }

    /// A read-only mount leaves a pending recovery file alone (it mounts the
    /// committed tree) but warns about it, naming the file.
    #[test]
    #[ignore]
    fn read_only_mount_warns_about_pending_recovery_file() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let w = mount(false, false, dir.path());
        write_file(&mut w.fs().tree, 1, "committed", b"c");
        flush_now(&w).unwrap();
        write_file(&mut w.fs().tree, 1, "unsaved", b"u");
        let path = w.save_recovery().unwrap();
        w.dns().backend.close().unwrap();
        assert!(pending_recovery_notice(dir.path(), "other.test.").is_none());
        let notice = pending_recovery_notice(dir.path(), ZONE).expect("notice");
        assert!(notice.contains(&path.display().to_string()), "{notice}");
        let ro = mount(true, false, dir.path());
        assert!(read_file(&ro.fs().tree, &["committed"]).is_some());
        assert!(read_file(&ro.fs().tree, &["unsaved"]).is_none());
        assert!(path.exists());
    }

    /// Backstop: an object over the size limit (injected through a tree
    /// built directly) makes commits fail, but the recovery file is still
    /// written and extractable; applying it fails and refuses the mount.
    #[test]
    #[ignore]
    fn oversized_object_still_goes_to_recovery_file() {
        use dnsfs_rs::store::{
            encode_object, encode_object_uncapped, Meta, Object, MAX_OBJECT_BYTES,
        };
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = mount(false, false, dir.path());
        let meta = Meta {
            mode: 0o755,
            uid: 1000,
            gid: 1000,
            atime: (1, 0),
            mtime: (1, 0),
            ctime: (1, 0),
        };
        let empty = encode_object(&Object::File {
            v: 1,
            meta: meta.clone(),
            size: 0,
            chunks: vec![],
        })
        .unwrap();
        let entries = (0..2000)
            .map(|i| (format!("{i:040}"), empty.id.hash.clone()))
            .collect();
        let root = encode_object_uncapped(&Object::Dir {
            v: 1,
            meta,
            entries,
        })
        .unwrap();
        assert!(root.bytes.len() > MAX_OBJECT_BYTES);
        let store = BlobStore {
            blobs: [
                (empty.id.clone(), empty.bytes.clone()),
                (root.id.clone(), root.bytes.clone()),
            ]
            .into_iter()
            .collect(),
        };
        sh.fs().tree = TreeFilesystem::from_objects(&root.id.hash, &store).unwrap();
        sh.fs()
            .tree
            .op_setattr(
                1,
                Some(0o700),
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
        assert_eq!(flush_now(&sh).unwrap_err().errno(), ENOSPC);
        let path = sh.save_recovery().expect("recovery file written");
        assert_eq!(sh.dns().exit_code, 1);
        let base = sh.dns().backend.committed.clone();
        sh.dns().backend.close().unwrap();

        let f = recovery::read(&path).unwrap();
        let out = dir.path().join("out");
        recovery::extract(&f, &client(), &out).unwrap();
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2000);

        let err = open_and_prepare(
            client(),
            ZONE,
            Access::ReadWrite { force: false },
            LEASE,
            dir.path().to_path_buf(),
        )
        .err()
        .expect("mount must be refused");
        assert!(err.contains(&path.display().to_string()), "{err}");
        assert!(err.contains("over the 64000-byte limit"), "{err}");
        assert!(path.exists(), "recovery file stays");
        assert!(
            client().get_txt("_lock").unwrap().is_none(),
            "lease released"
        );
        assert_eq!(root_in_zone(), base, "zone unchanged");
    }

    #[test]
    #[ignore]
    fn lease_loss_on_commit_writes_recovery_and_remount_applies_it() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = mount(false, false, dir.path());
        write_file(&mut sh.fs().tree, 1, "keep", b"precious");
        steal_lock();
        let e = flush_now(&sh).unwrap_err();
        assert_eq!(e.errno(), EROFS);
        assert_eq!(sh.dns().backend.state, State::LeaseLost);
        assert_eq!(sh.fs().check_writable(), Err(EROFS));
        let path = sh
            .dns()
            .recovery_written
            .clone()
            .expect("recovery file written");
        assert!(path.starts_with(dir.path()));
        assert_eq!(sh.dns().exit_code, 1);
        // only once
        assert_eq!(flush_now(&sh).unwrap_err().errno(), EROFS);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

        release_foreign_lock();
        let sh2 = mount(false, false, dir.path());
        assert_eq!(read_file(&sh2.fs().tree, &["keep"]).unwrap(), b"precious");
        assert!(recovery::pending(dir.path(), ZONE).is_none());
        sh2.dns().backend.close().unwrap();
    }

    /// A recovery file that cannot be applied (here: an object is missing,
    /// so the completeness check fails) refuses the mount, releases the lease
    /// and stays in place.
    #[test]
    #[ignore]
    fn failing_recovery_apply_refuses_mount_and_keeps_file() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = mount(false, false, dir.path());
        let base = sh.dns().backend.committed.clone();
        sh.dns().backend.close().unwrap();
        // a tree whose file object is left out of the recovery file
        let mut t = TreeFilesystem::from_objects(
            &base.as_ref().unwrap().root,
            &BlobStore {
                blobs: client()
                    .axfr()
                    .unwrap()
                    .into_iter()
                    .filter_map(|(n, txt)| {
                        dnsfs_rs::store::parse_record_name(&n)
                            .map(|id| (id, dnsfs_rs::store::join_txt(&txt)))
                    })
                    .collect(),
            },
        )
        .unwrap();
        write_file(&mut t, 1, "f", b"recovered?");
        let snap = t.snapshot(&HashSet::new()).unwrap();
        let root_only: Vec<_> = snap
            .new_blobs
            .iter()
            .filter(|b| b.id.hash == snap.root)
            .cloned()
            .collect();
        let f =
            recovery::RecoveryFile::new(ZONE, base.clone(), snap.root.clone(), &root_only).unwrap();
        let path = recovery::write(dir.path(), &f).unwrap();

        let r = open_and_prepare(
            client(),
            ZONE,
            Access::ReadWrite { force: false },
            LEASE,
            dir.path().to_path_buf(),
        );
        let err = r.err().expect("mount must be refused");
        assert!(
            err.contains(&path.display().to_string()),
            "message names the file: {err}"
        );
        let p = path.display();
        assert!(err.contains(&format!("the file is kept at {p}; retry the mount, or inspect it with `dnsfs-rs recover {p} <dir>`")), "{err}");
        assert!(path.exists(), "recovery file stays");
        assert_eq!(
            recovery::pending(dir.path(), ZONE).as_deref(),
            Some(path.as_path())
        );
        assert!(
            client().get_txt("_lock").unwrap().is_none(),
            "lease released"
        );
        assert_eq!(root_in_zone(), base, "zone unchanged");
    }

    #[test]
    #[ignore]
    fn lease_tick_detects_loss_and_saves() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = mount(false, false, dir.path());
        assert!(lease_tick(&sh), "renewal of our own lease succeeds");
        assert!(recovery::pending(dir.path(), ZONE).is_none());
        write_file(&mut sh.fs().tree, 1, "x", b"unsaved");
        steal_lock();
        assert!(!lease_tick(&sh));
        assert_eq!(sh.dns().backend.state, State::LeaseLost);
        let p = recovery::pending(dir.path(), ZONE).expect("recovery file");
        assert_eq!(sh.dns().recovery_written.as_deref(), Some(p.as_path()));
        assert!(!lease_tick(&sh));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        release_foreign_lock();
    }

    #[test]
    #[ignore]
    fn lease_tick_expiry_without_renewal_turns_read_only() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = mount(false, false, dir.path());
        write_file(&mut sh.fs().tree, 1, "x", b"unsaved");
        let good = std::mem::replace(&mut sh.dns().backend.client, client_for("127.0.0.1:1"));
        assert!(
            lease_tick(&sh),
            "a failed renewal before expiry keeps going"
        );
        assert_eq!(sh.dns().backend.state, State::Writable);
        let held = sh.dns().backend.lease.clone();
        sh.dns().backend.lease.as_mut().unwrap().expires = unix_now() - 1;
        assert!(!lease_tick(&sh));
        assert_eq!(sh.dns().backend.state, State::LeaseLost);
        assert!(recovery::pending(dir.path(), ZONE).is_some());
        sh.dns().backend.client = good;
        sh.dns().backend.lease = held; // so close() releases the real lock
        sh.dns().backend.close().unwrap();
    }

    #[test]
    #[ignore]
    fn shutdown_flushes_and_releases_lease() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = mount(false, false, dir.path());
        write_file(&mut sh.fs().tree, 1, "f", b"on unmount");
        let shared = Arc::new(sh);
        let mut fs = DnsFs::new(shared.clone(), Duration::from_secs(5));
        fs.shutdown();
        assert!(!shared.fs().unsaved());
        let d = shared.dns();
        assert!(d.destroyed);
        assert_eq!(d.exit_code, 0);
        assert!(d.backend.lease.is_none());
        drop(d);
        assert!(
            client().get_txt("_lock").unwrap().is_none(),
            "lease released"
        );
        let ro = mount(true, false, dir.path());
        assert_eq!(read_file(&ro.fs().tree, &["f"]).unwrap(), b"on unmount");
    }

    #[test]
    #[ignore]
    fn shutdown_after_lease_loss_writes_recovery_and_exit_1() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let sh = mount(false, false, dir.path());
        write_file(&mut sh.fs().tree, 1, "f", b"lost");
        sh.dns().backend.state = State::LeaseLost;
        let shared = Arc::new(sh);
        let mut fs = DnsFs::new(shared.clone(), Duration::from_secs(5));
        fs.shutdown();
        assert_eq!(shared.dns().exit_code, 1);
        assert!(recovery::pending(dir.path(), ZONE).is_some());
        reset_zone();
    }

    #[test]
    #[ignore]
    fn read_only_mount_shutdown_just_closes() {
        reset_zone();
        let dir = tempfile::tempdir().unwrap();
        let w = mount(false, false, dir.path());
        w.dns().backend.close().unwrap();
        let ro = mount(true, false, dir.path());
        assert_eq!(ro.fs().check_writable(), Err(EROFS));
        let shared = Arc::new(ro);
        DnsFs::new(shared.clone(), Duration::from_secs(5)).shutdown();
        assert_eq!(shared.dns().exit_code, 0);
    }
}
