//! The DNS storage backend: open (mount), commit, garbage collection and
//! lease-checked writes.
//!
//! Invariants:
//! - Every write this module sends (object uploads, the `_root` commit, GC
//!   deletes) carries the prerequisite "`_lock` equals our lease", so a mount
//!   that lost its lease cannot change the zone.
//! - `known` is exactly the blob ids in the zone listing at open, plus blobs
//!   whose upload batch returned Ok since, minus blobs GC tried to delete
//!   (see `gc` for why failed deletes are removed too). `known` is what
//!   `TreeFilesystem::snapshot` uses to skip uploads, so it must never contain
//!   an id that might not be in the zone.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::OnceLock;
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_proto::op::ResponseCode;
use log::{info, warn};
use serde::{Deserialize, Serialize};

use crate::dns::{pack_ops, DnsClient, DnsError, Op, Prereq, Txt, Update};
use crate::lease::{self, held_prereq, LeaseError, LockValue};
use crate::recovery::RecoveryFile;
use crate::store::{
    encode_object, join_txt, parse_record_name, record_name, split_txt, Blob, BlobId, BlobStore, Hash, Kind,
    Meta, Object, Snapshot, StoreError,
};

pub const ROOT: &str = "_root";
pub const LOCK: &str = "_lock";
const MAGIC: &str = "dnsfs1";
pub const OBJECT_TTL: u32 = 86400;
const ROOT_TTL: u32 = 0;
pub const MAX_WIRE: usize = 60_000;

/// The value of the `_root` commit pointer.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct RootValue {
    pub root: Hash,
    pub generation: u64,
}

impl RootValue {
    pub fn to_txt(&self) -> Txt {
        vec![MAGIC.as_bytes().to_vec(), self.root.as_bytes().to_vec(), self.generation.to_string().into_bytes()]
    }

    pub fn parse(t: &Txt) -> Option<Self> {
        if t.len() != 3 {
            return None;
        }
        let s = |i: usize| std::str::from_utf8(&t[i]).ok();
        if s(0)? != MAGIC {
            return None;
        }
        let root = s(1)?;
        if root.len() != 32 || !root.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let gen = s(2)?;
        if gen.is_empty() || !gen.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        Some(RootValue { root: root.to_string(), generation: gen.parse().ok()? })
    }
}

pub enum Access {
    ReadWrite { force: bool },
    ReadOnly,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Writable,
    ReadOnly,
    LeaseLost,
}

#[derive(Debug)]
pub enum CommitError {
    /// The backend was opened read-only (or closed).
    ReadOnly,
    /// Our lease is gone (a prerequisite failed); nothing more may be written.
    LeaseLost,
    /// DNS failure; the zone still holds the previous commit, retry later.
    Dns(DnsError),
    /// Local I/O (recovery file handling).
    Io(std::io::Error),
}

impl fmt::Display for CommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommitError::ReadOnly => f.write_str("the zone is mounted read-only"),
            CommitError::LeaseLost => f.write_str("the write lease was lost; the zone is read-only now"),
            CommitError::Dns(e) => write!(f, "commit failed: {e}"),
            CommitError::Io(e) => write!(f, "recovery file error: {e}"),
        }
    }
}

impl std::error::Error for CommitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CommitError::Dns(e) => Some(e),
            CommitError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CommitError {
    fn from(e: std::io::Error) -> Self {
        CommitError::Io(e)
    }
}

#[derive(Debug)]
pub enum MountError {
    Dns(DnsError),
    Lease(LeaseError),
    Store(StoreError),
    /// Read-only mount of a zone that has no `_root` yet.
    EmptyReadOnly,
    Io(std::io::Error),
}

impl fmt::Display for MountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MountError::Dns(e) => write!(f, "cannot read the zone: {e}"),
            MountError::Lease(LeaseError::Held { holder, until }) => write!(
                f,
                "zone is mounted for writing by {holder} until unix time {until}; use --read-only, or --force to take it over"
            ),
            MountError::Lease(e) => write!(f, "cannot take the write lease: {e}"),
            MountError::Store(e) => write!(f, "the zone's filesystem is damaged: {e}"),
            MountError::EmptyReadOnly => {
                f.write_str("the zone holds no filesystem yet (no _root); mount it read-write once to create one")
            }
            MountError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for MountError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MountError::Dns(e) => Some(e),
            MountError::Lease(e) => Some(e),
            MountError::Store(e) => Some(e),
            MountError::Io(e) => Some(e),
            MountError::EmptyReadOnly => None,
        }
    }
}

impl From<DnsError> for MountError {
    fn from(e: DnsError) -> Self {
        MountError::Dns(e)
    }
}
impl From<LeaseError> for MountError {
    fn from(e: LeaseError) -> Self {
        MountError::Lease(e)
    }
}
impl From<StoreError> for MountError {
    fn from(e: StoreError) -> Self {
        MountError::Store(e)
    }
}
impl From<std::io::Error> for MountError {
    fn from(e: std::io::Error) -> Self {
        MountError::Io(e)
    }
}

impl From<CommitError> for MountError {
    fn from(e: CommitError) -> Self {
        match e {
            CommitError::Dns(e) => MountError::Dns(e),
            CommitError::LeaseLost => MountError::Lease(LeaseError::Lost),
            CommitError::Io(e) => MountError::Io(e),
            CommitError::ReadOnly => MountError::Io(std::io::Error::other("zone opened read-only")),
        }
    }
}

pub struct Backend {
    pub client: DnsClient,
    pub known: HashSet<BlobId>,
    pub committed: Option<RootValue>,
    pub lease: Option<LockValue>,
    pub state: State,
    pub zone: String,
    /// Blobs uploaded (batch returned Ok) since the last successful commit,
    /// with their bytes. They are in `known` but not reachable from
    /// `committed`, so another writer's GC may delete them after we lose the
    /// lease: recovery files must carry them (`recovery_file`). Kept on
    /// LeaseLost, cleared when a commit lands.
    pub uncommitted: HashMap<BlobId, Vec<u8>>,
    /// `_root` values we sent whose outcome is unknown (the update errored).
    /// The server may still apply one late, so a `_root` equal to one of
    /// these is ours. Cleared once a commit is confirmed (older updates
    /// required an older `_root` and can no longer apply) or a fence settles
    /// them. Non-empty implies `fence_needed`.
    pub unconfirmed: Vec<RootValue>,
    /// An update carrying our `_lock` value as a prerequisite (an upload, a
    /// root update, a GC delete) ended with an unknown outcome, so the server
    /// may still apply it at any later time, in any order with our newer
    /// updates. A stale GC delete landing after a re-upload of the same blob
    /// would destroy committed data. Before the next upload, commit or GC we
    /// therefore renew the lease (confirmed): `_lock` then holds a value no
    /// pending update requires, so none of them can apply any more.
    pub fence_needed: bool,
    ttl: Duration,
    /// The lease was reported to end implausibly late (warn only once).
    warned_late_expiry: bool,
}

fn now_pair() -> (i64, u32) {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    (d.as_secs() as i64, d.subsec_nanos())
}

/// The object for an empty root directory owned by this process, mode 0o755.
pub fn empty_root_blob() -> Result<Blob, StoreError> {
    // SAFETY: getuid/getgid have no preconditions and cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let t = now_pair();
    let meta = Meta { mode: 0o755, uid, gid, atime: t, mtime: t, ctime: t };
    encode_object(&Object::Dir { v: 1, meta, entries: Default::default() })
}

/// One `AddTxt` per blob (object TTL).
pub fn upload_op(b: &Blob) -> Op {
    Op::AddTxt { name: record_name(&b.id), value: split_txt(&b.bytes), ttl: OBJECT_TTL }
}

/// What GC may delete: `known − reachable`, never the committed root object.
/// Sorted for deterministic batching.
pub fn gc_candidates(known: &HashSet<BlobId>, reachable: &HashSet<BlobId>, committed: Option<&RootValue>) -> Vec<BlobId> {
    let root_id = committed.map(|c| BlobId { kind: Kind::Node, hash: c.root.clone() });
    let mut v: Vec<BlobId> =
        known.iter().filter(|id| !reachable.contains(id) && Some(*id) != root_id.as_ref()).cloned().collect();
    v.sort();
    v
}

/// True for errors after which the server may or may not have applied the
/// update: all but a failed prerequisite and clear refusals. SERVFAIL counts as
/// unknown: a proxy or forwarder answers so when it does not learn the real
/// server's reply. A wrong "unknown" costs one lease renewal; a wrong "not
/// applied" can lose data.
fn outcome_unknown(e: &DnsError) -> bool {
    use ResponseCode::{FormErr, NotAuth, NotImp, NotZone, Refused};
    !matches!(e, DnsError::PrereqFailed | DnsError::Rcode(FormErr | NotAuth | NotImp | NotZone | Refused))
}

/// Attempts (and the pause before each retry) when re-reading `_root`/`_lock`
/// to reconcile with the zone after an unknown outcome or a failed prerequisite.
const REREAD_BACKOFF: [Duration; 3] = [Duration::ZERO, Duration::from_millis(100), Duration::from_millis(300)];

fn get_txt_retrying(c: &DnsClient, name: &str) -> Result<Option<Txt>, DnsError> {
    let mut last = None;
    for pause in REREAD_BACKOFF {
        sleep(pause);
        match c.get_txt(name) {
            Ok(v) => return Ok(v),
            Err(e) => {
                warn!("re-reading {name}: {e}");
                last = Some(e);
            }
        }
    }
    Err(last.expect("at least one attempt"))
}

/// Test hook (end-to-end tests only, not a user feature): with
/// `DNSFS_TEST_ABORT_BEFORE_COMMIT=1` in the environment, `commit` aborts the
/// process after every upload batch succeeded and before the `_root` swap, to
/// simulate a crash between upload and commit. Read once per process.
fn abort_before_commit() -> bool {
    static FLAG: OnceLock<bool> = OnceLock::new();
    *FLAG.get_or_init(|| std::env::var_os("DNSFS_TEST_ABORT_BEFORE_COMMIT").is_some_and(|v| v == "1"))
}

impl Backend {
    /// Open the zone. Read-write: read `_lock`, take the lease, then AXFR;
    /// create an empty root if `_root` is absent. Read-only: just AXFR.
    /// Returns the committed root hash plus every `.d`/`.n` blob in the zone.
    ///
    /// The lease comes before the listing: once we hold it, no other writer
    /// can commit (its writes carry "`_lock` equals its lease"), so the
    /// `_root` and blobs we list are current and mount-time GC cannot delete
    /// the objects of a commit that landed while we were opening.
    pub fn open(client: DnsClient, zone: &str, access: Access, lease_ttl: Duration) -> Result<(Backend, Hash, BlobStore), MountError> {
        Self::open_with_hook(client, zone, access, lease_ttl, || {})
    }

    /// `open`, calling `hook` right after the first read of the zone (`_lock`
    /// for read-write, the listing for read-only). Test hook: lets a test run
    /// another writer's commit at that point.
    #[doc(hidden)]
    pub fn open_with_hook(
        client: DnsClient,
        zone: &str,
        access: Access,
        lease_ttl: Duration,
        hook: impl FnOnce(),
    ) -> Result<(Backend, Hash, BlobStore), MountError> {
        let mut hook = Some(hook);
        let mut run_hook = || {
            if let Some(h) = hook.take() {
                h();
            }
        };
        let lease = match access {
            Access::ReadOnly => None,
            Access::ReadWrite { force } => {
                let lock_raw = client.get_txt(LOCK)?;
                run_hook();
                let held = lease::acquire(&client, lock_raw.as_ref(), lease_ttl, force)?;
                info!("took the write lease as {}", held.holder);
                Some(held)
            }
        };
        let mut b = Backend {
            client,
            known: HashSet::new(),
            committed: None,
            lease,
            state: if matches!(access, Access::ReadOnly) { State::ReadOnly } else { State::Writable },
            zone: zone.to_string(),
            uncommitted: HashMap::new(),
            unconfirmed: Vec::new(),
            fence_needed: false,
            ttl: lease_ttl,
            warned_late_expiry: false,
        };
        let listed = b.list();
        run_hook(); // no-op for read-write: it already ran
        let store = match listed {
            Ok(s) => s,
            Err(e) => {
                if let Err(re) = b.close() {
                    warn!("releasing the lease after a failed zone listing: {re}");
                }
                return Err(e);
            }
        };

        match access {
            Access::ReadOnly => {
                let Some(c) = &b.committed else { return Err(MountError::EmptyReadOnly) };
                let root = c.root.clone();
                Ok((b, root, store))
            }
            Access::ReadWrite { .. } => {
                let mut store = store;
                if b.committed.is_none() {
                    if let Err(e) = b.mkfs(&mut store) {
                        if let Err(re) = b.close() {
                            warn!("releasing the lease after a failed mkfs: {re}");
                        }
                        return Err(e);
                    }
                }
                let root = b.committed.as_ref().map(|c| c.root.clone()).expect("committed after mkfs");
                Ok((b, root, store))
            }
        }
    }

    /// AXFR the zone: set `committed` and `known`, return the blobs.
    fn list(&mut self) -> Result<BlobStore, MountError> {
        let listing = self.client.axfr()?;
        let mut store = BlobStore::default();
        for (name, txt) in listing {
            match name.as_str() {
                ROOT => {
                    self.committed = Some(
                        RootValue::parse(&txt)
                            .ok_or_else(|| StoreError::Decode(format!("unparseable _root value {txt:?}")))?,
                    )
                }
                LOCK => {}
                _ => match parse_record_name(&name) {
                    Some(id) => {
                        store.blobs.insert(id, join_txt(&txt));
                    }
                    None => warn!("ignoring unexpected record {name:?} in the zone"),
                },
            }
        }
        self.known = store.blobs.keys().cloned().collect();
        Ok(store)
    }

    fn mkfs(&mut self, store: &mut BlobStore) -> Result<(), MountError> {
        let blob = empty_root_blob()?;
        let snap = Snapshot {
            root: blob.id.hash.clone(),
            reachable: HashSet::from([blob.id.clone()]),
            new_blobs: vec![blob.clone()],
        };
        // committed is None, so commit() uses the prerequisite "_root absent".
        self.commit(&snap)?;
        info!("created an empty filesystem in zone {}", self.zone);
        store.blobs.insert(blob.id, blob.bytes);
        Ok(())
    }

    fn writable(&self) -> Result<&LockValue, CommitError> {
        match (self.state, &self.lease) {
            (State::Writable, Some(l)) => Ok(l),
            (State::LeaseLost, _) => Err(CommitError::LeaseLost),
            _ => Err(CommitError::ReadOnly),
        }
    }

    fn lease_lost(&mut self) -> CommitError {
        if self.state != State::LeaseLost {
            warn!("write lease on zone {} lost; turning read-only", self.zone);
        }
        self.state = State::LeaseLost;
        CommitError::LeaseLost
    }

    /// Bring our view of `_lock` and `_root` in line with the zone after a
    /// prerequisite failed.
    ///
    /// An update whose reply we gave up on (a timeout, a stalled server) may
    /// still be applied later. Only we write `_lock` values with our holder
    /// id, and only we write `_root` while we hold the lease, so:
    /// - `_lock` with our holder: a late-applied renewal; adopt its value.
    /// - `_root` equal to one of `unconfirmed`: a late-applied commit; adopt it.
    ///
    /// Anything else means another writer: `LeaseLost`. A failed re-read is
    /// returned as a (retryable) DNS error and changes nothing.
    fn reconcile(&mut self) -> Result<(), CommitError> {
        let held = self.writable()?.clone();
        let lock = get_txt_retrying(&self.client, LOCK).map_err(CommitError::Dns)?;
        let root = get_txt_retrying(&self.client, ROOT).map_err(CommitError::Dns)?;
        match lock.as_ref().and_then(LockValue::parse) {
            Some(l) if l.holder == held.holder => {
                if l != held {
                    info!("a lease renewal applied late; the lease now runs until unix time {}", l.expires);
                    self.lease = Some(l);
                }
            }
            _ => return Err(self.lease_lost()),
        }
        let root = root.as_ref().and_then(RootValue::parse);
        if root != self.committed {
            match root {
                Some(r) if self.unconfirmed.contains(&r) => {
                    info!("an earlier commit (generation {}) did land", r.generation);
                    self.committed = Some(r);
                    // Any of them that did not land required an older `_root`.
                    // (`uncommitted` is kept: it may hold uploads for the
                    // snapshot being committed now; `recovery_file` filters it.)
                    self.unconfirmed.clear();
                }
                _ => return Err(self.lease_lost()),
            }
        }
        Ok(())
    }

    /// If an update of ours has an unknown outcome, renew the lease first
    /// (see `fence_needed`). Afterwards no such update can apply any more.
    fn fence(&mut self) -> Result<(), CommitError> {
        if self.fence_needed {
            info!("renewing the lease to cut off updates whose outcome is unknown");
            self.renew_lease()?;
        }
        Ok(())
    }

    /// After a confirmed renewal while `fence_needed`: every update we sent
    /// before has either been applied or never will be. Settle `_root`
    /// against `unconfirmed` for good.
    fn settle_after_fence(&mut self) -> Result<(), CommitError> {
        let root = get_txt_retrying(&self.client, ROOT).map_err(CommitError::Dns)?;
        let root = root.as_ref().and_then(RootValue::parse);
        if root != self.committed {
            match root {
                Some(r) if self.unconfirmed.contains(&r) => {
                    info!("an earlier commit (generation {}) did land", r.generation);
                    self.committed = Some(r);
                }
                _ => return Err(self.lease_lost()),
            }
        }
        self.unconfirmed.clear();
        self.fence_needed = false;
        Ok(())
    }

    /// Send an update whose prerequisites include our `_lock` value (`build`
    /// makes it from the current lease). If a prerequisite fails, reconcile
    /// once (a late-applied update of ours may explain it) and resend.
    fn update_held(&mut self, build: impl Fn(Prereq) -> Update) -> Result<(), CommitError> {
        let mut reconciled = false;
        loop {
            let lock = held_prereq(self.writable()?);
            match self.client.update(&build(lock)) {
                Ok(()) => return Ok(()),
                Err(DnsError::PrereqFailed) if !reconciled => {
                    self.reconcile()?;
                    reconciled = true;
                }
                Err(DnsError::PrereqFailed) => return Err(self.lease_lost()),
                Err(e) => {
                    if outcome_unknown(&e) {
                        self.fence_needed = true;
                    }
                    return Err(CommitError::Dns(e));
                }
            }
        }
    }

    /// Upload `snap.new_blobs` that are not known to be in the zone, then
    /// atomically replace `_root` (prerequisites: `_root` unchanged, lease held).
    ///
    /// Root updates whose outcome stayed unknown are kept in `unconfirmed`
    /// (they may be applied late); a failed prerequisite is checked against
    /// them and against our own late renewals before it counts as LeaseLost.
    pub fn commit(&mut self, snap: &Snapshot) -> Result<(), CommitError> {
        self.writable()?;
        self.fence()?;

        // 1. Objects. Only ids confirmed uploaded (Ok) are added to `known`;
        //    on an unknown outcome a later retry re-uploads them (same name,
        //    same content: harmless).
        let mut seen = HashSet::new();
        let blobs: Vec<Blob> = snap
            .new_blobs
            .iter()
            .filter(|b| !self.known.contains(&b.id) && seen.insert(b.id.clone()))
            .cloned()
            .collect();
        let ops: Vec<Op> = blobs.iter().map(upload_op).collect();
        let sizing_lock = held_prereq(self.writable()?);
        let mut done = 0;
        for batch in pack_ops(ops, MAX_WIRE, &self.zone, std::slice::from_ref(&sizing_lock)) {
            let n = batch.len();
            self.update_held(|lock| Update { prereqs: vec![lock], ops: batch.clone() })?;
            for b in &blobs[done..done + n] {
                self.known.insert(b.id.clone());
                self.uncommitted.insert(b.id.clone(), b.bytes.clone());
            }
            done += n;
        }

        // 2. The commit pointer.
        let mut reconciled = false;
        let new = loop {
            // Nothing changed (or a late-applied commit of this very tree was
            // adopted); anything uploaded is part of it or garbage. Only while
            // no root update of ours is pending: otherwise one could still
            // land and replace this tree (the fence above settles them, so
            // this holds; if not, committing a new generation is still right).
            if self.unconfirmed.is_empty() && self.committed.as_ref().is_some_and(|c| c.root == snap.root) {
                self.uncommitted.clear();
                return Ok(());
            }
            let generation = self.committed.as_ref().map_or(1, |c| c.generation + 1);
            let new = RootValue { root: snap.root.clone(), generation };
            let root_prereq = match &self.committed {
                Some(c) => Prereq::TxtEquals { name: ROOT.into(), value: c.to_txt() },
                None => Prereq::Absent { name: ROOT.into() },
            };
            let u = Update {
                prereqs: vec![root_prereq, held_prereq(self.writable()?)],
                ops: vec![
                    Op::DeleteRrset { name: ROOT.into() },
                    Op::AddTxt { name: ROOT.into(), value: new.to_txt(), ttl: ROOT_TTL },
                ],
            };
            if abort_before_commit() {
                std::process::abort();
            }
            match self.client.update(&u) {
                Ok(()) => break new,
                Err(DnsError::PrereqFailed) if !reconciled => {
                    self.reconcile()?;
                    reconciled = true;
                }
                Err(DnsError::PrereqFailed) => return Err(self.lease_lost()),
                Err(e) if outcome_unknown(&e) => {
                    // The server may have applied it, or may still apply it
                    // later: remember it until a commit is confirmed.
                    self.unconfirmed.push(new.clone());
                    self.fence_needed = true;
                    match get_txt_retrying(&self.client, ROOT) {
                        Ok(cur) if cur.as_ref().and_then(RootValue::parse).as_ref() == Some(&new) => {
                            info!("commit outcome was unknown ({e}) but _root shows it landed");
                            break new;
                        }
                        Ok(cur) if cur.as_ref().and_then(RootValue::parse) == self.committed => {
                            return Err(CommitError::Dns(e));
                        }
                        // Perhaps an earlier unconfirmed commit landed late.
                        Ok(_) => return Err(self.reconcile().err().unwrap_or(CommitError::Dns(e))),
                        Err(re) => {
                            warn!("re-reading _root after an uncertain commit failed: {re}");
                            return Err(CommitError::Dns(e));
                        }
                    }
                }
                Err(e) => return Err(CommitError::Dns(e)),
            }
        };
        self.committed = Some(new);
        self.uncommitted.clear();
        // Older unconfirmed updates required an older `_root`: they can no
        // longer be applied.
        self.unconfirmed.clear();
        Ok(())
    }

    /// The recovery file for `snap` (the unsaved tree): every object it needs
    /// that might not survive in the zone, i.e. `snap.new_blobs` plus the
    /// reachable blobs we uploaded but never committed (another writer's GC
    /// may delete those once our lease is gone). Base is `committed`.
    pub fn recovery_file(&self, snap: &Snapshot) -> RecoveryFile {
        let mut blobs: Vec<Blob> = Vec::new();
        let mut seen = HashSet::new();
        for b in &snap.new_blobs {
            if seen.insert(b.id.clone()) {
                blobs.push(b.clone());
            }
        }
        let mut extra: Vec<&BlobId> =
            snap.reachable.iter().filter(|id| self.uncommitted.contains_key(*id) && !seen.contains(*id)).collect();
        extra.sort();
        for id in extra {
            blobs.push(Blob { id: id.clone(), bytes: self.uncommitted[id].clone() });
        }
        let blobs = blobs
            .into_iter()
            .map(|b| {
                // Stored bytes are always ASCII (base64 or JSON).
                let s = String::from_utf8(b.bytes).unwrap_or_else(|e| {
                    warn!("object {} is not UTF-8", record_name(&b.id));
                    String::from_utf8_lossy(e.as_bytes()).into_owned()
                });
                (b.id, s)
            })
            .collect();
        RecoveryFile { zone: self.zone.clone(), base_root: self.committed.clone(), new_root: snap.root.clone(), blobs }
    }

    /// Delete the blobs in `known − reachable`. `reachable` must be the set of
    /// blobs reachable from the committed root (`Snapshot::reachable` of the
    /// committed tree). Never touches `_root`, `_lock` or records whose names
    /// are not blob names (they are never in `known`). Returns the number of
    /// records deleted.
    pub fn gc(&mut self, reachable: &HashSet<BlobId>) -> Result<usize, CommitError> {
        self.writable()?;
        let committed = self.committed.clone();
        self.fence()?;
        if self.committed != committed {
            // The fence found that an earlier commit of ours landed late:
            // `reachable` describes an older tree. Skip; the caller's next
            // GC uses the right one.
            warn!("skipping GC: the committed root changed");
            return Ok(0);
        }
        debug_assert!(self.unconfirmed.is_empty(), "fence settles unconfirmed commits");
        let sizing_lock = held_prereq(self.writable()?);
        let ids = gc_candidates(&self.known, reachable, self.committed.as_ref());
        if ids.is_empty() {
            return Ok(0);
        }
        let ops: Vec<Op> = ids.iter().map(|id| Op::DeleteRrset { name: record_name(id) }).collect();
        let mut done = 0;
        let mut reconciled = false;
        for batch in pack_ops(ops, MAX_WIRE, &self.zone, std::slice::from_ref(&sizing_lock)) {
            let n = batch.len();
            let attempted = ids[done..done + n].to_vec();
            loop {
                let lock = held_prereq(self.writable()?);
                match self.client.update(&Update { prereqs: vec![lock], ops: batch.clone() }) {
                    Ok(()) => {
                        for id in &attempted {
                            self.known.remove(id);
                        }
                        done += n;
                        break;
                    }
                    Err(DnsError::PrereqFailed) if !reconciled => {
                        // Perhaps a renewal of ours applied late. (With no
                        // unconfirmed commit, reconcile cannot change
                        // `committed`: `reachable` stays valid.)
                        self.reconcile()?;
                        reconciled = true;
                    }
                    Err(DnsError::PrereqFailed) => return Err(self.lease_lost()),
                    Err(e) => {
                        if outcome_unknown(&e) {
                            // The deletes may or may not have happened. Keeping the
                            // ids in `known` would be unsafe: if one of these blobs
                            // becomes reachable again (same content written back),
                            // snapshot() would skip uploading it because it is
                            // "known", and we would commit a root referencing a
                            // deleted record. So assume they are gone: worst case a
                            // later commit re-uploads an object that still exists
                            // (harmless), and a still-present record is left as
                            // garbage until the next mount's GC sees it in AXFR.
                            for id in &attempted {
                                self.known.remove(id);
                            }
                            // And the deletes may still land later, after a
                            // re-upload of one of them: fence before writing.
                            self.fence_needed = true;
                        }
                        return Err(CommitError::Dns(e));
                    }
                }
            }
        }
        if done > 0 {
            info!("GC deleted {done} unreachable objects");
        }
        Ok(done)
    }

    /// Extend the lease. If `_lock` no longer matches, a renewal of ours that
    /// applied late is adopted (and renewed); otherwise the lease is lost and
    /// the backend turns read-only (`LeaseLost`).
    pub fn renew_lease(&mut self) -> Result<(), CommitError> {
        let mut reconciled = false;
        loop {
            let held = self.writable()?.clone();
            match lease::renew(&self.client, &held, self.ttl) {
                Ok(v) => {
                    self.warn_late_expiry(&v);
                    self.lease = Some(v);
                    if self.fence_needed {
                        self.settle_after_fence()?;
                    }
                    return Ok(());
                }
                Err(LeaseError::Dns(e)) => return Err(CommitError::Dns(e)),
                Err(_) if !reconciled => {
                    self.reconcile()?;
                    reconciled = true;
                }
                Err(_) => return Err(self.lease_lost()),
            }
        }
    }

    /// Renewals never lower the expiry (the fence relies on it), so a lease
    /// taken while the clock was ahead stays that long. Tell the user once.
    fn warn_late_expiry(&mut self, v: &LockValue) {
        let late = v.ends_late_by(self.ttl);
        if let (Some(secs), false) = (late, self.warned_late_expiry) {
            warn!(
                "the write lease on zone {} ends {secs} s later than it should (was this host's clock ahead?); \
                 if this mount dies without unmounting, the next one needs --force until then",
                self.zone
            );
        }
        self.warned_late_expiry = late.is_some();
    }

    /// Release the lease, if held. The backend is read-only afterwards.
    pub fn close(&mut self) -> Result<(), CommitError> {
        let Some(held) = self.lease.clone() else { return Ok(()) };
        let mut r = lease::release(&self.client, &held);
        if matches!(r, Err(LeaseError::Lost)) {
            // A renewal of ours may have applied late (also after we gave the
            // lease up as lost): release the value it left, or the next mount
            // is refused until it expires.
            match get_txt_retrying(&self.client, LOCK) {
                Ok(cur) => match cur.as_ref().and_then(LockValue::parse) {
                    Some(l) if l.holder == held.holder => {
                        info!("a lease renewal applied late; releasing it");
                        r = lease::release(&self.client, &l);
                    }
                    _ => {}
                },
                // Whose lock it is stays unknown: not a lost lease.
                Err(e) => r = Err(LeaseError::Dns(e)),
            }
        }
        match r {
            Ok(()) => {
                self.lease = None;
                if self.state == State::Writable {
                    self.state = State::ReadOnly;
                }
                Ok(())
            }
            Err(LeaseError::Dns(e)) => Err(CommitError::Dns(e)),
            Err(e) => {
                warn!("releasing the lease: {e}");
                self.lease = None;
                self.state = State::LeaseLost;
                Err(CommitError::LeaseLost)
            }
        }
    }

    /// The lease duration this backend renews with.
    pub fn lease_ttl(&self) -> Duration {
        self.ttl
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{decode_object, hash_bytes};

    #[test]
    fn root_value_roundtrip() {
        let v = RootValue { root: "0123456789abcdef0123456789abcdef".into(), generation: 42 };
        let t = v.to_txt();
        assert_eq!(t, vec![b"dnsfs1".to_vec(), v.root.as_bytes().to_vec(), b"42".to_vec()]);
        assert_eq!(RootValue::parse(&t), Some(v));
    }

    #[test]
    fn root_value_parse_rejects_bad() {
        let s = |p: &[&str]| -> Txt { p.iter().map(|x| x.as_bytes().to_vec()).collect() };
        let h = "0123456789abcdef0123456789abcdef";
        assert!(RootValue::parse(&s(&["dnsfs2", h, "1"])).is_none());
        assert!(RootValue::parse(&s(&["dnsfs1", "abc", "1"])).is_none());
        assert!(RootValue::parse(&s(&["dnsfs1", &h.to_uppercase(), "1"])).is_none());
        assert!(RootValue::parse(&s(&["dnsfs1", h, "+1"])).is_none());
        assert!(RootValue::parse(&s(&["dnsfs1", h, ""])).is_none());
        assert!(RootValue::parse(&s(&["dnsfs1", h])).is_none());
    }

    #[test]
    fn gc_candidates_excludes_reachable_and_root() {
        let id = |k, s: &str| BlobId { kind: k, hash: hash_bytes(s.as_bytes()) };
        let (a, b, r) = (id(Kind::Data, "a"), id(Kind::Node, "b"), id(Kind::Node, "r"));
        let known = HashSet::from([a.clone(), b.clone(), r.clone()]);
        let committed = RootValue { root: r.hash.clone(), generation: 3 };
        assert_eq!(gc_candidates(&known, &HashSet::from([b.clone()]), Some(&committed)), vec![a.clone()]);
        assert_eq!(gc_candidates(&known, &HashSet::new(), None).len(), 3);
    }

    #[test]
    fn only_clear_refusals_mean_not_applied() {
        use ResponseCode::*;
        for rc in [FormErr, NotAuth, NotImp, NotZone, Refused] {
            assert!(!outcome_unknown(&DnsError::Rcode(rc)), "{rc:?}");
        }
        assert!(!outcome_unknown(&DnsError::PrereqFailed));
        for rc in [ServFail, BADTIME, Unknown(99)] {
            assert!(outcome_unknown(&DnsError::Rcode(rc)), "{rc:?}");
        }
        assert!(outcome_unknown(&DnsError::Io(std::io::ErrorKind::TimedOut.into())));
    }

    fn offline_backend() -> Backend {
        let key = crate::dns::parse_key_file(
            "key \"k\" { algorithm hmac-sha256; secret \"R6P+omujFIP3+/8rPV9e/IcINNXiJPp2DCj2bNelLUk=\"; };",
        )
        .unwrap();
        Backend {
            client: DnsClient::new("127.0.0.1:9", "fs.test.", key).unwrap(),
            known: HashSet::new(),
            committed: Some(RootValue { root: hash_bytes(b"base"), generation: 4 }),
            lease: None,
            state: State::LeaseLost,
            zone: "fs.test.".into(),
            uncommitted: HashMap::new(),
            unconfirmed: Vec::new(),
            fence_needed: false,
            ttl: Duration::from_secs(60),
            warned_late_expiry: false,
        }
    }

    #[test]
    fn recovery_file_includes_uncommitted_reachable_blobs() {
        let mut b = offline_backend();
        let blob = |s: &str| crate::store::chunk_data(s.as_bytes()).remove(0);
        let (uploaded, stale, fresh) = (blob("uploaded"), blob("stale"), blob("fresh"));
        for x in [&uploaded, &stale] {
            b.known.insert(x.id.clone());
            b.uncommitted.insert(x.id.clone(), x.bytes.clone());
        }
        let snap = Snapshot {
            root: fresh.id.hash.clone(),
            reachable: HashSet::from([uploaded.id.clone(), fresh.id.clone()]),
            new_blobs: vec![fresh.clone()],
        };
        let f = b.recovery_file(&snap);
        assert_eq!(f.zone, "fs.test.");
        assert_eq!(f.base_root, b.committed);
        assert_eq!(f.new_root, snap.root);
        let got = f.to_blobs().unwrap();
        // new_blobs plus reachable ∩ uncommitted; unreachable `stale` left out.
        assert_eq!(got, vec![fresh, uploaded]);
    }

    #[test]
    fn empty_root_is_empty_dir_0755() {
        let b = empty_root_blob().unwrap();
        match decode_object(&b).unwrap() {
            Object::Dir { meta, entries, .. } => {
                assert_eq!(meta.mode, 0o755);
                assert!(entries.is_empty());
            }
            o => panic!("not a dir: {o:?}"),
        }
    }
}
