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

use std::collections::HashSet;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use log::{info, warn};
use serde::{Deserialize, Serialize};

use crate::dns::{pack_ops, DnsClient, DnsError, Op, Prereq, Txt, Update};
use crate::lease::{self, held_prereq, LeaseError, LockValue};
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
    ttl: Duration,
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

/// True for errors after which the server may or may not have applied the update.
fn outcome_unknown(e: &DnsError) -> bool {
    !matches!(e, DnsError::PrereqFailed | DnsError::Rcode(_))
}

impl Backend {
    /// AXFR the zone, take the lease (read-write), create an empty root if
    /// `_root` is absent (read-write only), and return the committed root
    /// hash plus every `.d`/`.n` blob in the zone.
    pub fn open(client: DnsClient, zone: &str, access: Access, lease_ttl: Duration) -> Result<(Backend, Hash, BlobStore), MountError> {
        let listing = client.axfr()?;
        let mut store = BlobStore::default();
        let mut committed = None;
        let mut lock_raw = None;
        for (name, txt) in listing {
            match name.as_str() {
                ROOT => {
                    committed = Some(
                        RootValue::parse(&txt)
                            .ok_or_else(|| StoreError::Decode(format!("unparseable _root value {txt:?}")))?,
                    )
                }
                LOCK => lock_raw = Some(txt),
                _ => match parse_record_name(&name) {
                    Some(id) => {
                        store.blobs.insert(id, join_txt(&txt));
                    }
                    None => warn!("ignoring unexpected record {name:?} in the zone"),
                },
            }
        }
        let known: HashSet<BlobId> = store.blobs.keys().cloned().collect();
        let mut b = Backend {
            client,
            known,
            committed,
            lease: None,
            state: State::ReadOnly,
            zone: zone.to_string(),
            ttl: lease_ttl,
        };

        match access {
            Access::ReadOnly => {
                let Some(c) = &b.committed else { return Err(MountError::EmptyReadOnly) };
                let root = c.root.clone();
                Ok((b, root, store))
            }
            Access::ReadWrite { force } => {
                let held = lease::acquire(&b.client, lock_raw.as_ref(), lease_ttl, force)?;
                info!("took the write lease as {}", held.holder);
                b.lease = Some(held);
                b.state = State::Writable;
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

    /// Upload `snap.new_blobs` that are not known to be in the zone, then
    /// atomically replace `_root` (prerequisites: `_root` unchanged, lease held).
    pub fn commit(&mut self, snap: &Snapshot) -> Result<(), CommitError> {
        let held = self.writable()?.clone();
        let lock = held_prereq(&held);

        // 1. Objects. Only ids confirmed uploaded (Ok) are added to `known`;
        //    on an unknown outcome a later retry re-uploads them (same name,
        //    same content: harmless).
        let mut seen = HashSet::new();
        let blobs: Vec<&Blob> =
            snap.new_blobs.iter().filter(|b| !self.known.contains(&b.id) && seen.insert(b.id.clone())).collect();
        let ops: Vec<Op> = blobs.iter().map(|b| upload_op(b)).collect();
        let mut done = 0;
        for batch in pack_ops(ops, MAX_WIRE, &self.zone, std::slice::from_ref(&lock)) {
            let n = batch.len();
            match self.client.update(&Update { prereqs: vec![lock.clone()], ops: batch }) {
                Ok(()) => {
                    self.known.extend(blobs[done..done + n].iter().map(|b| b.id.clone()));
                    done += n;
                }
                Err(DnsError::PrereqFailed) => return Err(self.lease_lost()),
                Err(e) => return Err(CommitError::Dns(e)),
            }
        }

        // 2. The commit pointer.
        if self.committed.as_ref().is_some_and(|c| c.root == snap.root) {
            return Ok(()); // nothing changed
        }
        let generation = self.committed.as_ref().map_or(1, |c| c.generation + 1);
        let new = RootValue { root: snap.root.clone(), generation };
        let root_prereq = match &self.committed {
            Some(c) => Prereq::TxtEquals { name: ROOT.into(), value: c.to_txt() },
            None => Prereq::Absent { name: ROOT.into() },
        };
        let u = Update {
            prereqs: vec![root_prereq, lock],
            ops: vec![
                Op::DeleteRrset { name: ROOT.into() },
                Op::AddTxt { name: ROOT.into(), value: new.to_txt(), ttl: ROOT_TTL },
            ],
        };
        match self.client.update(&u) {
            Ok(()) => {}
            Err(DnsError::PrereqFailed) => return Err(self.lease_lost()),
            Err(e) if outcome_unknown(&e) => {
                // The server may or may not have applied it: look.
                match self.client.get_txt(ROOT) {
                    Ok(cur) => {
                        let cur = cur.as_ref().and_then(RootValue::parse);
                        if cur.as_ref() == Some(&new) {
                            info!("commit outcome was unknown ({e}) but _root shows it landed");
                        } else if cur == self.committed {
                            return Err(CommitError::Dns(e));
                        } else {
                            return Err(self.lease_lost());
                        }
                    }
                    // Still unknown; a retry's prerequisite settles it.
                    Err(re) => {
                        warn!("re-reading _root after an uncertain commit failed: {re}");
                        return Err(CommitError::Dns(e));
                    }
                }
            }
            Err(e) => return Err(CommitError::Dns(e)),
        }
        self.committed = Some(new);
        Ok(())
    }

    /// Delete the blobs in `known − reachable`. `reachable` must be the set of
    /// blobs reachable from the committed root (`Snapshot::reachable` of the
    /// committed tree). Never touches `_root`, `_lock` or records whose names
    /// are not blob names (they are never in `known`). Returns the number of
    /// records deleted.
    pub fn gc(&mut self, reachable: &HashSet<BlobId>) -> Result<usize, CommitError> {
        let held = self.writable()?.clone();
        let lock = held_prereq(&held);
        let ids = gc_candidates(&self.known, reachable, self.committed.as_ref());
        if ids.is_empty() {
            return Ok(0);
        }
        let ops: Vec<Op> = ids.iter().map(|id| Op::DeleteRrset { name: record_name(id) }).collect();
        let mut done = 0;
        for batch in pack_ops(ops, MAX_WIRE, &self.zone, std::slice::from_ref(&lock)) {
            let n = batch.len();
            let attempted = &ids[done..done + n];
            match self.client.update(&Update { prereqs: vec![lock.clone()], ops: batch }) {
                Ok(()) => {
                    for id in attempted {
                        self.known.remove(id);
                    }
                    done += n;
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
                        for id in attempted {
                            self.known.remove(id);
                        }
                    }
                    return Err(CommitError::Dns(e));
                }
            }
        }
        if done > 0 {
            info!("GC deleted {done} unreachable objects");
        }
        Ok(done)
    }

    /// Extend the lease. Lost → the backend turns read-only (`LeaseLost`).
    pub fn renew_lease(&mut self) -> Result<(), CommitError> {
        let held = self.writable()?.clone();
        match lease::renew(&self.client, &held, self.ttl) {
            Ok(v) => {
                self.lease = Some(v);
                Ok(())
            }
            Err(LeaseError::Dns(e)) => Err(CommitError::Dns(e)),
            Err(_) => Err(self.lease_lost()),
        }
    }

    /// Release the lease, if held. The backend is read-only afterwards.
    pub fn close(&mut self) -> Result<(), CommitError> {
        let Some(held) = self.lease.clone() else { return Ok(()) };
        let r = lease::release(&self.client, &held);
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
