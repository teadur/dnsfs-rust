//! Integration tests for `dnsfs_rs::backend` and `dnsfs_rs::recovery`
//! against the BIND test server.
//!
//!     cargo test --test backend -- --ignored --test-threads=1

mod common;

use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::{client, client_via, forward, is_update, reset_zone, servfail, ZONE};
use dnsfs_rs::backend::{Access, Backend, CommitError, MountError, RootValue, State};
use dnsfs_rs::dns::{DnsClient, DnsError, Op, Update};
use dnsfs_rs::lease::{held_prereq, LockValue};
use dnsfs_rs::recovery::{self, Applied, RecoveryFile};
use dnsfs_rs::store::{
    chunk_data, decode_object, encode_object, parse_record_name, record_name, split_txt, Blob, BlobId, BlobStore,
    Hash, Kind, Meta, Object, Snapshot,
};

const TTL: Duration = Duration::from_secs(60);

fn meta(mode: u16) -> Meta {
    Meta { mode, uid: 1000, gid: 1000, atime: (1, 0), mtime: (1_700_000_000, 0), ctime: (1, 0) }
}

/// A tiny tree description: files, symlinks and subdirectories.
enum T<'a> {
    File(&'a [u8]),
    Link(&'a str),
    Dir(Vec<(&'a str, T<'a>)>),
}

/// Encode `t`; every blob goes to `all`, returns the node hash.
fn encode(t: &T, all: &mut Vec<Blob>) -> Hash {
    let obj = match t {
        T::File(data) => {
            let chunks = chunk_data(data);
            let hs = chunks.iter().map(|c| c.id.hash.clone()).collect();
            all.extend(chunks);
            Object::File { v: 1, meta: meta(0o640), size: data.len() as u64, chunks: hs }
        }
        T::Link(target) => Object::Symlink { v: 1, meta: meta(0o777), target: target.to_string() },
        T::Dir(entries) => {
            let mut e = BTreeMap::new();
            for (name, child) in entries {
                e.insert(name.to_string(), encode(child, all));
            }
            Object::Dir { v: 1, meta: meta(0o755), entries: e }
        }
    };
    let b = encode_object(&obj).unwrap();
    let h = b.id.hash.clone();
    all.push(b);
    h
}

/// Snapshot of `t` relative to `known` (like `TreeFilesystem::snapshot`).
fn snap(t: &T, known: &HashSet<BlobId>) -> Snapshot {
    let mut all = Vec::new();
    let root = encode(t, &mut all);
    let reachable: HashSet<BlobId> = all.iter().map(|b| b.id.clone()).collect();
    let mut seen = HashSet::new();
    let new_blobs = all.into_iter().filter(|b| !known.contains(&b.id) && seen.insert(b.id.clone())).collect();
    Snapshot { root, reachable, new_blobs }
}

fn rw(force: bool) -> (Backend, Hash, BlobStore) {
    Backend::open(client(), ZONE, Access::ReadWrite { force }, TTL).expect("open read-write")
}

fn ro() -> (Backend, Hash, BlobStore) {
    Backend::open(client(), ZONE, Access::ReadOnly, TTL).expect("open read-only")
}

fn root_in_zone() -> Option<RootValue> {
    client().get_txt("_root").unwrap().as_ref().and_then(RootValue::parse)
}

fn blob_ids_in_zone() -> HashSet<BlobId> {
    client().axfr().unwrap().keys().filter_map(|n| parse_record_name(n)).collect()
}

#[test]
#[ignore]
fn open_empty_zone_does_mkfs() {
    let c = client();
    reset_zone(&c);
    match Backend::open(client(), ZONE, Access::ReadOnly, TTL) {
        Err(MountError::EmptyReadOnly) => {}
        Err(e) => panic!("expected EmptyReadOnly, got {e}"),
        Ok(_) => panic!("read-only open of an empty zone succeeded"),
    }

    let (mut b, root, store) = rw(false);
    assert_eq!(b.state, State::Writable);
    assert_eq!(root_in_zone(), Some(RootValue { root: root.clone(), generation: 1 }));
    assert_eq!(b.committed, root_in_zone());
    let id = BlobId { kind: Kind::Node, hash: root.clone() };
    match decode_object(&store.get(&id).unwrap()).unwrap() {
        Object::Dir { meta, entries, .. } => {
            assert_eq!(meta.mode, 0o755);
            assert!(entries.is_empty());
        }
        o => panic!("root is not a dir: {o:?}"),
    }
    assert_eq!(blob_ids_in_zone(), HashSet::from([id.clone()]));
    assert!(b.known.contains(&id));
    // The lease is held while open...
    assert!(matches!(Backend::open(client(), ZONE, Access::ReadWrite { force: false }, TTL), Err(MountError::Lease(_))));
    // ...and a read-only open works alongside.
    let (r, rroot, _) = ro();
    assert_eq!(rroot, root);
    assert_eq!(r.state, State::ReadOnly);
    b.close().unwrap();
    assert!(c.get_txt("_lock").unwrap().is_none());
}

#[test]
#[ignore]
fn commit_then_reopen_sees_tree() {
    reset_zone(&client());
    let (mut b, _, _) = rw(false);
    let big = vec![7u8; 20_000]; // three chunks, two identical
    let tree = T::Dir(vec![
        ("hello", T::File(b"hello world")),
        ("big", T::File(&big)),
        ("sub", T::Dir(vec![("link", T::Link("../hello"))])),
    ]);
    let s = snap(&tree, &b.known);
    b.commit(&s).unwrap();
    assert_eq!(b.committed, Some(RootValue { root: s.root.clone(), generation: 2 }));
    assert!(s.reachable.is_subset(&b.known));
    b.renew_lease().unwrap();
    // Unchanged root: no new generation.
    b.commit(&snap(&tree, &b.known)).unwrap();
    assert_eq!(root_in_zone().unwrap().generation, 2);
    b.close().unwrap();

    let (r, root, store) = ro();
    assert_eq!(root, s.root);
    assert_eq!(r.committed.as_ref().map(|c| c.generation), Some(2));
    for id in &s.reachable {
        assert!(store.blobs.contains_key(id), "missing {}", record_name(id));
    }
    for blob in &s.new_blobs {
        assert_eq!(store.get(&blob.id).unwrap().bytes, blob.bytes);
    }
}

#[test]
#[ignore]
fn commit_after_foreign_root_change_is_lease_lost() {
    reset_zone(&client());
    // A forced second mount takes over and commits.
    let (mut a, _, _) = rw(false);
    let (mut other, _, _) = rw(true);
    let theirs = snap(&T::Dir(vec![("theirs", T::File(b"B"))]), &other.known);
    other.commit(&theirs).unwrap();
    let before_blobs = blob_ids_in_zone();
    let before_root = root_in_zone();

    let ours = snap(&T::Dir(vec![("ours", T::File(b"A"))]), &a.known);
    assert!(matches!(a.commit(&ours), Err(CommitError::LeaseLost)));
    assert_eq!(a.state, State::LeaseLost);
    assert_eq!(root_in_zone(), before_root);
    assert_eq!(blob_ids_in_zone(), before_blobs, "uploads must carry the lease prerequisite");
    assert!(matches!(a.commit(&ours), Err(CommitError::LeaseLost)));
    assert!(matches!(a.gc(&HashSet::new()), Err(CommitError::LeaseLost)));
    assert!(matches!(a.renew_lease(), Err(CommitError::LeaseLost)));
    assert_eq!(blob_ids_in_zone(), before_blobs);

    // `_root` swapped behind our back while we still hold `_lock`:
    // uploads land, the commit message itself fails, `_root` is untouched.
    let foreign = RootValue { root: "0123456789abcdef0123456789abcdef".into(), generation: 99 };
    client()
        .update(&Update {
            prereqs: vec![],
            ops: vec![
                Op::DeleteRrset { name: "_root".into() },
                Op::AddTxt { name: "_root".into(), value: foreign.to_txt(), ttl: 0 },
            ],
        })
        .unwrap();
    assert!(matches!(other.commit(&ours), Err(CommitError::LeaseLost)));
    assert_eq!(other.state, State::LeaseLost);
    assert_eq!(root_in_zone(), Some(foreign));
    other.close().unwrap();
}

#[test]
#[ignore]
fn gc_removes_unreachable_only() {
    let c = client();
    reset_zone(&c);
    // Leftover from a crashed writer, and a record that is not a blob name.
    let junk = chunk_data(b"leftover").remove(0);
    c.update(&Update {
        prereqs: vec![],
        ops: vec![
            Op::AddTxt { name: record_name(&junk.id), value: split_txt(&junk.bytes), ttl: 86400 },
            Op::AddTxt { name: "readme".into(), value: vec![b"keep me".to_vec()], ttl: 300 },
        ],
    })
    .unwrap();

    let (mut b, root, _) = rw(false);
    assert!(b.known.contains(&junk.id));
    let empty_root = BlobId { kind: Kind::Node, hash: root };
    // Mount-time GC: the empty root is reachable; the junk goes.
    assert_eq!(b.gc(&HashSet::from([empty_root.clone()])).unwrap(), 1);
    assert!(!b.known.contains(&junk.id));
    assert_eq!(blob_ids_in_zone(), HashSet::from([empty_root.clone()]));

    let s1 = snap(&T::Dir(vec![("a", T::File(b"first")), ("keep", T::File(b"kept"))]), &b.known);
    b.commit(&s1).unwrap();
    let s2 = snap(&T::Dir(vec![("b", T::File(b"second")), ("keep", T::File(b"kept"))]), &b.known);
    b.commit(&s2).unwrap();
    let gone: HashSet<BlobId> = b.known.difference(&s2.reachable).cloned().collect();
    // Old root dir, file "a" node and chunk, the initial empty root.
    assert_eq!(gone.len(), 4);
    assert!(gone.contains(&empty_root));
    assert_eq!(b.gc(&s2.reachable).unwrap(), 4);
    assert_eq!(blob_ids_in_zone(), s2.reachable);
    assert_eq!(b.known, s2.reachable);
    assert_eq!(b.gc(&s2.reachable).unwrap(), 0);

    let listing = c.axfr().unwrap();
    assert!(listing.contains_key("readme"));
    assert!(listing.contains_key("_root"));
    assert!(listing.contains_key("_lock"));
    b.close().unwrap();
    // Still loads.
    let (_, root, store) = ro();
    assert_eq!(root, s2.root);
    assert_eq!(store.blobs.len(), s2.reachable.len());
}

fn recovery_for(b: &Backend, tree: &T) -> (RecoveryFile, Snapshot) {
    let s = snap(tree, &b.known);
    let f = RecoveryFile::new(ZONE, b.committed.clone(), s.root.clone(), &s.new_blobs).unwrap();
    (f, s)
}

#[test]
#[ignore]
fn recovery_applies_when_base_matches() {
    reset_zone(&client());
    let dir = tempfile::tempdir().unwrap();
    let (mut b, _, _) = rw(false);
    let (f, s) = recovery_for(&b, &T::Dir(vec![("saved", T::File(b"unsaved work"))]));
    let path = recovery::write(dir.path(), &f).unwrap();
    b.close().unwrap();

    let (mut b, _, _) = rw(false);
    assert_eq!(recovery::pending(dir.path(), ZONE), Some(path.clone()));
    match recovery::apply(&mut b, &path).unwrap() {
        Applied::Applied { root, blobs } => {
            assert_eq!(root, RootValue { root: s.root.clone(), generation: 2 });
            assert_eq!(blobs, s.new_blobs);
        }
        Applied::Conflict(p) => panic!("unexpected conflict {}", p.display()),
    }
    assert!(!path.exists());
    assert_eq!(recovery::pending(dir.path(), ZONE), None);
    assert_eq!(root_in_zone().unwrap().root, s.root);
    b.close().unwrap();
    let (_, root, store) = ro();
    assert_eq!(root, s.root);
    assert!(s.reachable.iter().all(|id| store.blobs.contains_key(id)));
}

#[test]
#[ignore]
fn recovery_conflict_renamed_when_root_moved() {
    reset_zone(&client());
    let dir = tempfile::tempdir().unwrap();
    let (mut b, _, _) = rw(false);
    let (f, _) = recovery_for(&b, &T::Dir(vec![("mine", T::File(b"mine"))]));
    let path = recovery::write(dir.path(), &f).unwrap();
    // Someone else commits meanwhile.
    let other = snap(&T::Dir(vec![("theirs", T::File(b"theirs"))]), &b.known);
    b.commit(&other).unwrap();
    let before = root_in_zone();
    let before_blobs = blob_ids_in_zone();

    match recovery::apply(&mut b, &path).unwrap() {
        Applied::Conflict(p) => {
            let name = p.file_name().unwrap().to_str().unwrap();
            assert!(name.starts_with("fs.test.recovery.conflict-"), "{name}");
            assert_eq!(recovery::read(&p).unwrap(), f);
            assert!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777 == 0o600);
        }
        Applied::Applied { .. } => panic!("applied over a moved root"),
    }
    assert!(!path.exists());
    assert_eq!(recovery::pending(dir.path(), ZONE), None);
    assert_eq!(root_in_zone(), before);
    assert_eq!(blob_ids_in_zone(), before_blobs);
    b.close().unwrap();
}

#[test]
#[ignore]
fn extract_writes_files() {
    reset_zone(&client());
    let (mut b, _, _) = rw(false);
    // Part of the tree is already in the zone (committed), the rest only in the file.
    let base = snap(&T::Dir(vec![("old", T::File(b"already in the zone"))]), &b.known);
    b.commit(&base).unwrap();
    let big: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let (f, _) = recovery_for(
        &b,
        &T::Dir(vec![
            ("old", T::File(b"already in the zone")),
            ("big", T::File(&big)),
            ("d", T::Dir(vec![("inner", T::File(b"inside")), ("empty", T::Dir(vec![]))])),
            ("ln", T::Link("../nowhere")),
        ]),
    );
    assert!(f.blobs.iter().all(|(id, _)| !base.reachable.contains(id)));
    b.close().unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    recovery::extract(&f, &client(), &out).unwrap();
    assert_eq!(std::fs::read(out.join("old")).unwrap(), b"already in the zone");
    assert_eq!(std::fs::read(out.join("big")).unwrap(), big);
    assert_eq!(std::fs::read(out.join("d/inner")).unwrap(), b"inside");
    assert!(out.join("d/empty").is_dir());
    assert_eq!(std::fs::read_link(out.join("ln")).unwrap(), std::path::PathBuf::from("../nowhere"));
    assert_eq!(std::fs::metadata(out.join("big")).unwrap().permissions().mode() & 0o777, 0o640);
    // Non-empty output dir is refused.
    assert!(matches!(recovery::extract(&f, &client(), &out), Err(MountError::Io(_))));
}

fn set_root_raw(v: &RootValue) {
    client()
        .update(&Update {
            prereqs: vec![],
            ops: vec![
                Op::DeleteRrset { name: "_root".into() },
                Op::AddTxt { name: "_root".into(), value: v.to_txt(), ttl: 0 },
            ],
        })
        .unwrap();
}

fn upload_raw(blobs: &[Blob]) {
    let ops = blobs
        .iter()
        .map(|b| Op::AddTxt { name: record_name(&b.id), value: split_txt(&b.bytes), ttl: 86400 })
        .collect();
    client().update(&Update { prereqs: vec![], ops }).unwrap();
}

#[test]
#[ignore]
fn recovery_after_lease_loss_keeps_uncommitted_uploads() {
    reset_zone(&client());
    let (mut a, root, _) = rw(false);
    let base = RootValue { root: root.clone(), generation: 1 };
    // `_root` moves (same tree, new generation) so A's uploads land but its
    // `_root` swap fails.
    set_root_raw(&RootValue { root: root.clone(), generation: 5 });
    let big: Vec<u8> = (0..20_000u32).map(|i| (i % 253) as u8).collect();
    let tree = T::Dir(vec![
        ("f", T::File(b"uploaded but never committed")),
        ("d", T::Dir(vec![("g", T::File(&big))])),
    ]);
    let s = snap(&tree, &a.known);
    assert!(matches!(a.commit(&s), Err(CommitError::LeaseLost)));
    let ids: HashSet<BlobId> = s.new_blobs.iter().map(|b| b.id.clone()).collect();
    assert!(ids.is_subset(&blob_ids_in_zone()), "uploads landed");
    assert!(ids.iter().all(|id| a.uncommitted.contains_key(id)));

    // A forced writer mounts and its mount-time GC deletes A's uploads.
    let (mut b, broot, _) = rw(true);
    assert_eq!(b.gc(&HashSet::from([BlobId { kind: Kind::Node, hash: broot }])).unwrap(), ids.len());
    assert!(blob_ids_in_zone().is_disjoint(&ids));

    // After the loss, a snapshot against `known` has no new blobs (they were
    // uploaded), yet the recovery file must still carry all of them.
    let s2 = snap(&tree, &a.known);
    assert!(s2.new_blobs.is_empty());
    let f = a.recovery_file(&s2);
    assert_eq!(f.base_root, Some(base));
    assert_eq!(f.new_root, s.root);
    let in_file: HashSet<BlobId> = f.blobs.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(in_file, s.reachable);

    let dir = tempfile::tempdir().unwrap();
    let path = recovery::write(dir.path(), &f).unwrap();
    let back = recovery::read(&path).unwrap();
    let out = dir.path().join("out");
    recovery::extract(&back, &client(), &out).unwrap();
    assert_eq!(std::fs::read(out.join("f")).unwrap(), b"uploaded but never committed");
    assert_eq!(std::fs::read(out.join("d/g")).unwrap(), big);
    b.close().unwrap();
}

/// A commit of `s1` whose outcome A never learned (simulated: the zone holds
/// it, A only has it as `unconfirmed`).
fn uncertain_setup(landed: bool) -> (Backend, Snapshot, RootValue) {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let s1 = snap(&T::Dir(vec![("one", T::File(b"first"))]), &a.known);
    upload_raw(&s1.new_blobs);
    for blob in &s1.new_blobs {
        a.known.insert(blob.id.clone());
        a.uncommitted.insert(blob.id.clone(), blob.bytes.clone());
    }
    let sent = RootValue { root: s1.root.clone(), generation: 2 };
    if landed {
        set_root_raw(&sent);
    }
    a.unconfirmed = vec![sent.clone()];
    a.fence_needed = true;
    (a, s1, sent)
}

#[test]
#[ignore]
fn uncertain_commit_that_landed_is_adopted() {
    let (mut a, s1, sent) = uncertain_setup(true);
    let before = blob_ids_in_zone();
    assert_eq!(a.gc(&HashSet::new()).unwrap(), 0, "GC waits until the commit is settled");
    assert_eq!(blob_ids_in_zone(), before);
    let s2 = snap(&T::Dir(vec![("one", T::File(b"first")), ("two", T::File(b"second"))]), &a.known);
    a.commit(&s2).unwrap();
    assert_eq!(root_in_zone(), Some(RootValue { root: s2.root.clone(), generation: 3 }));
    assert_eq!(a.committed, root_in_zone());
    assert!(a.unconfirmed.is_empty());
    assert!(a.uncommitted.is_empty());
    assert_eq!(a.state, State::Writable);
    assert_ne!(sent.root, s2.root);
    // Unchanged file "one" was not re-uploaded: it was in `known`.
    assert!(s1.new_blobs.iter().filter(|b| b.id.hash != s1.root).all(|b| !s2.new_blobs.contains(b)));
    a.close().unwrap();
}

#[test]
#[ignore]
fn uncertain_commit_that_did_not_land_is_dropped() {
    let (mut a, _, _) = uncertain_setup(false);
    let s2 = snap(&T::Dir(vec![("two", T::File(b"second"))]), &a.known);
    a.commit(&s2).unwrap();
    assert_eq!(root_in_zone(), Some(RootValue { root: s2.root.clone(), generation: 2 }));
    assert!(a.unconfirmed.is_empty());
    a.close().unwrap();
}

#[test]
#[ignore]
fn uncertain_commit_with_foreign_root_is_lease_lost() {
    let (mut a, _, _) = uncertain_setup(false);
    let foreign = RootValue { root: "0123456789abcdef0123456789abcdef".into(), generation: 7 };
    set_root_raw(&foreign);
    let s2 = snap(&T::Dir(vec![("two", T::File(b"second"))]), &a.known);
    assert!(matches!(a.commit(&s2), Err(CommitError::LeaseLost)));
    assert_eq!(a.state, State::LeaseLost);
    assert_eq!(root_in_zone(), Some(foreign));
    a.close().unwrap();
}

/// Write `_lock` directly (no prerequisite), as a late-applied update would.
fn set_lock_raw(v: &LockValue) {
    client()
        .update(&Update {
            prereqs: vec![],
            ops: vec![
                Op::DeleteRrset { name: "_lock".into() },
                Op::AddTxt { name: "_lock".into(), value: v.to_txt(), ttl: 0 },
            ],
        })
        .unwrap();
}

fn lock_in_zone() -> Option<LockValue> {
    client().get_txt("_lock").unwrap().as_ref().and_then(LockValue::parse)
}

/// A renewal of ours that the server applied after we gave up on it leaves
/// `_lock` with our holder and another expiry. Commit, GC, renewal and
/// release adopt that value instead of declaring the lease lost.
#[test]
#[ignore]
fn late_applied_renewal_is_adopted() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let late = |a: &Backend, extra: u64| {
        let held = a.lease.clone().unwrap();
        let v = LockValue { holder: held.holder, expires: held.expires + extra };
        set_lock_raw(&v);
        v
    };

    let v = late(&a, 100);
    let s1 = snap(&T::Dir(vec![("one", T::File(b"first"))]), &a.known);
    a.commit(&s1).expect("commit adopts the late renewal");
    assert_eq!(a.lease.as_ref(), Some(&v));
    assert_eq!(a.state, State::Writable);
    assert_eq!(root_in_zone().unwrap().root, s1.root);

    // Objects already in the zone: the commit sends only the root update,
    // which meets the stale lease first.
    let s2 = snap(&T::Dir(vec![("two", T::File(b"second"))]), &a.known);
    upload_raw(&s2.new_blobs);
    a.known.extend(s2.new_blobs.iter().map(|b| b.id.clone()));
    let v = late(&a, 200);
    a.commit(&s2).unwrap();
    assert_eq!(a.lease.as_ref(), Some(&v), "the root update adopts it too");
    assert_eq!(root_in_zone().unwrap().root, s2.root);
    let v = late(&a, 300);
    assert!(a.gc(&s2.reachable).unwrap() > 0, "GC adopts it and deletes the old tree");
    assert_eq!(a.lease.as_ref(), Some(&v));

    late(&a, 400);
    a.renew_lease().expect("renewal adopts it, then renews");
    assert_eq!(lock_in_zone(), a.lease);

    late(&a, 500);
    a.close().expect("release adopts it, then releases");
    assert_eq!(lock_in_zone(), None);
}

/// `_lock` with another holder is still a lost lease, even after reconciling.
#[test]
#[ignore]
fn foreign_lock_is_still_lease_lost() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    set_lock_raw(&LockValue { holder: "other:1:00".into(), expires: a.lease.as_ref().unwrap().expires });
    let s1 = snap(&T::Dir(vec![("one", T::File(b"first"))]), &a.known);
    assert!(matches!(a.commit(&s1), Err(CommitError::LeaseLost)));
    assert_eq!(a.state, State::LeaseLost);
    assert!(matches!(a.renew_lease(), Err(CommitError::LeaseLost)));
    reset_zone(&client());
}

/// Every blob reachable from `root`, looked up in `store` (panics if one is missing).
fn reachable_from(root: &Hash, store: &BlobStore) -> HashSet<BlobId> {
    let mut out = HashSet::new();
    let mut todo = vec![BlobId { kind: Kind::Node, hash: root.clone() }];
    while let Some(id) = todo.pop() {
        if !out.insert(id.clone()) {
            continue;
        }
        if id.kind == Kind::Data {
            store.get(&id).unwrap_or_else(|e| panic!("{e}"));
            continue;
        }
        match decode_object(&store.get(&id).unwrap_or_else(|e| panic!("{e}"))).unwrap() {
            Object::Dir { entries, .. } => {
                todo.extend(entries.into_values().map(|hash| BlobId { kind: Kind::Node, hash }))
            }
            Object::File { chunks, .. } => todo.extend(chunks.into_iter().map(|hash| BlobId { kind: Kind::Data, hash })),
            Object::Symlink { .. } => {}
        }
    }
    out
}

/// The zone as a blob store (AXFR).
fn zone_store() -> BlobStore {
    BlobStore {
        blobs: client()
            .axfr()
            .unwrap()
            .into_iter()
            .filter_map(|(n, txt)| parse_record_name(&n).map(|id| (id, dnsfs_rs::store::join_txt(&txt))))
            .collect(),
    }
}

/// A previous writer A that is still running commits while B is opening
/// (after B first looked at the zone, before B took the lease). B must not
/// work from a stale `_root`: its mount-time GC would delete the objects of
/// A's last commit and leave `_root` pointing at missing records.
#[test]
#[ignore]
fn open_racing_a_live_writer_does_not_gc_its_commit() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let t1 = T::Dir(vec![("one", T::File(b"first commit"))]);
    a.commit(&snap(&t1, &a.known)).unwrap();
    // A uploads the objects of its next tree; they are in the zone (and in
    // any listing B makes) but not committed yet.
    let t2 = T::Dir(vec![("one", T::File(b"first commit")), ("two", T::File(b"second commit, racing B"))]);
    let s2 = snap(&t2, &a.known);
    upload_raw(&s2.new_blobs);

    // B takes over by force (same as after A's lease expired by the clock).
    let (mut b, broot, bstore) = Backend::open_with_hook(client(), ZONE, Access::ReadWrite { force: true }, TTL, || {
        // A's commit of t2 lands while B is opening: `_lock` is still A's.
        a.commit(&s2).unwrap();
    })
    .expect("open read-write");
    assert_eq!(b.committed, root_in_zone(), "B sees the newest commit");
    assert_eq!(broot, s2.root);
    // B's mount-time GC.
    b.gc(&reachable_from(&broot, &bstore)).unwrap();
    // The committed tree is still complete.
    let committed = root_in_zone().unwrap();
    assert_eq!(committed.root, s2.root);
    reachable_from(&committed.root, &zone_store());
    // A can no longer write.
    assert!(matches!(a.commit(&snap(&t1, &a.known)), Err(CommitError::LeaseLost)));
    b.close().unwrap();
}

/// A client whose every update fails after it was sent (the connection is
/// accepted, then closed): the outcome is unknown, as after a timeout.
fn dead_client() -> DnsClient {
    client_via(|_| None)
}

/// The deletes of a GC batch whose outcome is unknown may be applied late,
/// after the same blob was uploaded again for a new commit. They must no
/// longer be able to apply by then, or the committed tree loses a record.
#[test]
#[ignore]
fn stale_gc_delete_cannot_land_after_reupload() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let t1 = T::Dir(vec![("x", T::File(b"content that comes back"))]);
    a.commit(&snap(&t1, &a.known)).unwrap();
    let s2 = snap(&T::Dir(vec![]), &a.known);
    a.commit(&s2).unwrap();
    // GC of t1's objects; the reply never arrives.
    let doomed: Vec<BlobId> = a
        .known
        .iter()
        .filter(|id| !s2.reachable.contains(id))
        .cloned()
        .collect();
    assert!(!doomed.is_empty());
    let good = std::mem::replace(&mut a.client, dead_client());
    assert!(matches!(a.gc(&s2.reachable), Err(CommitError::Dns(_))));
    a.client = good;
    let stale_lock = a.lease.clone().unwrap();

    // The same content comes back and is committed again.
    let s3 = snap(&t1, &a.known);
    a.commit(&s3).unwrap();
    assert_eq!(a.state, State::Writable);

    // Now the server gets to the old GC batch.
    let stale = Update {
        prereqs: vec![held_prereq(&stale_lock)],
        ops: doomed
            .iter()
            .map(|id| Op::DeleteRrset {
                name: record_name(id),
            })
            .collect(),
    };
    assert!(
        matches!(client().update(&stale), Err(DnsError::PrereqFailed)),
        "the stale delete must not apply"
    );
    let committed = root_in_zone().unwrap();
    assert_eq!(committed.root, s3.root);
    reachable_from(&committed.root, &zone_store());
    a.close().unwrap();
}

/// A root update with an unknown outcome is pending while the tree goes back
/// to the committed one. "Nothing to commit" must not leave the pending
/// update able to land (GC would then have deleted the objects it needs).
#[test]
#[ignore]
fn pending_root_update_cannot_land_after_unchanged_commit() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let t0 = T::Dir(vec![("base", T::File(b"base"))]);
    let s0 = snap(&t0, &a.known);
    a.commit(&s0).unwrap();
    let committed = a.committed.clone().unwrap();
    // A commit of s1 was sent; the reply never arrived, nothing landed yet.
    let s1 = snap(&T::Dir(vec![("one", T::File(b"first"))]), &a.known);
    upload_raw(&s1.new_blobs);
    let pending = RootValue {
        root: s1.root.clone(),
        generation: committed.generation + 1,
    };
    a.unconfirmed = vec![pending.clone()];
    a.fence_needed = true;
    let stale_lock = a.lease.clone().unwrap();

    a.commit(&snap(&t0, &a.known)).unwrap();
    assert!(a.unconfirmed.is_empty());
    assert_eq!(a.committed.as_ref(), Some(&committed));

    let stale = Update {
        prereqs: vec![
            dnsfs_rs::dns::Prereq::TxtEquals {
                name: "_root".into(),
                value: committed.to_txt(),
            },
            held_prereq(&stale_lock),
        ],
        ops: vec![
            Op::DeleteRrset {
                name: "_root".into(),
            },
            Op::AddTxt {
                name: "_root".into(),
                value: pending.to_txt(),
                ttl: 0,
            },
        ],
    };
    assert!(
        matches!(client().update(&stale), Err(DnsError::PrereqFailed)),
        "the pending commit must not land"
    );
    assert_eq!(root_in_zone(), Some(committed));
    a.close().unwrap();
}

/// Every renewal writes a new `_lock` value, even twice within one second.
#[test]
#[ignore]
fn renewals_always_change_the_lock() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let before = a.lease.clone().unwrap();
    a.renew_lease().unwrap();
    a.renew_lease().unwrap();
    let after = a.lease.clone().unwrap();
    assert!(after.expires >= before.expires + 2);
    assert_eq!(lock_in_zone(), Some(after));
    a.close().unwrap();
}

/// After the mount gave the lease up as lost (its own expiry passed), a
/// renewal of ours may still land. Closing releases it anyway, so the next
/// mount is not refused.
#[test]
#[ignore]
fn close_after_lease_lost_releases_a_late_renewal() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let held = a.lease.clone().unwrap();
    set_lock_raw(&LockValue {
        holder: held.holder.clone(),
        expires: held.expires + 100,
    });
    a.state = State::LeaseLost;
    a.close().expect("close releases the late renewal");
    assert_eq!(lock_in_zone(), None);
    let (mut b, _, _) = rw(false);
    b.close().unwrap();
}

/// A client whose updates are applied but answered with SERVFAIL.
fn servfail_client() -> DnsClient {
    client_via(|request| {
        let reply = forward(request);
        Some(if is_update(request) { servfail(request) } else { reply })
    })
}

/// SERVFAIL does not say whether the update was applied. If the deletes of a
/// GC batch were, the blobs must be uploaded again when they come back.
#[test]
#[ignore]
fn servfail_after_gc_deletes_is_an_unknown_outcome() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let t1 = T::Dir(vec![("x", T::File(b"content that comes back"))]);
    a.commit(&snap(&t1, &a.known)).unwrap();
    let s2 = snap(&T::Dir(vec![]), &a.known);
    a.commit(&s2).unwrap();
    let good = std::mem::replace(&mut a.client, servfail_client());
    assert!(matches!(a.gc(&s2.reachable), Err(CommitError::Dns(_))));
    a.client = good;

    let s3 = snap(&t1, &a.known);
    a.commit(&s3).unwrap();
    let committed = root_in_zone().unwrap();
    assert_eq!(committed.root, s3.root);
    reachable_from(&committed.root, &zone_store());
    a.close().unwrap();
}

/// A root update that was applied but answered with SERVFAIL is our own
/// commit, not another writer's.
#[test]
#[ignore]
fn servfail_after_root_update_is_recognised_as_landed() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let s1 = snap(&T::Dir(vec![("one", T::File(b"first"))]), &a.known);
    // The objects are in the zone already: only the root update is sent.
    upload_raw(&s1.new_blobs);
    a.known.extend(s1.new_blobs.iter().map(|b| b.id.clone()));
    let good = std::mem::replace(&mut a.client, servfail_client());
    a.commit(&s1).expect("re-reading _root shows the commit landed");
    a.client = good;
    assert_eq!(a.committed, root_in_zone());

    let s2 = snap(&T::Dir(vec![("two", T::File(b"second"))]), &a.known);
    a.commit(&s2).unwrap();
    assert_eq!(a.state, State::Writable);
    assert_eq!(root_in_zone().unwrap().root, s2.root);
    a.close().unwrap();
}

/// Uploads and root updates without a reply require a fence; the fence stays
/// required until both the renewal and the re-read of `_root` succeeded.
#[test]
#[ignore]
fn fence_is_required_until_it_completes() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let s1 = snap(&T::Dir(vec![("one", T::File(b"first"))]), &a.known);
    let good = std::mem::replace(&mut a.client, dead_client());
    assert!(matches!(a.commit(&s1), Err(CommitError::Dns(_))));
    assert!(a.fence_needed, "an upload without a reply");
    assert!(a.unconfirmed.is_empty(), "the root update was not sent");

    a.client = good;
    a.renew_lease().unwrap();
    assert!(!a.fence_needed);

    upload_raw(&s1.new_blobs);
    a.known.extend(s1.new_blobs.iter().map(|b| b.id.clone()));
    let good = std::mem::replace(&mut a.client, dead_client());
    assert!(matches!(a.commit(&s1), Err(CommitError::Dns(_))));
    assert!(a.fence_needed, "a root update without a reply");
    assert_eq!(a.unconfirmed.len(), 1);

    // The renewal itself gets no reply.
    assert!(matches!(a.commit(&s1), Err(CommitError::Dns(_))));
    assert!(a.fence_needed);

    // The renewal succeeds, but `_root` cannot be read.
    a.client = client_via(|request| is_update(request).then(|| forward(request)));
    assert!(matches!(a.renew_lease(), Err(CommitError::Dns(_))));
    assert!(a.fence_needed, "not settled yet");
    assert_eq!(a.unconfirmed.len(), 1);
    assert_eq!(a.state, State::Writable);

    a.client = good;
    a.commit(&s1).unwrap();
    assert!(!a.fence_needed);
    assert!(a.unconfirmed.is_empty());
    assert_eq!(root_in_zone().unwrap().root, s1.root);
    a.close().unwrap();
}

/// If the release is refused and `_lock` cannot be read, closing cannot tell
/// whether the lease was lost: that is a DNS error.
#[test]
#[ignore]
fn close_reports_a_failed_reread_as_a_dns_error() {
    reset_zone(&client());
    let (mut a, _, _) = rw(false);
    let held = a.lease.clone().unwrap();
    set_lock_raw(&LockValue { holder: held.holder, expires: held.expires + 100 });
    let good = std::mem::replace(&mut a.client, client_via(|request| is_update(request).then(|| forward(request))));
    assert!(matches!(a.close(), Err(CommitError::Dns(_))));
    a.client = good;
    a.close().expect("a later close releases it");
    assert_eq!(lock_in_zone(), None);
}
