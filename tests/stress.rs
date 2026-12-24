//! Randomised test of `Backend` behind a server that loses replies and
//! applies updates late and out of order.
//!
//!     cargo test --test stress -- --ignored --test-threads=1
//!
//! `DNSFS_STRESS_SEEDS=300` runs more than the default 40 seeds (about a
//! second each).

mod common;

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{client, client_via, forward, is_update, reset_zone, servfail, ZONE};
use dnsfs_rs::backend::{Access, Backend, CommitError, RootValue};
use dnsfs_rs::store::{
    chunk_data, decode_object, encode_object, join_txt, record_name, Blob, BlobId, Kind, Meta, Object, Snapshot,
};

const TTL: Duration = Duration::from_secs(60);
const STEPS: usize = 40;

/// xorshift64: reproducible from the seed.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % n
    }
}

/// Shared between the test and the faulty server.
#[derive(Default)]
struct Net {
    faulty: bool,
    /// Updates the client got no reply for and the server has yet to apply.
    held: Vec<Vec<u8>>,
    landed_late: usize,
    rejected_late: usize,
    lost_replies: usize,
}

impl Net {
    fn land(&mut self, i: usize) {
        let request = self.held.swap_remove(i);
        if forward(&request)[3] & 15 == 0 {
            self.landed_late += 1;
        } else {
            self.rejected_late += 1;
        }
    }

    fn land_random(&mut self, rng: &mut Rng) {
        let i = rng.below(self.held.len() as u64) as usize;
        self.land(i);
    }

    fn handle(&mut self, request: &[u8], rng: &mut Rng) -> Option<Vec<u8>> {
        while !self.held.is_empty() && rng.below(4) == 0 {
            self.land_random(rng);
        }
        if self.faulty && is_update(request) {
            match rng.below(10) {
                0 | 1 => {
                    self.held.push(request.to_vec());
                    return None;
                }
                n @ (2 | 3) => {
                    forward(request);
                    self.lost_replies += 1;
                    return (n == 3).then(|| servfail(request));
                }
                _ => {}
            }
        } else if self.faulty && rng.below(6) == 0 {
            return None;
        }
        Some(forward(request))
    }
}

/// A directory of files `f<name>` whose content is chosen by a small number,
/// so the same objects keep coming back.
fn snap(files: &BTreeMap<u64, u64>, known: &HashSet<BlobId>) -> Snapshot {
    let meta = Meta { mode: 0o644, uid: 1, gid: 1, atime: (1, 0), mtime: (1, 0), ctime: (1, 0) };
    let mut all = Vec::new();
    let mut entries = BTreeMap::new();
    for (name, content) in files {
        let data = vec![b'a' + *content as u8; 100];
        let chunks = chunk_data(&data);
        let hashes = chunks.iter().map(|c| c.id.hash.clone()).collect();
        all.extend(chunks);
        let file = Object::File { v: 1, meta: meta.clone(), size: data.len() as u64, chunks: hashes };
        let node = encode_object(&file).unwrap();
        entries.insert(format!("f{name}"), node.id.hash.clone());
        all.push(node);
    }
    let dir = encode_object(&Object::Dir { v: 1, meta, entries }).unwrap();
    let root = dir.id.hash.clone();
    all.push(dir);
    let reachable = all.iter().map(|b| b.id.clone()).collect();
    let mut seen = HashSet::new();
    let new_blobs = all.into_iter().filter(|b| !known.contains(&b.id) && seen.insert(b.id.clone())).collect();
    Snapshot { root, reachable, new_blobs }
}

/// The committed root in the zone; panics if any object under it is missing.
fn complete_root(at: &str) -> RootValue {
    let zone = client().axfr().unwrap();
    let root = RootValue::parse(&zone["_root"]).unwrap();
    let mut todo = vec![BlobId { kind: Kind::Node, hash: root.root.clone() }];
    while let Some(id) = todo.pop() {
        let name = record_name(&id);
        let txt = zone.get(&name).unwrap_or_else(|| panic!("{at}: {name} is missing under {root:?}"));
        if id.kind == Kind::Data {
            continue;
        }
        match decode_object(&Blob { id, bytes: join_txt(txt) }).unwrap() {
            Object::Dir { entries, .. } => {
                todo.extend(entries.into_values().map(|hash| BlobId { kind: Kind::Node, hash }))
            }
            Object::File { chunks, .. } => todo.extend(chunks.into_iter().map(|hash| BlobId { kind: Kind::Data, hash })),
            Object::Symlink { .. } => {}
        }
    }
    root
}

fn run(seed: u64) -> (usize, usize, usize) {
    reset_zone(&client());
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let net = Arc::new(Mutex::new(Net::default()));
    let faulty_client = {
        let net = net.clone();
        let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
        client_via(move |request| net.lock().unwrap().handle(request, &mut rng))
    };
    let (mut b, _, _) = Backend::open(faulty_client, ZONE, Access::ReadWrite { force: false }, TTL).unwrap();
    net.lock().unwrap().faulty = true;

    let mut files = BTreeMap::new();
    for step in 0..STEPS {
        let at = format!("seed {seed} step {step}");
        if rng.below(8) == 0 {
            assert!(!matches!(b.renew_lease(), Err(CommitError::LeaseLost)), "{at}: renewal lost the lease");
        } else {
            let name = rng.below(3);
            match rng.below(9) {
                0..=2 => {} // unchanged
                3 | 4 => drop(files.remove(&name)),
                _ => drop(files.insert(name, rng.below(3))),
            }
            let s = snap(&files, &b.known);
            match b.commit(&s) {
                Ok(()) => {
                    assert_eq!(complete_root(&at).root, s.root, "{at}: Ok, but not committed");
                    assert!(!matches!(b.gc(&s.reachable), Err(CommitError::LeaseLost)), "{at}: GC lost the lease");
                }
                Err(CommitError::LeaseLost) => panic!("{at}: commit lost the lease"),
                Err(_) => {}
            }
        }
        complete_root(&at);
        let mut net = net.lock().unwrap();
        while !net.held.is_empty() && rng.below(3) == 0 {
            net.land_random(&mut rng);
        }
        drop(net);
        complete_root(&format!("{at}, after late updates"));
    }

    // Close, or lose the zone to another writer; then everything still held
    // arrives, which must change nothing.
    net.lock().unwrap().faulty = false;
    if rng.below(2) == 0 {
        let (mut other, _, _) = Backend::open(client(), ZONE, Access::ReadWrite { force: true }, TTL).unwrap();
        let theirs = snap(&BTreeMap::from([(9, 9)]), &other.known);
        other.commit(&theirs).unwrap();
        other.gc(&theirs.reachable).unwrap();
        files.insert(1, 7);
        assert!(matches!(b.commit(&snap(&files, &b.known)), Err(CommitError::LeaseLost)), "seed {seed}: takeover missed");
        let _ = b.close();
        let lock = client().get_txt("_lock").unwrap();
        assert_eq!(lock, other.lease.as_ref().map(|l| l.to_txt()), "seed {seed}: closing touched their lock");
    } else {
        b.close().unwrap();
        assert_eq!(client().get_txt("_lock").unwrap(), None, "seed {seed}: lock left behind");
    }
    let before = client().axfr().unwrap();
    let mut net = net.lock().unwrap();
    while !net.held.is_empty() {
        net.land(0);
    }
    assert_eq!(client().axfr().unwrap(), before, "seed {seed}: a late update still applied");
    complete_root(&format!("seed {seed} at the end"));
    (net.landed_late, net.rejected_late, net.lost_replies)
}

#[test]
#[ignore]
fn late_lost_and_reordered_updates_never_break_the_zone() {
    let seeds = std::env::var("DNSFS_STRESS_SEEDS").map_or(40, |v| v.parse().expect("DNSFS_STRESS_SEEDS"));
    let mut total = (0, 0, 0);
    let mut failed = Vec::new();
    for seed in 1..=seeds {
        match std::panic::catch_unwind(|| run(seed)) {
            Ok(n) => total = (total.0 + n.0, total.1 + n.1, total.2 + n.2),
            Err(_) => failed.push(seed),
        }
    }
    println!("late updates applied {}, rejected {}; replies lost {}", total.0, total.1, total.2);
    assert!(failed.is_empty(), "failing seeds (messages above): {failed:?}");
    assert!(total.0 > 0 && total.1 > 0 && total.2 > 0, "the faults did not happen: {total:?}");
    reset_zone(&client());
}
