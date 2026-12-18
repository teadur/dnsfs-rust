//! Shared helpers for integration tests against the BIND test server
//! (`scripts/test-dns.sh up`: zone `fs.test.` on 127.0.0.1:5353, key dnsfs-test).
//!
//! All integration tests share one zone: call `reset_zone` first in every test
//! and run them single-threaded (`-- --ignored --test-threads=1`).
#![allow(dead_code)]

use dnsfs_rs::dns::{pack_ops, parse_key_file, DnsClient, Op, Update};

pub const SERVER: &str = "127.0.0.1:5353";
pub const ZONE: &str = "fs.test.";

pub fn key_text() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bind/dnsfs-test.key");
    std::fs::read_to_string(path).expect("read tests/bind/dnsfs-test.key")
}

pub fn client() -> DnsClient {
    let key = parse_key_file(&key_text()).expect("parse test key");
    DnsClient::new(SERVER, ZONE, key).expect("DnsClient::new")
}

/// Delete every RRset the client can see, leaving only the fixture's apex
/// SOA/NS and the `ns` A record. `DnsClient` only reads and writes TXT
/// (AXFR skips other types), and nothing in this project creates other types,
/// so deleting every TXT RRset restores the fixture zone.
pub fn reset_zone(c: &DnsClient) {
    let names = c.axfr().expect("AXFR for reset");
    let ops: Vec<Op> = names
        .into_keys()
        .map(|name| Op::DeleteRrset { name })
        .collect();
    for batch in pack_ops(ops, 60_000, ZONE, &[]) {
        c.update(&Update {
            prereqs: vec![],
            ops: batch,
        })
        .expect("reset update");
    }
    assert!(
        c.axfr().expect("AXFR after reset").is_empty(),
        "zone not empty after reset"
    );
}
