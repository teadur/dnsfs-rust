//! Shared helpers for integration tests against the BIND test server
//! (`scripts/test-dns.sh up`: zone `fs.test.` on 127.0.0.1:5353, key dnsfs-test).
//!
//! All integration tests share one zone: call `reset_zone` first in every test
//! and run them single-threaded (`-- --ignored --test-threads=1`).
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use dnsfs_rs::dns::{pack_ops, parse_key_file, DnsClient, Op, Update};

pub const SERVER: &str = "127.0.0.1:5353";
pub const ZONE: &str = "fs.test.";

pub fn key_text() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bind/dnsfs-test.key");
    std::fs::read_to_string(path).expect("read tests/bind/dnsfs-test.key")
}

pub fn client() -> DnsClient {
    client_for(SERVER)
}

fn client_for(server: &str) -> DnsClient {
    let key = parse_key_file(&key_text()).expect("parse test key");
    DnsClient::new(server, ZONE, key).expect("DnsClient::new")
}

/// A client talking to an in-process server: `handler` gets each raw request
/// and returns the raw reply, or `None` to close the connection without one
/// (the client then does not know the outcome, as after a timeout). Requests
/// are handled one at a time.
pub fn client_via(mut handler: impl FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> DnsClient {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let mut conn = conn.unwrap();
            let Ok(request) = read_frame(&mut conn) else { continue };
            if let Some(reply) = handler(&request) {
                let _ = write_frame(&mut conn, &reply);
            }
        }
    });
    client_for(&addr)
}

/// Pass a raw request on to the test server and return its raw reply.
pub fn forward(request: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(SERVER).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write_frame(&mut s, request).unwrap();
    read_frame(&mut s).unwrap()
}

fn read_frame(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    s.read_exact(&mut len)?;
    let mut bytes = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write_frame(s: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
    s.write_all(&(bytes.len() as u16).to_be_bytes())?;
    s.write_all(bytes)
}

/// Whether a raw request is an RFC 2136 update (opcode 5).
pub fn is_update(request: &[u8]) -> bool {
    (request[2] >> 3) & 15 == 5
}

/// An unsigned SERVFAIL reply to a raw update request, as a proxy gives when
/// it does not learn the real server's answer.
pub fn servfail(request: &[u8]) -> Vec<u8> {
    vec![request[0], request[1], 0x80 | (5 << 3), 2, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// Delete every RRset the client can see, leaving only the fixture's apex
/// SOA/NS and the `ns` A record. `DnsClient` only reads and writes TXT
/// (AXFR skips other types), and nothing in this project creates other types,
/// so deleting every TXT RRset restores the fixture zone.
pub fn reset_zone(c: &DnsClient) {
    let names = c.axfr().expect("AXFR for reset");
    let ops: Vec<Op> = names.into_keys().map(|name| Op::DeleteRrset { name }).collect();
    for batch in pack_ops(ops, 60_000, ZONE, &[]) {
        c.update(&Update { prereqs: vec![], ops: batch }).expect("reset update");
    }
    assert!(c.axfr().expect("AXFR after reset").is_empty(), "zone not empty after reset");
}
