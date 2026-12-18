//! Integration tests for `dnsfs_rs::dns` against the BIND test server.
//!
//! Needs `scripts/test-dns.sh up`. The tests share one zone, so run them
//! single-threaded:
//!
//!     cargo test --test dns_client -- --ignored --test-threads=1

mod common;

use common::{client, key_text, reset_zone, SERVER, ZONE};
use dnsfs_rs::dns::{parse_key_file, DnsClient, DnsError, Op, Prereq, ResponseCode, Txt, Update};
use dnsfs_rs::store::{join_txt, split_txt};

fn txt(parts: &[&str]) -> Txt {
    parts.iter().map(|p| p.as_bytes().to_vec()).collect()
}

fn add(name: &str, value: Txt, ttl: u32) -> Op {
    Op::AddTxt {
        name: name.into(),
        value,
        ttl,
    }
}

fn ops(ops: Vec<Op>) -> Update {
    Update {
        prereqs: vec![],
        ops,
    }
}

#[test]
#[ignore]
fn add_then_axfr_sees_record() {
    let c = client();
    reset_zone(&c);
    let v = txt(&["dnsfs1", "abc", "42"]);
    c.update(&ops(vec![
        add("hello", v.clone(), 86400),
        add("empty", vec![], 0),
        add("MiXeD.Case", txt(&["x"]), 0),
    ]))
    .unwrap();

    let z = c.axfr().unwrap();
    assert_eq!(z.len(), 3, "{z:?}");
    assert_eq!(z["hello"], v);
    assert_eq!(z["empty"], Txt::new());
    assert_eq!(z["mixed.case"], txt(&["x"]));
    assert!(!z.contains_key("@") && !z.contains_key("ns"));

    assert_eq!(c.get_txt("hello").unwrap(), Some(v));
    assert_eq!(
        c.get_txt("HELLO").unwrap(),
        Some(txt(&["dnsfs1", "abc", "42"]))
    );
    assert_eq!(c.get_txt("empty").unwrap(), Some(Txt::new()));
    assert_eq!(c.get_txt("nope").unwrap(), None);
    assert_eq!(c.get_txt("ns").unwrap(), None); // name exists, no TXT

    c.update(&ops(vec![Op::DeleteRrset {
        name: "hello".into(),
    }]))
    .unwrap();
    assert!(!c.axfr().unwrap().contains_key("hello"));

    assert!(matches!(
        c.update(&ops(vec![add("bad name", txt(&["x"]), 0)])),
        Err(DnsError::Proto(_))
    ));
}

#[test]
#[ignore]
fn prereq_absent_fails_when_present() {
    let c = client();
    reset_zone(&c);
    let lock = txt(&["dnsfs1", "host:1:ab", "100"]);
    let take = |value: Txt| Update {
        prereqs: vec![Prereq::Absent {
            name: "_lock".into(),
        }],
        ops: vec![add("_lock", value, 0)],
    };
    c.update(&take(lock.clone())).unwrap();
    let e = c
        .update(&take(txt(&["dnsfs1", "other:2:cd", "200"])))
        .unwrap_err();
    assert!(matches!(e, DnsError::PrereqFailed), "{e:?}");
    assert_eq!(c.get_txt("_lock").unwrap(), Some(lock));
}

#[test]
#[ignore]
fn txt_equals_prereq_swap() {
    let c = client();
    reset_zone(&c);
    let v1 = txt(&["dnsfs1", "aaaa", "1"]);
    let v2 = txt(&["dnsfs1", "bbbb", "2"]);
    let v3 = txt(&["dnsfs1", "cccc", "3"]);
    c.update(&ops(vec![add("_root", v1.clone(), 0)])).unwrap();
    let swap = |from: &Txt, to: &Txt| Update {
        prereqs: vec![Prereq::TxtEquals {
            name: "_root".into(),
            value: from.clone(),
        }],
        ops: vec![
            Op::DeleteRrset {
                name: "_root".into(),
            },
            add("_root", to.clone(), 0),
        ],
    };
    c.update(&swap(&v1, &v2)).unwrap();
    assert_eq!(c.get_txt("_root").unwrap(), Some(v2.clone()));

    let e = c.update(&swap(&v1, &v3)).unwrap_err(); // stale value
    assert!(matches!(e, DnsError::PrereqFailed), "{e:?}");
    assert_eq!(c.axfr().unwrap()["_root"], v2);

    // TxtEquals on a missing RRset fails too.
    let e = c
        .update(&Update {
            prereqs: vec![Prereq::TxtEquals {
                name: "_nothing".into(),
                value: v1.clone(),
            }],
            ops: vec![add("_x", v1, 0)],
        })
        .unwrap_err();
    assert!(matches!(e, DnsError::PrereqFailed), "{e:?}");
}

#[test]
#[ignore]
fn wrong_key_errors_cleanly() {
    let c = client();
    reset_zone(&c);
    let good = key_text();
    // Same key name, different secret; and an unknown key name.
    let wrong_secret = "key \"dnsfs-test\" { algorithm hmac-sha256; secret \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"; };";
    let unknown_name = good.replace("\"dnsfs-test\"", "\"nobody\"");
    for (text, want) in [(wrong_secret, "BADSIG"), (unknown_name.as_str(), "BADKEY")] {
        let bad = DnsClient::new(SERVER, ZONE, parse_key_file(text).unwrap()).unwrap();
        for e in [
            bad.update(&ops(vec![add("x", txt(&["y"]), 0)]))
                .unwrap_err(),
            bad.axfr().unwrap_err(),
            bad.get_txt("x").unwrap_err(),
        ] {
            assert!(
                matches!(
                    e,
                    DnsError::Rcode(ResponseCode::NotAuth) | DnsError::Tsig(_)
                ),
                "{e:?}"
            );
            let msg = e.to_string();
            assert!(msg.contains(want) || msg.contains("NOTAUTH"), "{msg}");
            assert!(!msg.contains("AAAAAAAA") && !msg.contains("R6P+"), "{msg}");
            assert!(!msg.contains('\n'), "{msg}");
        }
    }
    assert!(c.axfr().unwrap().is_empty());
}

#[test]
#[ignore]
fn large_object_64k_roundtrip() {
    let c = client();
    reset_zone(&c);
    // 65000 stored bytes of varied ASCII (like base64 chunk text).
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let data: Vec<u8> = (0..65000u32)
        .map(|i| alphabet[(i.wrapping_mul(2654435761) >> 7) as usize % 64])
        .collect();
    let name = "0123456789abcdef0123456789abcdef.d";
    c.update(&ops(vec![add(name, split_txt(&data), 86400)]))
        .unwrap();

    let z = c.axfr().unwrap();
    assert_eq!(join_txt(&z[name]), data);
    assert_eq!(join_txt(&c.get_txt(name).unwrap().unwrap()), data);

    // Two of them in one zone transfer (forces a multi-message AXFR).
    c.update(&ops(vec![add(
        "fedcba9876543210fedcba9876543210.d",
        split_txt(&data),
        86400,
    )]))
    .unwrap();
    let z = c.axfr().unwrap();
    assert_eq!(z.len(), 2);
    assert!(z.values().all(|v| join_txt(v) == data));
}
