//! Integration tests for `dnsfs_rs::lease` against the BIND test server.
//!
//!     cargo test --test lease -- --ignored --test-threads=1

mod common;

use std::time::Duration;

use common::{client, reset_zone};
use dnsfs_rs::lease::{acquire, release, renew, LeaseError, LockValue};

#[test]
#[ignore]
fn second_acquire_refused() {
    let c = client();
    reset_zone(&c);
    let a = acquire(&c, None, Duration::from_secs(60), false).expect("first acquire");
    let cur = c.get_txt("_lock").unwrap();
    assert_eq!(cur.as_ref().and_then(LockValue::parse), Some(a.clone()));
    match acquire(&c, cur.as_ref(), Duration::from_secs(60), false) {
        Err(LeaseError::Held { holder, until }) => {
            assert_eq!(holder, a.holder);
            assert_eq!(until, a.expires);
        }
        other => panic!("expected Held, got {other:?}"),
    }
    // A stale view (nothing there) loses the race instead.
    assert!(matches!(
        acquire(&c, None, Duration::from_secs(60), false),
        Err(LeaseError::Raced)
    ));
}

#[test]
#[ignore]
fn takeover_after_expiry() {
    let c = client();
    reset_zone(&c);
    let a = acquire(&c, None, Duration::from_secs(2), false).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let cur = c.get_txt("_lock").unwrap();
    let b = acquire(&c, cur.as_ref(), Duration::from_secs(60), false).expect("takeover");
    assert_ne!(a.holder, b.holder);
    assert_eq!(
        c.get_txt("_lock")
            .unwrap()
            .as_ref()
            .and_then(LockValue::parse),
        Some(b)
    );
}

#[test]
#[ignore]
fn renew_after_takeover_is_lost() {
    let c = client();
    reset_zone(&c);
    let a = acquire(&c, None, Duration::from_secs(60), false).unwrap();
    let a2 = renew(&c, &a, Duration::from_secs(60)).expect("renew while held");
    assert_eq!(a2.holder, a.holder);
    assert!(a2.expires >= a.expires);
    let cur = c.get_txt("_lock").unwrap();
    let b = acquire(&c, cur.as_ref(), Duration::from_secs(60), true).expect("forced takeover");
    assert!(matches!(
        renew(&c, &a2, Duration::from_secs(60)),
        Err(LeaseError::Lost)
    ));
    assert!(matches!(release(&c, &a2), Err(LeaseError::Lost)));
    assert_eq!(
        c.get_txt("_lock")
            .unwrap()
            .as_ref()
            .and_then(LockValue::parse),
        Some(b)
    );
}

#[test]
#[ignore]
fn release_removes_lock() {
    let c = client();
    reset_zone(&c);
    let a = acquire(&c, None, Duration::from_secs(60), false).unwrap();
    release(&c, &a).expect("release");
    assert_eq!(c.get_txt("_lock").unwrap(), None);
    assert!(acquire(&c, None, Duration::from_secs(60), false).is_ok());
}
