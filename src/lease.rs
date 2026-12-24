//! Single-writer lease stored in the `_lock` TXT record:
//! `"dnsfs1" "<holder-id>" "<expires-unix-seconds>"` (TTL 0).
//!
//! Every state change is one atomic RFC 2136 update with a prerequisite on the
//! record's current value, so two mounts can never both believe they won.
//! Nothing here retries: an `Io` error surfaces as `LeaseError::Dns` and the
//! caller's renewal loop decides what to do (the outcome of the request is
//! unknown in that case).

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::dns::{DnsClient, DnsError, Op, Prereq, Txt, Update};

const LOCK: &str = "_lock";
const MAGIC: &str = "dnsfs1";
const LOCK_TTL: u32 = 0;

#[derive(Clone, PartialEq, Debug)]
pub struct LockValue {
    pub holder: String,
    /// Unix seconds; the lease is expired once `now >= expires`.
    pub expires: u64,
}

impl LockValue {
    pub fn to_txt(&self) -> Txt {
        vec![MAGIC.as_bytes().to_vec(), self.holder.as_bytes().to_vec(), self.expires.to_string().into_bytes()]
    }

    pub fn parse(t: &Txt) -> Option<Self> {
        if t.len() != 3 {
            return None;
        }
        let s = |i: usize| std::str::from_utf8(&t[i]).ok();
        if s(0)? != MAGIC || s(1)?.is_empty() {
            return None;
        }
        Some(LockValue { holder: s(1)?.to_string(), expires: s(2)?.parse().ok()? })
    }

    /// Seconds by which a lease just renewed for `ttl` ends later than
    /// `now + ttl`, if that is more than another `ttl`. (Less is normal:
    /// several renewals within a second each add one.)
    pub fn ends_late_by(&self, ttl: Duration) -> Option<u64> {
        late_by(self.expires, unix_now(), ttl)
    }
}

fn late_by(expires: u64, now: u64, ttl: Duration) -> Option<u64> {
    let secs = expires.saturating_sub(expiry(now, ttl));
    (secs > ttl.as_secs()).then_some(secs)
}

#[derive(Debug, PartialEq)]
pub enum Decision {
    Create,
    /// Replace the observed raw value (expired, unparseable, or forced).
    Takeover(Txt),
    Refuse { holder: String, until: u64 },
}

pub fn decide(current: Option<&Txt>, now: u64, force: bool) -> Decision {
    let Some(raw) = current else { return Decision::Create };
    match LockValue::parse(raw) {
        Some(v) if v.expires > now && !force => Decision::Refuse { holder: v.holder, until: v.expires },
        _ => Decision::Takeover(raw.clone()),
    }
}

#[derive(Debug)]
pub enum LeaseError {
    Held { holder: String, until: u64 },
    /// Someone changed `_lock` between our read and our update.
    Raced,
    /// We no longer hold the lease.
    Lost,
    Dns(DnsError),
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeaseError::Held { holder, until } => {
                write!(f, "zone is mounted for writing by {holder} until unix time {until}")
            }
            LeaseError::Raced => f.write_str("another mount took the write lease first"),
            LeaseError::Lost => f.write_str("the write lease was lost"),
            LeaseError::Dns(e) => write!(f, "lease update failed: {e}"),
        }
    }
}

impl std::error::Error for LeaseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LeaseError::Dns(e) => Some(e),
            _ => None,
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `now + ttl` in unix seconds, rounded up.
fn expiry(now: u64, ttl: Duration) -> u64 {
    now + ttl.as_secs() + u64::from(ttl.subsec_nanos() > 0)
}

/// Longest host name part of a holder id (keeps `_lock` prerequisites small).
pub const MAX_HOST_BYTES: usize = 64;

/// The host name as used in holder ids: `[A-Za-z0-9.-]` (others become '-'),
/// at most `MAX_HOST_BYTES` long.
pub fn sanitize_host(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '-' })
        .take(MAX_HOST_BYTES)
        .collect()
}

pub fn new_holder_id() -> String {
    let host = sanitize_host(&gethostname::gethostname().to_string_lossy());
    format!("{host}:{}:{:016x}", std::process::id(), rand::random::<u64>())
}

/// Prerequisite for commits: `_lock` is exactly our value.
pub fn held_prereq(held: &LockValue) -> Prereq {
    Prereq::TxtEquals { name: LOCK.into(), value: held.to_txt() }
}

fn replace(c: &DnsClient, prereq: Prereq, new: &LockValue) -> Result<(), DnsError> {
    c.update(&Update {
        prereqs: vec![prereq],
        ops: vec![
            Op::DeleteRrset { name: LOCK.into() },
            Op::AddTxt { name: LOCK.into(), value: new.to_txt(), ttl: LOCK_TTL },
        ],
    })
}

/// Take the lease. `current` is the `_lock` value the caller read;
/// it is not re-read here, the prerequisite guards against it having changed.
pub fn acquire(c: &DnsClient, current: Option<&Txt>, ttl: Duration, force: bool) -> Result<LockValue, LeaseError> {
    let now = unix_now();
    let prereq = match decide(current, now, force) {
        Decision::Refuse { holder, until } => return Err(LeaseError::Held { holder, until }),
        Decision::Create => Prereq::Absent { name: LOCK.into() },
        Decision::Takeover(observed) => Prereq::TxtEquals { name: LOCK.into(), value: observed },
    };
    let new = LockValue { holder: new_holder_id(), expires: expiry(now, ttl) };
    match replace(c, prereq, &new) {
        Ok(()) => Ok(new),
        Err(DnsError::PrereqFailed) => Err(LeaseError::Raced),
        Err(e) => Err(LeaseError::Dns(e)),
    }
}

/// Extend our lease; returns the new value (same holder, new expiry). The
/// expiry always grows, so every renewal writes a value `_lock` never held
/// before: updates still pending with an older value can no longer apply.
pub fn renew(c: &DnsClient, held: &LockValue, ttl: Duration) -> Result<LockValue, LeaseError> {
    let new = LockValue { holder: held.holder.clone(), expires: expiry(unix_now(), ttl).max(held.expires + 1) };
    match replace(c, held_prereq(held), &new) {
        Ok(()) => Ok(new),
        Err(DnsError::PrereqFailed) => Err(LeaseError::Lost),
        Err(e) => Err(LeaseError::Dns(e)),
    }
}

/// Give the lease up. `Lost` means it was already not ours.
pub fn release(c: &DnsClient, held: &LockValue) -> Result<(), LeaseError> {
    let u = Update { prereqs: vec![held_prereq(held)], ops: vec![Op::DeleteRrset { name: LOCK.into() }] };
    match c.update(&u) {
        Ok(()) => Ok(()),
        Err(DnsError::PrereqFailed) => Err(LeaseError::Lost),
        Err(e) => Err(LeaseError::Dns(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lv(h: &str, e: u64) -> Txt {
        LockValue { holder: h.into(), expires: e }.to_txt()
    }

    #[test]
    fn absent_creates() {
        assert!(matches!(decide(None, 100, false), Decision::Create));
    }

    #[test]
    fn expired_takes_over() {
        let t = lv("a:1:x", 100);
        assert!(matches!(decide(Some(&t), 100, false), Decision::Takeover(ref o) if *o == t));
        assert!(matches!(decide(Some(&t), 200, false), Decision::Takeover(_)));
    }

    #[test]
    fn late_expiry_is_noticed() {
        let ttl = Duration::from_secs(60);
        assert_eq!(late_by(1_060, 1_000, ttl), None);
        assert_eq!(late_by(1_120, 1_000, ttl), None);
        assert_eq!(late_by(1_121, 1_000, ttl), Some(61));
        assert_eq!(late_by(900, 1_000, ttl), None);
    }

    #[test]
    fn live_refuses() {
        let t = lv("a:1:x", 101);
        match decide(Some(&t), 100, false) {
            Decision::Refuse { holder, until } => {
                assert_eq!(holder, "a:1:x");
                assert_eq!(until, 101);
            }
            _ => panic!("expected Refuse"),
        }
    }

    #[test]
    fn live_force_takes_over() {
        let t = lv("a:1:x", 101);
        assert!(matches!(decide(Some(&t), 100, true), Decision::Takeover(ref o) if *o == t));
    }

    #[test]
    fn garbage_takes_over() {
        let t: Txt = vec![b"nonsense".to_vec()];
        assert!(matches!(decide(Some(&t), 100, false), Decision::Takeover(_)));
    }

    #[test]
    fn txt_roundtrip() {
        let v = LockValue { holder: "h:1:00ff".into(), expires: 1234 };
        assert_eq!(LockValue::parse(&v.to_txt()), Some(v));
    }

    #[test]
    fn parse_rejects_bad() {
        let s = |p: &[&str]| -> Txt { p.iter().map(|x| x.as_bytes().to_vec()).collect() };
        assert!(LockValue::parse(&s(&["dnsfs2", "h", "1"])).is_none());
        assert!(LockValue::parse(&s(&["dnsfs1", "", "1"])).is_none());
        assert!(LockValue::parse(&s(&["dnsfs1", "h", "x"])).is_none());
        assert!(LockValue::parse(&s(&["dnsfs1", "h"])).is_none());
        assert!(LockValue::parse(&s(&["dnsfs1", "h", "1", "2"])).is_none());
        assert!(LockValue::parse(&vec![vec![0xff], b"h".to_vec(), b"1".to_vec()]).is_none());
    }

    #[test]
    fn holder_id_shape() {
        let id = new_holder_id();
        let parts: Vec<&str> = id.rsplitn(3, ':').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].len(), 16);
        assert!(parts[0].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(parts[1], std::process::id().to_string());
        assert!(!parts[2].is_empty());
        assert_ne!(id, new_holder_id());
    }

    #[test]
    fn host_part_is_capped() {
        assert_eq!(sanitize_host("a b/c"), "a-b-c");
        assert_eq!(sanitize_host(&"h".repeat(300)), "h".repeat(MAX_HOST_BYTES));
    }

    #[test]
    fn expiry_rounds_up() {
        assert_eq!(expiry(10, Duration::from_millis(1500)), 12);
        assert_eq!(expiry(10, Duration::from_secs(2)), 12);
    }
}
