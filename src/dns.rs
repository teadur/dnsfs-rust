//! Synchronous DNS transport for the DNS backend: TSIG-signed AXFR, TXT
//! queries and RFC 2136 dynamic updates, all over TCP.
//!
//! Names passed in and returned are relative to the zone, lowercase, without
//! a trailing dot; the apex is `"@"`. Each object is one TXT RR made of
//! several character-strings. Every request is TSIG-signed and every
//! response must carry a valid TSIG, except error responses the server sends
//! unsigned (e.g. NOTAUTH/BADKEY), which are reported by their rcode.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::tsig::TsigError;
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, TSigVerifier, TSigner};

pub use hickory_proto::op::ResponseCode;
pub use hickory_proto::rr::rdata::tsig::TsigAlgorithm;

/// Allowed clock difference for TSIG, in seconds.
const TSIG_FUDGE: u16 = 300;
/// Connect, read and write timeout.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Largest DNS message that fits the TCP length prefix.
const MAX_MESSAGE: usize = 65535;
/// Bytes `estimate_wire_size` reserves per update message, besides the zone
/// name, for the header (12), the zone section's type and class (4) and the
/// TSIG RR (key name up to 255, RR header 10, RDATA about 110 with a 64-byte
/// MAC).
const MESSAGE_OVERHEAD: usize = 512;

/// A TSIG key. `Debug` never shows the secret.
#[derive(Clone)]
pub struct TsigKey {
    pub name: String,
    pub algorithm: TsigAlgorithm,
    secret: Vec<u8>,
}

impl fmt::Debug for TsigKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsigKey")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, PartialEq)]
enum Token {
    Word(String),
    Quoted(String),
    Punct(char),
}

fn key_err(msg: impl Into<String>) -> DnsError {
    DnsError::KeyFile(msg.into())
}

/// Split a BIND configuration fragment into tokens, dropping `#`, `//` and
/// `/* */` comments.
fn tokenize(text: &str) -> Result<Vec<Token>, DnsError> {
    let mut out = Vec::new();
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            c if c.is_whitespace() => {}
            '#' => {
                it.by_ref().find(|&c| c == '\n');
            }
            '/' if it.peek() == Some(&'/') => {
                it.by_ref().find(|&c| c == '\n');
            }
            '/' if it.peek() == Some(&'*') => {
                it.next();
                let mut prev = ' ';
                loop {
                    match it.next() {
                        Some('/') if prev == '*' => break,
                        Some(c) => prev = c,
                        None => return Err(key_err("unterminated comment")),
                    }
                }
            }
            '{' | '}' | ';' => out.push(Token::Punct(c)),
            '"' => {
                let mut s = String::new();
                loop {
                    match it.next() {
                        Some('"') => break,
                        Some(c) => s.push(c),
                        None => return Err(key_err("unterminated string")),
                    }
                }
                out.push(Token::Quoted(s));
            }
            c => {
                let mut s = String::from(c);
                while let Some(&n) = it.peek() {
                    if n.is_whitespace() || matches!(n, '{' | '}' | ';' | '"') {
                        break;
                    }
                    s.push(n);
                    it.next();
                }
                out.push(Token::Word(s));
            }
        }
    }
    Ok(out)
}

/// Parse a BIND key file (`tsig-keygen` output):
/// `key "name" { algorithm hmac-sha256; secret "base64"; };`
pub fn parse_key_file(text: &str) -> Result<TsigKey, DnsError> {
    let toks = tokenize(text)?;
    let mut it = toks.into_iter();
    let mut value = |what: &str| match it.next() {
        Some(Token::Word(s) | Token::Quoted(s)) => Ok(s),
        _ => Err(key_err(format!("expected {what}"))),
    };
    if value("`key`")? != "key" {
        return Err(key_err("expected `key`"));
    }
    let name = value("key name")?;
    drop(value);
    if it.next() != Some(Token::Punct('{')) {
        return Err(key_err("expected `{` after key name"));
    }
    let (mut algorithm, mut secret) = (None, None);
    loop {
        let kw = match it.next() {
            Some(Token::Punct('}')) => break,
            Some(Token::Word(w)) => w.to_ascii_lowercase(),
            _ => return Err(key_err("expected `algorithm`, `secret` or `}`")),
        };
        let v = match it.next() {
            Some(Token::Word(s) | Token::Quoted(s)) => s,
            _ => return Err(key_err(format!("expected a value after `{kw}`"))),
        };
        if it.next() != Some(Token::Punct(';')) {
            return Err(key_err(format!("expected `;` after `{kw}`")));
        }
        match kw.as_str() {
            "algorithm" => algorithm = Some(v),
            "secret" => secret = Some(v),
            _ => return Err(key_err(format!("unknown statement `{kw}`"))),
        }
    }
    match it.next() {
        None | Some(Token::Punct(';')) => {}
        _ => return Err(key_err("unexpected text after the key")),
    }
    if it.next().is_some() {
        return Err(key_err("expected exactly one key"));
    }

    Name::from_ascii(&name).map_err(|_| key_err(format!("invalid key name {name:?}")))?;
    let alg_text = algorithm
        .ok_or_else(|| key_err("missing `algorithm`"))?
        .to_ascii_lowercase();
    let algorithm = Name::from_ascii(&alg_text)
        .map(TsigAlgorithm::from_name)
        .map_err(|_| key_err(format!("invalid algorithm {alg_text:?}")))?;
    if !algorithm.supported() {
        return Err(key_err(format!("unsupported algorithm {alg_text}")));
    }
    // Never echo the secret in errors.
    let secret = STANDARD
        .decode(secret.ok_or_else(|| key_err("missing `secret`"))?)
        .map_err(|_| key_err("secret is not valid base64"))?;
    if secret.is_empty() {
        return Err(key_err("secret is empty"));
    }
    Ok(TsigKey {
        name,
        algorithm,
        secret,
    })
}

/// TXT RDATA: a list of character-strings (each at most 255 bytes).
pub type Txt = Vec<Vec<u8>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prereq {
    /// RFC 2136 2.4.2: the TXT RRset at `name` is exactly `value`.
    TxtEquals { name: String, value: Txt },
    /// RFC 2136 2.4.3: no TXT RRset exists at `name`.
    Absent { name: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    AddTxt {
        name: String,
        value: Txt,
        ttl: u32,
    },
    /// Delete the TXT RRset at `name`.
    DeleteRrset {
        name: String,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Update {
    pub prereqs: Vec<Prereq>,
    pub ops: Vec<Op>,
}

#[derive(Debug)]
pub enum DnsError {
    /// An update prerequisite did not hold (YXRRSET/NXRRSET/YXDOMAIN/NXDOMAIN).
    PrereqFailed,
    /// The server answered with this error rcode.
    Rcode(ResponseCode),
    /// TSIG failure: the response did not verify, or the server rejected our
    /// signature (the message then names the TSIG error and rcode).
    Tsig(String),
    Io(std::io::Error),
    KeyFile(String),
    Proto(String),
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsError::PrereqFailed => {
                f.write_str("DNS update prerequisite failed (zone changed concurrently)")
            }
            DnsError::Rcode(rc) => {
                write!(f, "DNS server refused the request ({})", rcode_name(*rc))
            }
            DnsError::Tsig(s) => write!(f, "TSIG verification failed: {s}"),
            DnsError::Io(e) => write!(f, "DNS I/O error: {e}"),
            DnsError::KeyFile(s) => write!(f, "invalid TSIG key file: {s}"),
            DnsError::Proto(s) => write!(f, "DNS protocol error: {s}"),
        }
    }
}

impl std::error::Error for DnsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DnsError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for DnsError {
    fn from(e: std::io::Error) -> Self {
        DnsError::Io(e)
    }
}

fn proto(e: impl fmt::Display) -> DnsError {
    DnsError::Proto(e.to_string())
}

/// The mnemonic of an rcode (`NOTAUTH`, ...).
fn rcode_name(rc: ResponseCode) -> String {
    use ResponseCode::*;
    let s = match rc {
        NoError => "NOERROR",
        FormErr => "FORMERR",
        ServFail => "SERVFAIL",
        NXDomain => "NXDOMAIN",
        NotImp => "NOTIMP",
        Refused => "REFUSED",
        YXDomain => "YXDOMAIN",
        YXRRSet => "YXRRSET",
        NXRRSet => "NXRRSET",
        NotAuth => "NOTAUTH",
        NotZone => "NOTZONE",
        other => return format!("rcode {}", u16::from(other)),
    };
    s.to_string()
}

fn tsig_error_name(e: TsigError) -> String {
    match e {
        TsigError::BadSig => "BADSIG".into(),
        TsigError::BadKey => "BADKEY".into(),
        TsigError::BadTime => "BADTIME".into(),
        TsigError::BadTrunc => "BADTRUNC".into(),
        TsigError::Unknown(n) => format!("TSIG error {n}"),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A TSIG-authenticated connection target for one zone.
pub struct DnsClient {
    server: SocketAddr,
    zone: Name,
    signer: TSigner,
}

impl fmt::Debug for DnsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsClient")
            .field("server", &self.server)
            .field("zone", &self.zone.to_ascii())
            .field("key", &self.signer.signer_name().to_ascii())
            .finish()
    }
}

/// Resolve `host[:port]` (port defaults to 53; IPv6 literals bare or in brackets).
fn resolve_server(server: &str) -> Result<SocketAddr, DnsError> {
    if let Ok(sa) = server.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = server
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        return Ok(SocketAddr::new(ip, 53));
    }
    let with_port = if server.contains(':') {
        server.to_string()
    } else {
        format!("{server}:53")
    };
    with_port
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| proto(format!("{server}: no addresses")))
}

impl DnsClient {
    /// `server` is `host[:port]` (default port 53); `zone` with or without trailing dot.
    pub fn new(server: &str, zone: &str, key: TsigKey) -> Result<Self, DnsError> {
        let server = resolve_server(server)?;
        let mut zone = Name::from_ascii(zone)
            .map_err(|e| proto(format!("invalid zone {zone:?}: {e}")))?
            .to_lowercase();
        zone.set_fqdn(true);
        let key_name = Name::from_ascii(&key.name)
            .map_err(|_| key_err(format!("invalid key name {:?}", key.name)))?;
        let signer = TSigner::new(key.secret, key.algorithm, key_name, TSIG_FUDGE)
            .map_err(|e| key_err(e.to_string()))?;
        Ok(DnsClient {
            server,
            zone,
            signer,
        })
    }

    /// Transfer the zone; returns every TXT RRset by relative lowercase name.
    /// Non-TXT records (SOA, NS, ...) are skipped.
    pub fn axfr(&self) -> Result<BTreeMap<String, Txt>, DnsError> {
        let mut msg = Message::new(rand::random(), MessageType::Query, OpCode::Query);
        msg.add_query(self.query(self.zone.clone(), RecordType::AXFR));
        let (mut stream, id, mut verifier) = self.send(msg)?;

        let mut out = BTreeMap::new();
        let mut soas = 0;
        let mut first = true;
        while soas < 2 {
            // The verifier chains each message to the previous MAC (RFC 8945
            // 5.3.1). It cannot fold unsigned intermediate messages into the
            // digest, so every message must be signed; BIND signs them all.
            let (resp, _) = self.receive(&mut stream, id, &mut verifier)?;
            let rc = resp.metadata.response_code;
            if rc != ResponseCode::NoError {
                return Err(DnsError::Rcode(rc));
            }
            if resp.answers.is_empty() {
                return Err(proto("empty AXFR message"));
            }
            for r in &resp.answers {
                if soas == 2 {
                    return Err(proto("AXFR has records after the closing SOA"));
                }
                if first && r.record_type() != RecordType::SOA {
                    return Err(proto("AXFR does not start with SOA"));
                }
                first = false;
                match &r.data {
                    RData::SOA(_) => soas += 1,
                    RData::TXT(t) => {
                        if let Some(rel) = self.rel_name(&r.name) {
                            insert_txt(&mut out, rel, txt_value(t));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(out)
    }

    /// Apply an RFC 2136 update atomically.
    ///
    /// An `Io` error (e.g. a read timeout) after the request was sent means
    /// the outcome is unknown: the server may or may not have applied the
    /// update. Callers must re-read the zone state before deciding what to do.
    pub fn update(&self, u: &Update) -> Result<(), DnsError> {
        let msg = self.update_message(u)?;
        let (mut stream, id, mut verifier) = self.send(msg)?;
        let (resp, _) = self.receive(&mut stream, id, &mut verifier)?;
        match resp.metadata.response_code {
            ResponseCode::NoError => Ok(()),
            ResponseCode::YXRRSet
            | ResponseCode::NXRRSet
            | ResponseCode::YXDomain
            | ResponseCode::NXDomain => Err(DnsError::PrereqFailed),
            rc => Err(DnsError::Rcode(rc)),
        }
    }

    /// Signed TCP query for the TXT RRset at `name`; `None` if there is none.
    pub fn get_txt(&self, name: &str) -> Result<Option<Txt>, DnsError> {
        let abs = self.abs_name(name)?;
        let mut msg = Message::new(rand::random(), MessageType::Query, OpCode::Query);
        msg.add_query(self.query(abs.clone(), RecordType::TXT));
        let (mut stream, id, mut verifier) = self.send(msg)?;
        let (resp, verified) = self.receive(&mut stream, id, &mut verifier)?;
        match resp.metadata.response_code {
            // `receive` only lets NOERROR through verified.
            ResponseCode::NoError => {}
            // "Absent" is a successful answer: it must be authenticated too.
            ResponseCode::NXDomain if !verified => {
                return Err(DnsError::Tsig("response is not signed (NXDOMAIN)".into()))
            }
            ResponseCode::NXDomain => return Ok(None),
            rc => return Err(DnsError::Rcode(rc)),
        }
        // Like `axfr`, pick the smallest value if there are several TXT RRs.
        Ok(resp
            .answers
            .iter()
            .filter(|r| r.name.to_lowercase() == abs)
            .filter_map(|r| match &r.data {
                RData::TXT(t) => Some(txt_value(t)),
                _ => None,
            })
            .min())
    }

    fn query(&self, name: Name, rtype: RecordType) -> Query {
        let mut q = Query::new();
        q.set_name(name)
            .set_query_type(rtype)
            .set_query_class(DNSClass::IN);
        q
    }

    fn update_message(&self, u: &Update) -> Result<Message, DnsError> {
        let mut msg = Message::new(rand::random(), MessageType::Query, OpCode::Update);
        // Zone section.
        msg.add_query(self.query(self.zone.clone(), RecordType::SOA));
        // Prerequisite section.
        for p in &u.prereqs {
            let r = match p {
                // RRset exists (value dependent): the RRset itself, class IN, TTL 0.
                Prereq::TxtEquals { name, value } => {
                    Record::from_rdata(self.abs_name(name)?, 0, RData::TXT(txt_rdata(value)?))
                }
                // RRset does not exist: class NONE, TTL 0, empty rdata.
                Prereq::Absent { name } => {
                    let mut r = Record::update0(self.abs_name(name)?, 0, RecordType::TXT);
                    r.dns_class = DNSClass::NONE;
                    r
                }
            };
            msg.add_answer(r);
        }
        // Update section.
        for op in &u.ops {
            let r = match op {
                Op::AddTxt { name, value, ttl } => {
                    Record::from_rdata(self.abs_name(name)?, *ttl, RData::TXT(txt_rdata(value)?))
                }
                // Delete an RRset: class ANY, TTL 0, empty rdata.
                Op::DeleteRrset { name } => {
                    let mut r = Record::update0(self.abs_name(name)?, 0, RecordType::TXT);
                    r.dns_class = DNSClass::ANY;
                    r
                }
            };
            msg.add_authority(r);
        }
        Ok(msg)
    }

    /// Encoded, signed update message (for size checks in tests).
    #[cfg(test)]
    fn signed_update_bytes(&self, u: &Update) -> Result<Vec<u8>, DnsError> {
        self.sign_and_encode(self.update_message(u)?)
            .map(|(bytes, _)| bytes)
    }

    /// Sign and encode `msg`. hickory's encoder does not fail on a message
    /// over 65535 bytes: it drops the records that do not fit and sets the
    /// TC bit. Such a message must never be sent (an update would silently
    /// lose ops), so a set TC bit is an error.
    fn sign_and_encode(&self, mut msg: Message) -> Result<(Vec<u8>, TSigVerifier), DnsError> {
        msg.metadata.recursion_desired = false;
        let verifier = msg
            .finalize(&self.signer, unix_now())
            .map_err(proto)?
            .ok_or_else(|| proto("TSIG signer returned no verifier"))?;
        let bytes = msg.to_vec().map_err(proto)?;
        let truncated = bytes.get(2).is_some_and(|b| b & 0x02 != 0);
        if truncated || bytes.len() > MAX_MESSAGE {
            return Err(proto(format!(
                "message too large (over {MAX_MESSAGE} bytes)"
            )));
        }
        Ok((bytes, verifier))
    }

    /// Sign `msg` and send it over a new TCP connection.
    fn send(&self, msg: Message) -> Result<(TcpStream, u16, TSigVerifier), DnsError> {
        let id = msg.metadata.id;
        let (bytes, verifier) = self.sign_and_encode(msg)?;
        let mut stream = TcpStream::connect_timeout(&self.server, TIMEOUT)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let _ = stream.set_nodelay(true);
        let mut framed = Vec::with_capacity(bytes.len() + 2);
        framed.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        framed.extend_from_slice(&bytes);
        stream.write_all(&framed)?;
        Ok((stream, id, verifier))
    }

    /// Read one response and authenticate it. Returns the message whatever
    /// its rcode, and whether its TSIG was verified. A NOERROR response is
    /// always verified; an error response may come back unsigned (the caller
    /// interprets the rcode and must not treat it as a successful answer).
    fn receive(
        &self,
        stream: &mut TcpStream,
        id: u16,
        verifier: &mut TSigVerifier,
    ) -> Result<(Message, bool), DnsError> {
        let mut len = [0u8; 2];
        stream.read_exact(&mut len)?;
        let mut bytes = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut bytes)?;

        let msg = Message::from_vec(&bytes).map_err(proto)?;
        if msg.metadata.id != id || msg.metadata.message_type != MessageType::Response {
            return Err(proto("response does not match the request ID"));
        }
        let rc = msg.metadata.response_code;
        let verified = match msg.signature() {
            // The server rejected our signature; such responses are unsigned
            // (BADSIG/BADKEY) or cannot be trusted further anyway.
            Some(sig) if sig.data.error.is_some() => {
                let err = sig.data.error.map(tsig_error_name).unwrap_or_default();
                return Err(DnsError::Tsig(format!(
                    "{err} (server returned {})",
                    rcode_name(rc)
                )));
            }
            Some(_) => {
                verifier
                    .verify(&bytes)
                    .map_err(|e| DnsError::Tsig(e.to_string()))?;
                true
            }
            // An unsigned error response (e.g. NOTAUTH): report the rcode.
            None if rc != ResponseCode::NoError => false,
            None => return Err(DnsError::Tsig("response is not signed".into())),
        };
        Ok((msg, verified))
    }

    /// Absolute name for a relative one (`@` is the apex). Lowercases; rejects
    /// anything but non-empty labels of `[a-z0-9_-]`, at most 63 bytes each.
    fn abs_name(&self, rel: &str) -> Result<Name, DnsError> {
        if rel == "@" {
            return Ok(self.zone.clone());
        }
        let lower = rel.to_ascii_lowercase();
        let valid = !lower.is_empty()
            && lower.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
        if !valid {
            return Err(proto(format!("invalid relative name {rel:?}")));
        }
        Name::from_ascii(&lower)
            .and_then(|n| n.append_domain(&self.zone))
            .map_err(|e| proto(format!("invalid name {rel:?}: {e}")))
    }

    /// Relative lowercase name for an absolute one (`@` for the apex), or
    /// `None` if it is outside the zone.
    fn rel_name(&self, name: &Name) -> Option<String> {
        let name = name.to_lowercase();
        if !self.zone.zone_of(&name) {
            return None;
        }
        // Count labels directly: `num_labels()` leaves out a leading `*`.
        let n = name.iter().count() - self.zone.iter().count();
        if n == 0 {
            return Some("@".into());
        }
        let labels: Vec<String> = name
            .iter()
            .take(n)
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect();
        Some(labels.join("."))
    }
}

/// Record a TXT RR for `name`. Objects are one RR per name; if a name has
/// several, keep the smallest value so the result is deterministic.
fn insert_txt(map: &mut BTreeMap<String, Txt>, name: String, value: Txt) {
    match map.get(&name) {
        Some(old) if *old <= value => {}
        Some(_) => {
            log::warn!("several TXT records at {name:?}; using the smallest");
            map.insert(name, value);
        }
        None => {
            map.insert(name, value);
        }
    }
}

/// TXT RDATA for a value; an empty value is one empty character-string
/// (a TXT RR cannot have zero strings).
fn txt_rdata(v: &Txt) -> Result<TXT, DnsError> {
    let strings: Vec<&[u8]> = if v.is_empty() {
        vec![&[]]
    } else {
        v.iter().map(Vec::as_slice).collect()
    };
    TXT::try_new(strings.into_iter()).map_err(proto)
}

/// Value of a TXT RR; a single empty string reads back as the empty value.
fn txt_value(t: &TXT) -> Txt {
    if t.txt_data.len() == 1 && t.txt_data[0].is_empty() {
        return Txt::new();
    }
    t.txt_data.iter().map(|s| s.to_vec()).collect()
}

/// Wire length of the zone name (`255`, the maximum, if it does not parse).
fn zone_wire_len(zone: &str) -> usize {
    match Name::from_ascii(zone) {
        Ok(n) => n.iter().map(|l| l.len() + 1).sum::<usize>() + 1,
        Err(_) => 255,
    }
}

/// Upper bound on the wire length of an owner name, written in full: hickory
/// compresses only the first 120 names of a message, so no compression is
/// assumed. Relative labels take `rel.len() + 1` bytes, then the zone name.
fn name_wire_len(rel: &str, zone_len: usize) -> usize {
    if rel == "@" {
        zone_len
    } else {
        rel.len() + 1 + zone_len
    }
}

fn txt_wire_len(value: &Txt) -> usize {
    if value.is_empty() {
        1
    } else {
        value.iter().map(|s| 1 + s.len()).sum()
    }
}

/// Upper bound on the wire size of one op: owner name, RR header
/// (type, class, TTL, RDLENGTH = 10) and RDATA.
fn op_wire_size(op: &Op, zone_len: usize) -> usize {
    match op {
        Op::AddTxt { name, value, .. } => name_wire_len(name, zone_len) + 10 + txt_wire_len(value),
        Op::DeleteRrset { name } => name_wire_len(name, zone_len) + 10,
    }
}

fn prereq_wire_size(p: &Prereq, zone_len: usize) -> usize {
    match p {
        Prereq::TxtEquals { name, value } => {
            name_wire_len(name, zone_len) + 10 + txt_wire_len(value)
        }
        Prereq::Absent { name } => name_wire_len(name, zone_len) + 10,
    }
}

/// Upper bound on the wire size of a signed update message for `zone`
/// carrying `prereqs` and `ops`, whatever name compression is applied.
pub fn estimate_wire_size(zone: &str, prereqs: &[Prereq], ops: &[Op]) -> usize {
    let z = zone_wire_len(zone);
    MESSAGE_OVERHEAD
        + z
        + prereqs
            .iter()
            .map(|p| prereq_wire_size(p, z))
            .sum::<usize>()
        + ops.iter().map(|o| op_wire_size(o, z)).sum::<usize>()
}

/// Split `ops` greedily, in order, into batches so that a message for `zone`
/// carrying `prereqs` plus one batch is estimated at most `max_wire` bytes
/// (see `estimate_wire_size`). Pass the prerequisites that will accompany
/// the batches (or `&[]`). An op too large for any batch goes alone.
pub fn pack_ops(ops: Vec<Op>, max_wire: usize, zone: &str, prereqs: &[Prereq]) -> Vec<Vec<Op>> {
    let z = zone_wire_len(zone);
    let empty = estimate_wire_size(zone, prereqs, &[]);
    let mut batches = Vec::new();
    let mut cur = Vec::new();
    let mut size = empty;
    for op in ops {
        let s = op_wire_size(&op, z);
        if !cur.is_empty() && size + s > max_wire {
            batches.push(std::mem::take(&mut cur));
            size = empty;
        }
        size += s;
        cur.push(op);
    }
    if !cur.is_empty() {
        batches.push(cur);
    }
    batches
}

#[cfg(test)]
mod tests {
    use super::*;

    // Output of `tsig-keygen -a hmac-sha256 dnsfs-test`.
    const KEYGEN: &str = "key \"dnsfs-test\" {\n\talgorithm hmac-sha256;\n\tsecret \"R6P+omujFIP3+/8rPV9e/IcINNXiJPp2DCj2bNelLUk=\";\n};\n";
    const SECRET_B64: &str = "R6P+omujFIP3+/8rPV9e/IcINNXiJPp2DCj2bNelLUk=";

    fn client() -> DnsClient {
        DnsClient::new(
            "127.0.0.1:5353",
            "fs.test.",
            parse_key_file(KEYGEN).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn parse_key_file_tsig_keygen_output() {
        let k = parse_key_file(KEYGEN).unwrap();
        assert_eq!(k.name, "dnsfs-test");
        assert_eq!(k.algorithm, TsigAlgorithm::HmacSha256);
        assert_eq!(k.secret.len(), 32);
        assert_eq!(k.secret[..3], [0x47, 0xa3, 0xfe]);

        // Bare words, comments and other whitespace are accepted too.
        let k2 = parse_key_file(
            "# comment\nkey dnsfs-test { // c\n algorithm HMAC-SHA256; /* x */ secret \"R6P+omujFIP3+/8rPV9e/IcINNXiJPp2DCj2bNelLUk=\"; };",
        )
        .unwrap();
        assert_eq!(k2.secret, k.secret);
        assert_eq!(k2.algorithm, TsigAlgorithm::HmacSha256);
    }

    #[test]
    fn parse_key_file_rejects_bad_input() {
        for bad in [
            "",
            "key \"k\" { algorithm hmac-sha256; };",
            "key \"k\" { secret \"AAAA\"; };",
            "key \"k\" { algorithm hmac-md5; secret \"AAAA\"; };",
            "key \"k\" { algorithm hmac-sha256; secret \"not base64!\"; };",
            "key \"k\" { algorithm hmac-sha256; secret \"AAAA\"; ",
            "key \"k\" { algorithm hmac-sha256; secret \"AAAA\"; frob 1; };",
        ] {
            let e = parse_key_file(bad).unwrap_err();
            assert!(matches!(e, DnsError::KeyFile(_)), "{bad:?} -> {e:?}");
        }
        // The secret never appears in the error.
        let e =
            parse_key_file("key k { algorithm hmac-sha256; secret \"sekrit!!\"; };").unwrap_err();
        assert!(!e.to_string().contains("sekrit"), "{e}");
    }

    #[test]
    fn key_debug_hides_secret() {
        let k = parse_key_file(KEYGEN).unwrap();
        let d = format!("{k:?} {:?}", client());
        assert!(d.contains("dnsfs-test"), "{d}");
        assert!(!d.contains(SECRET_B64), "{d}");
        assert!(!d.contains("71, 163"), "{d}"); // raw secret bytes
        assert!(!d.contains("[71"), "{d}");
    }

    fn add(name: &str, len: usize) -> Op {
        Op::AddTxt {
            name: name.to_string(),
            value: crate::store::split_txt(&vec![b'a'; len]),
            ttl: 86400,
        }
    }

    const LONG_ZONE: &str = "a-rather-long-zone-name-for-dnsfs.storage.example.org.";

    fn prereqs() -> Vec<Prereq> {
        vec![
            Prereq::TxtEquals {
                name: "_root".into(),
                value: vec![b"dnsfs1".to_vec(), vec![b'a'; 32], b"12".to_vec()],
            },
            Prereq::TxtEquals {
                name: "_lock".into(),
                value: vec![b"dnsfs1".to_vec(), vec![b'h'; 60], b"1700000000".to_vec()],
            },
        ]
    }

    #[test]
    fn pack_ops_respects_limit() {
        let ops: Vec<Op> = (0..100)
            .map(|i| add(&format!("{:032x}.d", i), 11 * 1024))
            .chain((0..5).map(|i| Op::DeleteRrset {
                name: format!("{:032x}.n", i),
            }))
            .collect();
        let pre = prereqs();
        let batches = pack_ops(ops.clone(), 60_000, "fs.test.", &pre);
        assert!(batches.len() > 1);
        for b in &batches {
            assert!(!b.is_empty());
            let est = estimate_wire_size("fs.test.", &pre, b);
            assert!(est <= 60_000, "{est}");
        }
        // Greedy: no batch could have taken the next batch's first op.
        for w in batches.windows(2) {
            let mut grown = w[0].clone();
            grown.push(w[1][0].clone());
            assert!(estimate_wire_size("fs.test.", &pre, &grown) > 60_000);
        }
        let flat: Vec<Op> = batches.into_iter().flatten().collect();
        assert_eq!(flat, ops);
    }

    #[test]
    fn pack_ops_oversized_op_goes_alone() {
        let ops = vec![add("a", 100), add("big", 65000), add("b", 100)];
        let batches = pack_ops(ops.clone(), 60_000, "fs.test", &[]);
        assert_eq!(
            batches,
            vec![
                vec![ops[0].clone()],
                vec![ops[1].clone()],
                vec![ops[2].clone()]
            ]
        );
        assert!(pack_ops(vec![], 60_000, "fs.test", &[]).is_empty());
    }

    /// Encoded size of each batch, built and signed exactly as `update` does.
    fn encoded_sizes(c: &DnsClient, pre: &[Prereq], batches: &[Vec<Op>]) -> Vec<usize> {
        batches
            .iter()
            .map(|b| {
                c.signed_update_bytes(&Update {
                    prereqs: pre.to_vec(),
                    ops: b.clone(),
                })
                .unwrap()
                .len()
            })
            .collect()
    }

    #[test]
    fn estimate_is_upper_bound_of_encoded_size() {
        let c = client();
        let ops: Vec<Op> = (0..5)
            .map(|i| add(&format!("{:032x}.d", i), 11 * 1024))
            .chain([
                Op::DeleteRrset {
                    name: "_root".into(),
                },
                add("_root", 30),
                add("@", 0),
            ])
            .collect();
        let pre = prereqs();
        let est = estimate_wire_size("fs.test.", &pre, &ops);
        let len = encoded_sizes(&c, &pre, std::slice::from_ref(&ops))[0];
        assert!(len <= est, "{len} > {est}");

        // A maximum-size object fits in one message.
        let big = vec![add(
            "0123456789abcdef0123456789abcdef.d",
            crate::store::MAX_OBJECT_BYTES,
        )];
        let len = encoded_sizes(&c, &[], std::slice::from_ref(&big))[0];
        assert!(len <= 65535 && len <= estimate_wire_size("fs.test.", &[], &big));
    }

    /// The largest object upload the backend can send: a `MAX_OBJECT_BYTES`
    /// object with the `_lock` prerequisite of the longest holder id, in a
    /// long zone, signed. It must fit in one DNS message.
    #[test]
    fn max_object_upload_with_lock_prereq_fits_in_a_message() {
        use crate::backend::upload_op;
        use crate::lease::{held_prereq, sanitize_host, LockValue};
        use crate::store::{hash_bytes, Blob, BlobId, Kind, MAX_OBJECT_BYTES};
        // As long as a zone can be while `<hash>.n` names still fit in 255 bytes.
        let zone = format!("{}.", vec!["z".repeat(63); 3].join("."));
        let c = DnsClient::new("127.0.0.1:5353", &zone, parse_key_file(KEYGEN).unwrap()).unwrap();
        let host = sanitize_host(&"h".repeat(300));
        let holder = format!("{host}:{}:{:016x}", u32::MAX, u64::MAX);
        let lock = held_prereq(&LockValue {
            holder,
            expires: u64::MAX,
        });
        let bytes = vec![b'x'; MAX_OBJECT_BYTES];
        let blob = Blob {
            id: BlobId {
                kind: Kind::Node,
                hash: hash_bytes(&bytes),
            },
            bytes,
        };
        let ops = vec![upload_op(&blob)];
        let len = c
            .signed_update_bytes(&Update {
                prereqs: vec![lock.clone()],
                ops: ops.clone(),
            })
            .unwrap()
            .len();
        assert!(len <= MAX_MESSAGE, "{len} bytes");
        assert!(len <= estimate_wire_size(&zone, &[lock], &ops));
    }

    /// hickory only compresses the first 120 names of a message, so many
    /// small ops must still fit when every name is written in full.
    #[test]
    fn many_small_ops_encode_within_limit() {
        let c =
            DnsClient::new("127.0.0.1:5353", LONG_ZONE, parse_key_file(KEYGEN).unwrap()).unwrap();
        let pre = prereqs();
        let ops: Vec<Op> = (0..1000)
            .flat_map(|i| {
                [
                    Op::DeleteRrset {
                        name: format!("{:032x}.d", i),
                    },
                    Op::AddTxt {
                        name: format!("{:032x}.n", i),
                        value: vec![b"x".to_vec()],
                        ttl: 86400,
                    },
                ]
            })
            .collect();
        let batches = pack_ops(ops.clone(), 60_000, LONG_ZONE, &pre);
        assert!(
            batches.iter().any(|b| b.len() > 200),
            "batches should be well past 120 names"
        );
        for (b, len) in batches.iter().zip(encoded_sizes(&c, &pre, &batches)) {
            assert!(len <= 60_000, "{} ops encode to {len} bytes", b.len());
            assert!(len <= estimate_wire_size(LONG_ZONE, &pre, b));
        }
        assert_eq!(batches.concat(), ops);

        // Same on the short test zone.
        let c = client();
        let batches = pack_ops(ops, 60_000, "fs.test.", &pre);
        for len in encoded_sizes(&c, &pre, &batches) {
            assert!(len <= 60_000, "{len}");
        }
    }

    #[test]
    fn relative_names() {
        let c = client();
        assert_eq!(c.abs_name("_Root").unwrap().to_ascii(), "_root.fs.test.");
        assert_eq!(c.abs_name("ab.d").unwrap().to_ascii(), "ab.d.fs.test.");
        assert_eq!(c.abs_name("@").unwrap().to_ascii(), "fs.test.");
        for bad in [
            "",
            ".",
            "a.",
            ".a",
            "a..b",
            "a b",
            "a\\.b",
            "a/b",
            "é",
            &"x".repeat(64),
        ] {
            assert!(
                matches!(c.abs_name(bad), Err(DnsError::Proto(_))),
                "{bad:?}"
            );
        }
        let n = c.abs_name("x.y").unwrap();
        assert_eq!(c.rel_name(&n).as_deref(), Some("x.y"));
        assert_eq!(c.rel_name(&c.abs_name("@").unwrap()).as_deref(), Some("@"));
        let upper = hickory_proto::rr::Name::from_ascii("Foo.FS.Test.").unwrap();
        assert_eq!(c.rel_name(&upper).as_deref(), Some("foo"));
        let wild = hickory_proto::rr::Name::from_ascii("*.x.fs.test.").unwrap();
        assert_eq!(c.rel_name(&wild).as_deref(), Some("*.x"));
        let outside = hickory_proto::rr::Name::from_ascii("foo.example.").unwrap();
        assert_eq!(c.rel_name(&outside), None);
    }

    #[test]
    fn empty_txt_is_one_empty_string() {
        let rd = txt_rdata(&vec![]).unwrap();
        assert_eq!(rd.txt_data.len(), 1);
        assert!(rd.txt_data[0].is_empty());
        assert_eq!(txt_value(&rd), Txt::new());
        assert!(matches!(
            txt_rdata(&vec![vec![0; 256]]),
            Err(DnsError::Proto(_))
        ));
    }

    #[test]
    fn dns_error_display() {
        assert_eq!(
            DnsError::Rcode(ResponseCode::NotAuth).to_string(),
            "DNS server refused the request (NOTAUTH)"
        );
        assert_eq!(
            DnsError::Tsig("BADKEY".into()).to_string(),
            "TSIG verification failed: BADKEY"
        );
        assert!(DnsError::PrereqFailed.to_string().contains("prerequisite"));
        let e: Box<dyn std::error::Error> = Box::new(DnsError::Io(std::io::Error::other("boom")));
        assert!(e.to_string().contains("boom"));
        assert!(e.source().is_some());
    }

    /// One-shot fake server: answers the request with `respond(request)`.
    fn fake_server(respond: fn(Message) -> Message) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut len = [0u8; 2];
            s.read_exact(&mut len).unwrap();
            let mut buf = vec![0; u16::from_be_bytes(len) as usize];
            s.read_exact(&mut buf).unwrap();
            let out = respond(Message::from_vec(&buf).unwrap()).to_vec().unwrap();
            s.write_all(&(out.len() as u16).to_be_bytes()).unwrap();
            s.write_all(&out).unwrap();
        });
        addr
    }

    fn fake_client(respond: fn(Message) -> Message) -> DnsClient {
        DnsClient::new(
            &fake_server(respond),
            "fs.test",
            parse_key_file(KEYGEN).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn unauthenticated_responses_are_rejected() {
        let u = Update {
            prereqs: vec![],
            ops: vec![Op::DeleteRrset { name: "x".into() }],
        };
        // Unsigned success.
        let c = fake_client(|q| Message::response(q.metadata.id, q.metadata.op_code));
        assert!(matches!(c.update(&u), Err(DnsError::Tsig(m)) if m.contains("not signed")));
        // Signed with another key.
        let c = fake_client(|q| {
            let other = parse_key_file(
                &KEYGEN.replace(SECRET_B64, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            )
            .unwrap();
            let signer = TSigner::new(
                other.secret,
                other.algorithm,
                Name::from_ascii("dnsfs-test").unwrap(),
                300,
            )
            .unwrap();
            let mut r = Message::response(q.metadata.id, q.metadata.op_code);
            r.finalize(&signer, unix_now()).unwrap();
            r
        });
        assert!(matches!(c.update(&u), Err(DnsError::Tsig(_))));
        // Wrong ID.
        let c =
            fake_client(|q| Message::response(q.metadata.id.wrapping_add(1), q.metadata.op_code));
        assert!(matches!(c.update(&u), Err(DnsError::Proto(_))));
        // Unsigned NXDOMAIN must not read as "absent".
        let c = fake_client(|q| {
            Message::error_msg(q.metadata.id, q.metadata.op_code, ResponseCode::NXDomain)
        });
        assert!(matches!(c.get_txt("_root"), Err(DnsError::Tsig(m)) if m.contains("not signed")));
        // Unsigned error: reported by rcode, not as a TSIG failure.
        let c = fake_client(|q| {
            Message::error_msg(q.metadata.id, q.metadata.op_code, ResponseCode::Refused)
        });
        assert!(matches!(
            c.get_txt("x"),
            Err(DnsError::Rcode(ResponseCode::Refused))
        ));
        let c = fake_client(|q| {
            Message::error_msg(q.metadata.id, q.metadata.op_code, ResponseCode::NXRRSet)
        });
        assert!(matches!(c.update(&u), Err(DnsError::PrereqFailed)));
    }

    /// Sign `r` as a response to `q` with the test key.
    fn sign_response(q: &Message, mut r: Message) -> Message {
        use hickory_proto::rr::TSigResponseContext;
        let k = parse_key_file(KEYGEN).unwrap();
        let signer = TSigner::new(
            k.secret,
            k.algorithm,
            Name::from_ascii("dnsfs-test").unwrap(),
            300,
        )
        .unwrap();
        let mac = q.signature().unwrap().data.mac.clone();
        let ctx = TSigResponseContext::new(q.metadata.id, unix_now(), signer, mac, None);
        r.set_signature(ctx.sign(&r.to_vec().unwrap()).unwrap());
        r
    }

    fn axfr_response(q: Message, trailing: bool) -> Message {
        use hickory_proto::rr::rdata::SOA;
        let zone = Name::from_ascii("fs.test.").unwrap();
        let soa = Record::from_rdata(
            zone.clone(),
            60,
            RData::SOA(SOA::new(
                zone.clone(),
                zone.clone(),
                1,
                3600,
                600,
                86400,
                60,
            )),
        );
        let txt = |n: &str| {
            Record::from_rdata(
                Name::from_ascii(n).unwrap(),
                0,
                RData::TXT(txt_rdata(&vec![b"v".to_vec()]).unwrap()),
            )
        };
        let mut r = Message::response(q.metadata.id, q.metadata.op_code);
        r.add_query(q.queries[0].clone());
        r.add_answers([soa.clone(), txt("a.fs.test."), soa]);
        if trailing {
            r.add_answer(txt("b.fs.test."));
        }
        sign_response(&q, r)
    }

    #[test]
    fn axfr_stops_at_closing_soa() {
        let c = fake_client(|q| axfr_response(q, false));
        let z = c.axfr().unwrap();
        assert_eq!(z.keys().collect::<Vec<_>>(), ["a"]);
        let c = fake_client(|q| axfr_response(q, true));
        assert!(matches!(c.axfr(), Err(DnsError::Proto(m)) if m.contains("after the closing SOA")));
    }

    #[test]
    fn server_address_forms() {
        let k = parse_key_file(KEYGEN).unwrap();
        for (s, want) in [
            ("127.0.0.1", "127.0.0.1:53"),
            ("127.0.0.1:5353", "127.0.0.1:5353"),
            ("::1", "[::1]:53"),
            ("[::1]:5353", "[::1]:5353"),
        ] {
            let c = DnsClient::new(s, "fs.test", k.clone()).unwrap();
            assert_eq!(c.server.to_string(), want);
        }
        assert!(DnsClient::new("127.0.0.1", "bad..zone", k).is_err());
    }
}
