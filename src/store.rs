//! Content-addressed object encoding for the DNS backend (pure, no I/O).
//!
//! Data chunks are stored as base64 text, inode objects as compact JSON.
//! A blob's hash is taken over its stored bytes.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

pub type Hash = String;
pub const CHUNK_SIZE: usize = 8192;
/// Largest stored object. With the `_lock` prerequisite, a long zone name and
/// the TSIG record, one upload still fits in a 65535-byte DNS message.
pub const MAX_OBJECT_BYTES: usize = 64000;
const OBJECT_VERSION: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub enum Kind {
    Data,
    Node,
}

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub struct BlobId {
    pub kind: Kind,
    pub hash: Hash,
}

/// A stored object: `bytes` is the stored (ASCII) representation.
#[derive(Clone, Debug, PartialEq)]
pub struct Blob {
    pub id: BlobId,
    pub bytes: Vec<u8>,
}

/// Blobs available for loading a tree, keyed by id; values are stored bytes.
#[derive(Clone, Debug, Default)]
pub struct BlobStore {
    pub blobs: HashMap<BlobId, Vec<u8>>,
}

impl BlobStore {
    /// The blob for `id`, or `StoreError::Missing`.
    pub fn get(&self, id: &BlobId) -> Result<Blob, StoreError> {
        self.blobs
            .get(id)
            .map(|b| Blob {
                id: id.clone(),
                bytes: b.clone(),
            })
            .ok_or_else(|| StoreError::Missing(id.clone()))
    }
}

/// Result of serialising a tree: its root dir hash, every blob it references,
/// and those blobs (with bytes) that were not in the caller's `known` set.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub root: Hash,
    pub reachable: HashSet<BlobId>,
    pub new_blobs: Vec<Blob>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Meta {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub atime: (i64, u32),
    pub mtime: (i64, u32),
    pub ctime: (i64, u32),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Object {
    File {
        v: u8,
        #[serde(flatten)]
        meta: Meta,
        size: u64,
        chunks: Vec<Hash>,
    },
    Dir {
        v: u8,
        #[serde(flatten)]
        meta: Meta,
        entries: BTreeMap<String, Hash>,
    },
    Symlink {
        v: u8,
        #[serde(flatten)]
        meta: Meta,
        target: String,
    },
}

impl Object {
    fn version(&self) -> u8 {
        match self {
            Object::File { v, .. } | Object::Dir { v, .. } | Object::Symlink { v, .. } => *v,
        }
    }
}

#[derive(Debug)]
pub enum StoreError {
    TooLarge(usize),
    Decode(String),
    HashMismatch(BlobId),
    Missing(BlobId),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::TooLarge(n) => {
                write!(f, "object too large: {n} bytes (max {MAX_OBJECT_BYTES})")
            }
            StoreError::Decode(m) => write!(f, "decode error: {m}"),
            StoreError::HashMismatch(id) => write!(f, "hash mismatch for {}", record_name(id)),
            StoreError::Missing(id) => write!(f, "missing object {}", record_name(id)),
        }
    }
}

impl std::error::Error for StoreError {}

/// SHA-256 of `b`, first 16 bytes, lowercase hex (32 chars).
pub fn hash_bytes(b: &[u8]) -> Hash {
    let d = Sha256::digest(b);
    d[..16].iter().map(|x| format!("{x:02x}")).collect()
}

fn make_blob(kind: Kind, bytes: Vec<u8>) -> Blob {
    Blob {
        id: BlobId {
            kind,
            hash: hash_bytes(&bytes),
        },
        bytes,
    }
}

fn verify(b: &Blob) -> Result<(), StoreError> {
    if hash_bytes(&b.bytes) == b.id.hash {
        Ok(())
    } else {
        Err(StoreError::HashMismatch(b.id.clone()))
    }
}

/// Split into `CHUNK_SIZE` pieces, each stored as base64. Empty data gives no chunks.
pub fn chunk_data(data: &[u8]) -> Vec<Blob> {
    data.chunks(CHUNK_SIZE)
        .map(|c| make_blob(Kind::Data, STANDARD.encode(c).into_bytes()))
        .collect()
}

pub fn decode_chunk(b: &Blob) -> Result<Vec<u8>, StoreError> {
    verify(b)?;
    STANDARD
        .decode(&b.bytes)
        .map_err(|e| StoreError::Decode(e.to_string()))
}

pub fn encode_object(o: &Object) -> Result<Blob, StoreError> {
    let b = encode_object_uncapped(o)?;
    if b.bytes.len() > MAX_OBJECT_BYTES {
        return Err(StoreError::TooLarge(b.bytes.len()));
    }
    Ok(b)
}

/// `encode_object` without the size limit. Only for recovery files, which
/// must hold the unsaved tree even if an object cannot be stored in DNS.
pub fn encode_object_uncapped(o: &Object) -> Result<Blob, StoreError> {
    let json = serde_json::to_vec(o).map_err(|e| StoreError::Decode(e.to_string()))?;
    Ok(make_blob(Kind::Node, json))
}

pub fn decode_object(b: &Blob) -> Result<Object, StoreError> {
    verify(b)?;
    let o: Object =
        serde_json::from_slice(&b.bytes).map_err(|e| StoreError::Decode(e.to_string()))?;
    if o.version() != OBJECT_VERSION {
        return Err(StoreError::Decode(format!(
            "unsupported object version {}",
            o.version()
        )));
    }
    Ok(o)
}

/// Split into TXT character-strings of at most 255 bytes.
pub fn split_txt(bytes: &[u8]) -> Vec<Vec<u8>> {
    bytes.chunks(255).map(|c| c.to_vec()).collect()
}

pub fn join_txt(strings: &[Vec<u8>]) -> Vec<u8> {
    strings.concat()
}

/// Record name relative to the zone: `<hash>.d` or `<hash>.n`.
pub fn record_name(id: &BlobId) -> String {
    let suffix = match id.kind {
        Kind::Data => 'd',
        Kind::Node => 'n',
    };
    format!("{}.{}", id.hash, suffix)
}

pub fn parse_record_name(rel: &str) -> Option<BlobId> {
    let rel = rel.to_ascii_lowercase();
    let (hash, suffix) = rel.split_once('.')?;
    let kind = match suffix {
        "d" => Kind::Data,
        "n" => Kind::Node,
        _ => return None,
    };
    if hash.len() != 32 || !hash.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Some(BlobId {
        kind,
        hash: hash.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn meta() -> Meta {
        Meta {
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            atime: (1, 2),
            mtime: (3, 4),
            ctime: (5, 6),
        }
    }

    #[test]
    fn chunk_8193_bytes_gives_two_chunks() {
        let data = vec![7u8; 8193];
        let c = chunk_data(&data);
        assert_eq!(c.len(), 2);
        assert_eq!(decode_chunk(&c[0]).unwrap().len(), 8192);
        assert_eq!(decode_chunk(&c[1]).unwrap().len(), 1);
        assert!(chunk_data(&[]).is_empty());
    }

    #[test]
    fn identical_chunks_share_hash() {
        let c = chunk_data(&vec![1u8; 16384]);
        assert_eq!(c[0].id, c[1].id);
        assert_eq!(c[0].id.kind, Kind::Data);
    }

    #[test]
    fn hash_is_32_lowercase_hex() {
        let h = hash_bytes(b"hello");
        assert_eq!(h.len(), 32);
        assert!(h.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        assert_eq!(h, "2cf24dba5fb0a30e26e83b2ac5b9e29e");
    }

    #[test]
    fn object_roundtrip_each_kind() {
        let mut entries = BTreeMap::new();
        entries.insert("a".to_string(), hash_bytes(b"a"));
        let objs = vec![
            Object::File {
                v: 1,
                meta: meta(),
                size: 9000,
                chunks: vec![hash_bytes(b"x"), hash_bytes(b"y")],
            },
            Object::Dir {
                v: 1,
                meta: meta(),
                entries,
            },
            Object::Symlink {
                v: 1,
                meta: meta(),
                target: "/etc/passwd".into(),
            },
        ];
        for o in objs {
            let b = encode_object(&o).unwrap();
            assert_eq!(b.id.kind, Kind::Node);
            assert_eq!(decode_object(&b).unwrap(), o);
        }
    }

    #[test]
    fn dir_hash_independent_of_insert_order() {
        let mut e1 = BTreeMap::new();
        e1.insert("a".to_string(), hash_bytes(b"1"));
        e1.insert("b".to_string(), hash_bytes(b"2"));
        let mut e2 = BTreeMap::new();
        e2.insert("b".to_string(), hash_bytes(b"2"));
        e2.insert("a".to_string(), hash_bytes(b"1"));
        let a = encode_object(&Object::Dir {
            v: 1,
            meta: meta(),
            entries: e1,
        })
        .unwrap();
        let b = encode_object(&Object::Dir {
            v: 1,
            meta: meta(),
            entries: e2,
        })
        .unwrap();
        assert_eq!(a.id, b.id);
    }

    #[test]
    fn split_txt_respects_255() {
        let data: Vec<u8> = (0..600).map(|i| (i % 251) as u8).collect();
        let parts = split_txt(&data);
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            vec![255, 255, 90]
        );
        assert_eq!(join_txt(&parts), data);
    }

    #[test]
    fn parse_record_name_roundtrip_and_rejects() {
        let id = BlobId {
            kind: Kind::Node,
            hash: hash_bytes(b"q"),
        };
        assert_eq!(record_name(&id), format!("{}.n", id.hash));
        assert_eq!(parse_record_name(&record_name(&id)), Some(id.clone()));
        let up = record_name(&id).to_uppercase();
        assert_eq!(parse_record_name(&up), Some(id.clone()));
        let d = BlobId {
            kind: Kind::Data,
            hash: id.hash.clone(),
        };
        assert_eq!(record_name(&d), format!("{}.d", id.hash));
        assert_eq!(parse_record_name("abc.d"), None);
        assert_eq!(parse_record_name(&format!("{}.x", id.hash)), None);
        assert_eq!(parse_record_name("_root"), None);
        assert_eq!(parse_record_name(&format!("{}g.d", &id.hash[..31])), None);
    }

    #[test]
    fn encode_object_too_large_errors() {
        let mut entries = BTreeMap::new();
        for i in 0..3000 {
            entries.insert(format!("{:040}", i), hash_bytes(b"x"));
        }
        let r = encode_object(&Object::Dir {
            v: 1,
            meta: meta(),
            entries,
        });
        assert!(matches!(r, Err(StoreError::TooLarge(n)) if n > MAX_OBJECT_BYTES));
    }

    #[test]
    fn decode_detects_hash_mismatch() {
        let mut c = chunk_data(b"hello").remove(0);
        c.id.hash = hash_bytes(b"other");
        assert!(matches!(decode_chunk(&c), Err(StoreError::HashMismatch(_))));
        let mut o = encode_object(&Object::Symlink {
            v: 1,
            meta: meta(),
            target: "t".into(),
        })
        .unwrap();
        o.id.hash = hash_bytes(b"other");
        assert!(matches!(
            decode_object(&o),
            Err(StoreError::HashMismatch(_))
        ));
    }

    #[test]
    fn decode_rejects_bad_version() {
        let json = br#"{"kind":"symlink","v":2,"mode":1,"uid":1,"gid":1,"atime":[0,0],"mtime":[0,0],"ctime":[0,0],"target":"t"}"#.to_vec();
        let b = Blob {
            id: BlobId {
                kind: Kind::Node,
                hash: hash_bytes(&json),
            },
            bytes: json,
        };
        assert!(matches!(decode_object(&b), Err(StoreError::Decode(_))));
    }
}
