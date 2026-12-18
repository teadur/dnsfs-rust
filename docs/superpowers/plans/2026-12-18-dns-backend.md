# DNS Backend Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Persist the DNSFS tree in a DNS zone via TSIG-signed RFC 2136 updates, crash-safe, single-writer by lease, with a local recovery file for failed final saves.

**Architecture:** Content-addressed objects (`<hash>.d` data chunks, `<hash>.n` inode JSON) plus a `_root` commit pointer swapped atomically with prerequisites; `_lock` lease record. In-memory `TreeFilesystem` stays authoritative while mounted; a backend flushes snapshots. Synchronous DNS over TCP built on `hickory-proto` messages.

**Tech Stack:** Rust ≥ 1.88 (stable), `fuser` 0.14 (no default features), `hickory-proto` 0.26 (TSIG), `sha2`, `base64`, `serde`/`serde_json`, `clap` 4, Docker BIND 9.20 for tests.

**Spec:** `docs/superpowers/specs/2026-12-18-dns-backend-design.md`

## Global Constraints

- Hash = SHA-256 of the stored bytes, first 128 bits, lowercase hex (32 chars).
- Record names (relative to zone): `_root`, `_lock`, `<hash>.d`, `<hash>.n`.
- `_root` TXT strings: `"dnsfs1" "<root-dir-hash>" "<generation>"`; `_lock` TXT: `"dnsfs1" "<holder-id>" "<expires-unix-seconds>"`; holder-id `<hostname>:<pid>:<random 64-bit hex>`.
- Chunk size 8 KiB raw, stored as standard base64 (with padding); inode objects compact JSON with `"v":1`; TXT strings ≤ 255 bytes; one object ≤ 65000 stored bytes, else `EFBIG` (file) / `ENOSPC` (dir).
- Update messages packed to ≤ 60,000 wire bytes.
- Every commit carries prerequisites "`_root` equals committed value" (or "`_root` absent" for mkfs) and "`_lock` equals ours".
- Lease default 60 s, renew every lease/3; flush interval default 5 s; final-flush retry window 30 s.
- Recovery dir `$XDG_STATE_HOME/dnsfs/` (fallback `~/.local/state/dnsfs/`), file `<zone-without-trailing-dot>.recovery`, mode 0600, temp+rename; existing file → new one gets `.<unix-ts>` suffix; conflict → rename to `<zone>.recovery.conflict-<unix-ts>`.
- TSIG secret never logged or printed (no `Debug` derive that shows it).
- TTLs: objects 86400, `_root`/`_lock` 0.

## Review Focus

1. Write at an offset past EOF (today `Vec::splice` panics) → gap is zero-filled, file grows. Test in Task 6.
2. File reaching > ~15 MB or a directory whose object exceeds 65000 bytes → `EFBIG`/`ENOSPC` at flush/write, never a panic, mount keeps working. Test in Tasks 1 and 6.
3. Wrong TSIG key, zone not served, AXFR refused → mount fails with a one-line error naming the cause (REFUSED/NOTAUTH/BADKEY/BADTIME), exit code non-zero, no panic. Test in Task 3.
4. File names with dots, uppercase, spaces, UTF-8 (names live in JSON, not DNS labels) round-trip exactly. Test in Task 2.
5. Truncate via `setattr(size)` to shorter and longer, and empty files → correct content after remount. Test in Task 6.

---

### Task 0: Toolchain, dependencies, module split

**Files:**
- Modify: `Cargo.toml`, `src/main.rs`
- Create: `src/fs.rs` (moved code), `tests/bind/named.conf`, `tests/bind/fs.test.zone`, `tests/bind/dnsfs-test.key`, `scripts/test-dns.sh`

- [ ] **Step 1:** `rustup update stable`; expect `rustc --version` ≥ 1.88.
- [ ] **Step 2:** `Cargo.toml`: remove `fuse`; `fuser = { version = "0.14", default-features = false }`; add `hickory-proto = { version = "0.26", features = ["dnssec-ring"] }` (whatever feature enables `__dnssec` TSIG — verify on docs.rs), `sha2`, `base64`, `serde = { features = ["derive"] }`, `clap = { version = "4", features = ["derive"] }`, `rand`, `gethostname`; dev: `tempfile`.
- [ ] **Step 3:** Move `TreeFilesystem`, its helpers and `impl Filesystem` verbatim from `src/main.rs` to `src/fs.rs` (`pub struct TreeFilesystem`); `main.rs` keeps `main()` only. No behavior change.
- [ ] **Step 4:** Test server fixture: BIND (`internetsystemsconsortium/bind9:9.20`) serving zone `fs.test.` on `127.0.0.1:5353` (TCP+UDP); key `dnsfs-test` hmac-sha256 generated once and committed as a test fixture; `allow-transfer { key dnsfs-test; }`, `update-policy { grant dnsfs-test zonesub ANY; }`. `scripts/test-dns.sh up|down|pause|unpause` manages the container named `dnsfs-test-bind` with the zone dir on a writable tmpfs/volume (BIND writes a journal).
- [ ] **Step 5:** Verify: `cargo build` succeeds; `scripts/test-dns.sh up && nsupdate -k tests/bind/dnsfs-test.key` adding a TXT works and `dig -p 5353 @127.0.0.1 -y hmac-sha256:dnsfs-test:<secret> fs.test AXFR` shows it.
- [ ] **Step 6:** Commit `chore: split fs module, deps, BIND test fixture`.

### Task 1: Object encoding (`src/store.rs`)

**Interfaces — Produces:**
```rust
pub type Hash = String;
pub const CHUNK_SIZE: usize = 8192;
pub const MAX_OBJECT_BYTES: usize = 65000;
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)] pub enum Kind { Data, Node }
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)] pub struct BlobId { pub kind: Kind, pub hash: Hash }
#[derive(Clone, Debug, PartialEq)] pub struct Blob { pub id: BlobId, pub bytes: Vec<u8> } // stored bytes (ASCII)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)] pub struct Meta { pub mode: u16, pub uid: u32, pub gid: u32, pub atime: (i64, u32), pub mtime: (i64, u32), pub ctime: (i64, u32) }
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)] #[serde(tag = "kind", rename_all = "lowercase")]
pub enum Object { File { v: u8, #[serde(flatten)] meta: Meta, size: u64, chunks: Vec<Hash> },
                  Dir { v: u8, #[serde(flatten)] meta: Meta, entries: BTreeMap<String, Hash> },
                  Symlink { v: u8, #[serde(flatten)] meta: Meta, target: String } }
pub enum StoreError { TooLarge(usize), Decode(String), HashMismatch(BlobId) }
pub fn hash_bytes(b: &[u8]) -> Hash;
pub fn chunk_data(data: &[u8]) -> Vec<Blob>;            // in order; empty data → empty vec
pub fn decode_chunk(b: &Blob) -> Result<Vec<u8>, StoreError>;
pub fn encode_object(o: &Object) -> Result<Blob, StoreError>;
pub fn decode_object(b: &Blob) -> Result<Object, StoreError>;
pub fn split_txt(bytes: &[u8]) -> Vec<Vec<u8>>;         // ≤255 each
pub fn join_txt(strings: &[Vec<u8>]) -> Vec<u8>;
pub fn record_name(id: &BlobId) -> String;              // "<hash>.d" / "<hash>.n"
pub fn parse_record_name(rel: &str) -> Option<BlobId>;  // lowercases; rejects non-32-hex
```

- [ ] **Step 1: Failing tests** in `src/store.rs` `#[cfg(test)]`: `chunk_8193_bytes_gives_two_chunks` (lengths decode to 8192 and 1); `identical_chunks_share_hash`; `hash_is_32_lowercase_hex`; `object_roundtrip_each_kind`; `dir_hash_independent_of_insert_order`; `split_txt_respects_255` (600 bytes → [255,255,90], join gives original); `parse_record_name_roundtrip_and_rejects("abc.d", "<32hex>.x")`; `encode_object_too_large_errors` (dir with 3000 × 40-char names → `TooLarge`); `decode_detects_hash_mismatch`.
- [ ] **Step 2:** `cargo test store::` → fails (missing items).
- [ ] **Step 3:** Implement. Hash covers the stored (base64/JSON) bytes; decode verifies hash.
- [ ] **Step 4:** `cargo test store::` → PASS.
- [ ] **Step 5:** Commit `feat(store): content-addressed object encoding`.

### Task 2: Tree ↔ objects (`src/fs.rs`, `src/inode.rs`)

**Interfaces — Consumes:** Task 1. **Produces:**
```rust
pub struct BlobStore { pub blobs: HashMap<BlobId, Vec<u8>> }   // in src/store.rs
pub struct Snapshot { pub root: Hash, pub reachable: HashSet<BlobId>, pub new_blobs: Vec<Blob> }
impl TreeFilesystem {
  pub fn empty(uid: u32, gid: u32) -> Self;                                      // root dir ino 1, mode 0o755
  pub fn from_objects(root: &Hash, store: &BlobStore) -> Result<Self, StoreError>; // missing/bad → Err
  pub fn snapshot(&mut self, known: &HashSet<BlobId>) -> Result<Snapshot, StoreError>;
  pub fn mark_dirty(&mut self, ino: u64);   // drops cached hash for ino and all ancestors
  pub fn is_dirty(&self) -> bool;
}
```
`LinkInode` loses `target: u64`; `target_path` holds the literal symlink text. `TreeFilesystem` gains `hash_cache: HashMap<u64, Hash>` and `chunk_cache: HashMap<u64, Vec<Hash>>` (file chunks, dropped on mark_dirty of that file). `snapshot` recomputes only uncached inodes; `reachable` = every blob of the tree; `new_blobs` = reachable minus `known` (bytes included).

- [ ] **Step 1: Failing tests** (`src/fs.rs` tests): `empty_snapshot_then_load_roundtrip`; `tree_roundtrip` (files incl. empty and 20 KB, nested dirs, symlink `../x`, names `"a.b"`, `"Upper"`, `"with space"`, `"üñí"`) → `from_objects(snapshot.root)` gives identical paths, contents, modes, times, symlink text; `unchanged_tree_snapshot_has_no_new_blobs` (second snapshot with known=reachable → `new_blobs` empty, same root); `modifying_one_file_changes_only_its_path` (new_blobs = its changed chunk + its node + ancestor dir nodes); `missing_object_fails_load`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement; remove `resolve_symlink` and its uses in `read`/`open` (kernel follows symlinks via `readlink`); `symlink()` stores `target` as given.
- [ ] **Step 4:** Run → PASS; `cargo build` clean.
- [ ] **Step 5:** Commit `feat(fs): load/snapshot tree as objects; POSIX symlinks`.

### Task 3: DNS client (`src/dns.rs`)

**Interfaces — Produces:**
```rust
pub struct TsigKey { pub name: String, pub algorithm: TsigAlgorithm, secret: Vec<u8> } // manual Debug hides secret
pub fn parse_key_file(text: &str) -> Result<TsigKey, DnsError>;   // BIND `key "n" { algorithm ...; secret "..."; };`
pub type Txt = Vec<Vec<u8>>;
pub enum Prereq { TxtEquals { name: String, value: Txt }, Absent { name: String } }  // RFC 2136 2.4.2 / 2.4.3, TXT type
pub enum Op { AddTxt { name: String, value: Txt, ttl: u32 }, DeleteRrset { name: String } }
pub struct Update { pub prereqs: Vec<Prereq>, pub ops: Vec<Op> }
pub enum DnsError { PrereqFailed, Rcode(ResponseCode), Tsig(String), Io(std::io::Error), KeyFile(String), Proto(String) }
pub struct DnsClient { /* server SocketAddr, zone Name, TSigner */ }
impl DnsClient {
  pub fn new(server: &str /* host[:port], default 53 */, zone: &str, key: TsigKey) -> Result<Self, DnsError>;
  pub fn axfr(&self) -> Result<BTreeMap<String /*relative, lowercase*/, Txt>, DnsError>; // TXT only
  pub fn update(&self, u: &Update) -> Result<(), DnsError>;  // YXRRSET/NXRRSET/YXDOMAIN/NXDOMAIN → PrereqFailed
  pub fn get_txt(&self, name: &str) -> Result<Option<Txt>, DnsError>; // signed TCP query
}
pub fn pack_ops(ops: Vec<Op>, max_wire: usize) -> Vec<Vec<Op>>; // greedy, order kept
```
Transport: TCP, 2-byte length prefix, 10 s read/write timeouts, `Message::finalize(&signer, now)`; verify response TSIG with the returned verifier (for multi-message AXFR verify every message that carries a TSIG, chaining per RFC 8945; if hickory's API makes chaining impractical, verify first and last and say so in a code comment). Relative names are joined to the zone; one TXT RR per object (multi-string).

- [ ] **Step 1: Unit tests:** `parse_key_file_tsig_keygen_output`; `key_debug_hides_secret`; `pack_ops_respects_limit` (100 × 11 KB AddTxt → every batch's estimated wire size ≤ 60000, all ops present in order).
- [ ] **Step 2: Integration tests** `tests/dns_client.rs`, `#[ignore]`, need `scripts/test-dns.sh up`: `add_then_axfr_sees_record`; `prereq_absent_fails_when_present` → `PrereqFailed`; `txt_equals_prereq_swap` succeeds then fails with stale value; `wrong_key_errors_cleanly` → `Rcode(NOTAUTH)` or `Tsig(..)`, `Display` names it; `large_object_64k_roundtrip` (65000 stored bytes).
- [ ] **Step 3:** Run → FAIL. **Step 4:** Implement. **Step 5:** `cargo test dns` and `cargo test --test dns_client -- --ignored` → PASS.
- [ ] **Step 6:** Commit `feat(dns): TSIG-signed AXFR and RFC 2136 updates`.

### Task 4: Lease (`src/lease.rs`)

**Interfaces — Consumes:** Task 3. **Produces:**
```rust
#[derive(Clone, PartialEq, Debug)] pub struct LockValue { pub holder: String, pub expires: u64 }
impl LockValue { pub fn to_txt(&self) -> Txt; pub fn parse(t: &Txt) -> Option<Self>; }
pub enum Decision { Create, Takeover(Txt /*observed raw*/), Refuse { holder: String, until: u64 } }
pub fn decide(current: Option<&Txt>, now: u64, force: bool) -> Decision; // unparseable current → treated as expired
pub enum LeaseError { Held { holder: String, until: u64 }, Raced, Lost, Dns(DnsError) }
pub fn new_holder_id() -> String;
pub fn acquire(c: &DnsClient, current: Option<&Txt>, ttl: Duration, force: bool) -> Result<LockValue, LeaseError>;
pub fn renew(c: &DnsClient, held: &LockValue, ttl: Duration) -> Result<LockValue, LeaseError>; // PrereqFailed → Lost
pub fn release(c: &DnsClient, held: &LockValue) -> Result<(), LeaseError>;
pub fn held_prereq(held: &LockValue) -> Prereq;
```
- [ ] **Step 1: Unit tests** for `decide`: absent→Create; expired→Takeover; live→Refuse; live+force→Takeover; garbage→Takeover; `LockValue` txt roundtrip.
- [ ] **Step 2: Integration tests** (ignored): `second_acquire_refused`; `takeover_after_expiry` (ttl 2 s, sleep 3 s); `renew_after_takeover_is_lost`; `release_removes_lock`.
- [ ] **Step 3–5:** fail → implement → pass. **Step 6:** Commit `feat(lease): single-writer lease in _lock`.

### Task 5: Backend: mount, commit, GC, recovery (`src/backend.rs`, `src/recovery.rs`)

**Interfaces — Consumes:** Tasks 1–4. **Produces:**
```rust
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)] pub struct RootValue { pub root: Hash, pub generation: u64 }
impl RootValue { pub fn to_txt(&self) -> Txt; pub fn parse(t: &Txt) -> Option<Self>; }
pub enum Access { ReadWrite { force: bool }, ReadOnly }
pub enum State { Writable, ReadOnly, LeaseLost }
pub struct Backend { pub client: DnsClient, pub known: HashSet<BlobId>, pub committed: Option<RootValue>, pub lease: Option<LockValue>, pub state: State, pub zone: String, ttl: Duration }
pub enum CommitError { ReadOnly, LeaseLost, Dns(DnsError) }
pub enum MountError { Dns(DnsError), Lease(LeaseError), Store(StoreError), EmptyReadOnly, Io(std::io::Error) } // Display = one line naming the cause
impl Backend {
  /// AXFR, acquire lease, mkfs if `_root` absent (RW only; RO+empty → Err), return tree store.
  pub fn open(client: DnsClient, zone: &str, access: Access, lease_ttl: Duration) -> Result<(Backend, Hash, BlobStore), MountError>;
  pub fn commit(&mut self, snap: &Snapshot) -> Result<(), CommitError>; // upload new_blobs packed, then one Update {prereqs: [_root equals/absent, _lock equals], ops: [DeleteRrset _root, AddTxt _root gen+1]}
  pub fn gc(&mut self, reachable: &HashSet<BlobId>) -> Result<usize, CommitError>; // deletes known − reachable; each batch carries held_prereq
  pub fn renew_lease(&mut self) -> Result<(), CommitError>;   // Lost → state = LeaseLost
  pub fn close(&mut self) -> Result<(), CommitError>;         // release lease
}
// src/recovery.rs
#[derive(Serialize, Deserialize)] pub struct RecoveryFile { pub zone: String, pub base_root: Option<RootValue>, pub new_root: Hash, pub blobs: Vec<(BlobId, String /*stored bytes*/)> }
pub fn recovery_dir() -> PathBuf;
pub fn write(dir: &Path, f: &RecoveryFile) -> std::io::Result<PathBuf>;
pub fn pending(dir: &Path, zone: &str) -> Option<PathBuf>;
pub enum Applied { Applied, Conflict(PathBuf) }
pub fn apply(b: &mut Backend, path: &Path) -> Result<Applied, CommitError>; // base == committed → upload+commit, delete file; else rename .conflict-<ts>
pub fn extract(f: &RecoveryFile, client: &DnsClient, out: &Path) -> Result<(), MountError>; // fetch missing objects via get_txt, write plain files/dirs/symlinks
```
Mount sequence per spec: open → (caller builds tree) → `apply` pending recovery → `gc` once (RW only). `BlobId: Serialize/Deserialize` added in Task 1 if not already.

- [ ] **Step 1: Unit tests:** `root_value_roundtrip`; `recovery_write_is_0600_and_atomic` (tempdir); `recovery_write_does_not_overwrite` (second write gets suffix); `recovery_dir_respects_xdg_state_home`.
- [ ] **Step 2: Integration tests** (ignored, fresh zone per test — each test first deletes all records except SOA/NS via AXFR+DeleteRrset helper in `tests/common/mod.rs`): `open_empty_zone_does_mkfs`; `commit_then_reopen_sees_tree`; `commit_after_foreign_root_change_is_lease_lost` (another client swaps `_root` with `--force` semantics) and nothing is overwritten; `gc_removes_unreachable_only`; `recovery_applies_when_base_matches`; `recovery_conflict_renamed_when_root_moved`; `extract_writes_files`.
- [ ] **Step 3–5:** fail → implement → pass. **Step 6:** Commit `feat(backend): commit, GC, lease-checked writes, recovery files`.

### Task 6: FUSE wiring and missing ops (`src/fs.rs`, `src/main.rs`)

**Interfaces — Consumes:** Tasks 2, 5. **Produces:** `pub struct DnsFs { shared: Arc<Mutex<Shared>> }` with `Shared { tree: TreeFilesystem, backend: Backend, exit_code: i32, last_error: Option<String> }`, `impl fuser::Filesystem for DnsFs` delegating to tree methods; `pub fn flush_now(shared: &mut Shared) -> Result<(), CommitError>` (snapshot → commit → gc; on `TooLarge` return `EFBIG`/`ENOSPC`).

Behavior:
- Every mutating op calls `mark_dirty`; in `State::ReadOnly`/`LeaseLost` mutating ops return `EROFS`.
- `fsync`, `flush` (only if file was written since last flush), timer thread (`--flush-interval`), → `flush_now`; errors → `EIO` (`EFBIG`/`ENOSPC` passed through).
- Lease thread renews every ttl/3; on Lost: write recovery file if dirty, log path at error level and to stderr.
- `destroy`: retry `flush_now` for 30 s (1 s backoff); failure → write recovery file, `exit_code = 1`; then release lease.
- Implement `mkdir`, `rmdir` (`ENOTEMPTY` when non-empty), `statfs` (fixed plausible numbers; `bsize` 8192, `namelen` 255), POSIX `symlink`/`readlink`.
- `write` past EOF zero-fills the gap; `setattr(size)` truncates/extends with zeros. Remaining `todo!()` reached by these paths return `EINVAL`/`ENOTDIR`/`EISDIR` instead of panicking.

- [ ] **Step 1: Unit tests** on `TreeFilesystem` methods (no kernel): `write_past_eof_zero_fills`; `truncate_shorter_and_longer`; `rmdir_nonempty_enotempty`; `mutation_marks_ancestors_dirty`.
- [ ] **Step 2–4:** fail → implement → pass.
- [ ] **Step 5:** Commit `feat(fs): persist through backend; mkdir/rmdir/fsync/flush/statfs/destroy`.

### Task 7: CLI and end-to-end tests (`src/main.rs`, `tests/e2e.rs`)

CLI (clap): `dnsfs-rs mount <mountpoint> --server --zone --key-file [--read-only] [--force] [--flush-interval 5s] [--lease 60s] [--allow-other]` (AllowOther now opt-in; `FSName("dnsfs")`), `dnsfs-rs recover <file> <out-dir> --server --zone --key-file`. Process exits with `Shared.exit_code`. Mount errors: one line to stderr, exit 1. Test-only env `DNSFS_TEST_ABORT_BEFORE_COMMIT=1` makes `commit` `std::process::abort()` after uploads, before the `_root` swap.

- [ ] **Step 1: E2E tests** (ignored; spawn the binary, mount in tempdir, `fusermount3 -u` to unmount, wait for exit): `persist_across_remount` (files/dirs/symlinks/empty file/20 KB file, compare); `crash_before_commit_keeps_previous_tree` (abort env); `second_writer_refused_readonly_allowed`; `force_takes_over_first_goes_readonly` (first mount's writes then fail with EROFS); `expired_lease_taken_over` (`--lease 3s`, kill -9, wait 4 s); `server_down_at_unmount_writes_recovery_then_applied` (`scripts/test-dns.sh pause` before unmount, exit code 1, file exists; unpause, remount → content present, file gone); `recovery_conflict_and_extract`; `bad_key_mount_fails_cleanly` (exit 1, stderr one line, no panic).
- [ ] **Step 2–4:** fail → implement → pass: `scripts/test-dns.sh up && cargo test -- --include-ignored`.
- [ ] **Step 5:** README: usage, BIND/Knot/PowerDNS config snippet (key, allow-transfer, update-policy), limits, lease/recovery behavior.
- [ ] **Step 6:** Commit `feat: dnsfs mount/recover CLI, e2e tests, docs`.
