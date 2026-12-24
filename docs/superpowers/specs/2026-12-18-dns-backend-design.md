# DNSFS: real DNS backend — design

Date: 2026-12-18 · Branch: `feat/dns-backend`

## Intent

DNSFS is a FUSE filesystem whose README promises storage in DNS TXT records,
but today it is purely in-memory (`TreeFilesystem.tree`, a `BTreeMap<u64, Inode>`
seeded with two demo files in `main()`); everything is lost on unmount.

Goal (Georg): make it a **real, mountable filesystem** whose contents live in a DNS
zone, survive unmount/remount, and never end up corrupt after a crash or network failure.

## Goals

- Persist the whole tree (files, directories, symlinks, mode/owner/times) in a
  dedicated DNS zone, e.g. `fs.example.ee`.
- Work with any RFC 2136-capable authoritative server (BIND, Knot, PowerDNS)
  using a TSIG key — no server-specific APIs (Georg's choice).
- Crash safety: at every moment the zone holds a complete, consistent tree
  (the last committed one). A crash can lose recent un-flushed writes, never
  corrupt the tree.
- One writable mount at a time, enforced by a lease in the zone; a second
  writable mount is refused at mount time (Georg's choice).
- A failed final save at unmount does not lose data: it goes to a local recovery
  file applied at the next mount (Georg's choice).

## Non-goals

- Multiple simultaneous writable mounts of one zone.
- Large data. Target: files up to a few MB, zone totals in the tens of MB.
- Hard links, xattrs, sparse files, performance tuning beyond "usable".
- Encryption of contents (anyone who can AXFR/query the zone can read it).
- Recovering from a hard crash (kill -9, power loss): only un-flushed writes since
  the last commit are lost; no journal.

## Anti-goals

- A tree that can be left half-updated in DNS.
- Silently dropping writes: a failed save must surface as an error to the
  writing program (`fsync`/`close`) or land in the recovery file.

## Constraints

- TXT character-strings are ≤255 bytes; one RR's RDATA ≤ 65535 bytes.
- One UPDATE message ≤ 65535 bytes (TCP); only a single message is atomic.
- DNS names are case-insensitive → identifiers in labels must be lowercase hex.
- The zone must allow TSIG-signed AXFR and UPDATE for the key.
- The lease relies on clocks being roughly in sync (NTP) between hosts that mount
  the same zone; the lease length leaves tens of seconds of slack.

## Approaches considered

- **A. Content-addressed objects + atomic root pointer (chosen).** Data chunks and
  inode objects are stored under names derived from their hash; a single `_root`
  record names the current tree. A flush uploads new objects, then swaps `_root`
  in one small update. Crash-safe at any point, deduplicates, only re-uploads
  changed chunks. Costs: most code, needs garbage collection.
- **B. Records keyed by inode number, updated in place.** Simple and `dig`-friendly,
  but any change larger than one update message can be left half-written after a
  crash — fails the crash-safety goal.
- **C. Whole-tree snapshot per flush.** Crash-safe and simple, but every flush
  rewrites everything; unusable beyond a few hundred KB.

Picked A (Georg) because it is the only option that is both crash-safe and
practical as files grow.

## Design

### Command line

```
dnsfs-rs mount <mountpoint> --server <host[:port]> --zone <zone> --key-file <path>
          [--read-only] [--force] [--flush-interval 5s] [--lease 60s]
dnsfs-rs recover <recovery-file> <output-dir> --server … --zone … --key-file …
```

`--key-file` is a BIND-style key file (`key "name" { algorithm hmac-sha256; secret "..."; };`),
as produced by `tsig-keygen` and used by `nsupdate -k`. The secret is never logged.

### Records in the zone

All names are relative to the zone. Hash = SHA-256 of the object's stored bytes,
truncated to 128 bits, lowercase hex (32 chars).

| Name | Content |
|---|---|
| `_root` | TXT `"dnsfs1" "<root-dir-hash>" "<generation>"` — the commit pointer |
| `_lock` | TXT `"dnsfs1" "<holder-id>" "<expires-unix-seconds>"` — the writer lease |
| `<hash>.d` | TXT: one data chunk, base64, split into 255-byte strings |
| `<hash>.n` | TXT: one inode object, compact JSON, split into 255-byte strings |

`holder-id` = `<hostname>:<pid>:<random 64-bit hex>`, new for each mount (the hostname
part is cut to 64 bytes, so an object upload with its `_lock` prerequisite fits one
message).

Inode objects (JSON, versioned with `"v":1`):
- file: `{kind:"file", mode, uid, gid, atime, mtime, ctime, size, chunks:[hash…]}`
- dir: same metadata plus `entries:{name: inode-hash, …}` (sorted for stable hashing)
- symlink: metadata plus `target:"<path>"` — the literal target text, as in POSIX
  (relative, absolute or dangling all allowed).

A directory's hash covers its children's hashes, so the tree is a Merkle tree:
changing a file changes the hashes on its path up to the root.

Chunk size: 8 KiB raw (~11 KB base64), so several fit in one update message.
Base64 rather than raw bytes in TXT for robustness across server storage
backends and readability with `dig` (README already promises base64).

Size limits that fall out of this: an inode object must fit in one RR (at most
64000 bytes, leaving room for the prerequisite and TSIG in the message), so a
file can have at most 1,813 chunks (~14.8 MB), and a directory roughly a thousand
entries depending on name length. The write/truncate or create/rename that would
exceed them fails with `EFBIG`/`ENOSPC` (so no snapshot ever becomes uncommittable);
symlink targets are limited to 4096 bytes (`ENAMETOOLONG`). Recovery files are
encoded without the object limit, so unsaved work is kept even if a limit is missed.

### Lease (single writer)

- **Acquire at mount** (skipped with `--read-only`):
  - `_lock` absent → UPDATE "add `_lock`" with prerequisite "`_lock` does not exist".
  - `_lock` present and expired (by our clock) → UPDATE replacing it, with prerequisite
    "`_lock` equals the value we saw" (takeover after a crashed writer).
  - `_lock` present and not expired → refuse: "zone is mounted for writing by
    `<holder-id>` until `<time>`; use `--read-only`, or `--force` to take it over".
  - `--force` → take over regardless (same prerequisite-on-observed-value update).
  - A prerequisite failure on any of these means someone raced us: refuse the mount.
- **Renew** every lease/3 (default lease 60 s → every 20 s): replace `_lock` with a new,
  strictly later expiry, prerequisite "`_lock` equals our current value".
- **Every commit** carries the prerequisite "`_lock` equals our value" alongside the
  `_root` check, in the same message, so a commit can never land after the lease is lost.
- **Late-applied updates.** A server may apply an update after the client gave up on
  its reply (timeout, stalled server). When a prerequisite fails, the mount re-reads
  `_lock` and `_root` once: a `_lock` with our holder id is a late renewal of ours, and a
  `_root` equal to a root update of ours whose outcome stayed unknown is a late commit;
  both are adopted and the update is resent. Anything else is a lost lease.
- **Fence after an unknown outcome.** An upload, root update or GC delete whose reply
  never came may still be applied at any later time, in any order with newer updates (a
  stale GC delete landing after a re-upload of the same blob would break the committed
  tree). Before the next upload, commit or GC the mount renews the lease and waits for the
  confirmation. Renewals always raise the expiry, so `_lock` then holds a value no pending
  update requires: none of them can apply any more. The mount then re-reads `_root` once
  to settle pending root updates for good (adopt one that landed, drop the rest).
  Only a failed prerequisite and clear refusals (FORMERR, NOTIMP, REFUSED, NOTAUTH,
  NOTZONE) count as "not applied"; any other error, SERVFAIL included, is an unknown
  outcome. Because renewals never lower the expiry, a lease taken while the clock was ahead
  keeps its late end; the mount logs a warning.
- **Lost lease** (renew/commit prerequisite fails and the re-read shows another writer,
  or renewals keep failing until our own expiry passes): the mount turns read-only (writes return `EROFS`), and any unsaved
  changes go to the recovery file (below). Never overwrite.
- **Release** at unmount after the final flush: delete `_lock` with prerequisite
  "equals our value".

### Mount

1. Acquire the lease (unless `--read-only`): read `_lock`, then take it over
   with the prerequisite "`_lock` equals the value read".
2. AXFR the zone (TCP, TSIG-signed). Index every `.d`/`.n` record by hash. This
   comes after the lease: a previous writer still running can commit until we
   hold the lease, and a listing taken before that could be stale (GC would
   then delete the objects of its last commit).
3. If `_root` is absent: create an empty root directory object and commit it with the
   prerequisite "`_root` does not exist" (this is "mkfs"). Read-only mount of an
   empty zone → refuse with a clear error.
4. Otherwise walk from the root hash, building the existing in-memory `TreeFilesystem`
   (FUSE inode numbers stay in-memory only, assigned at load time).
   Missing/undecodable objects → refuse to mount with a clear error.
5. Remember `_root`'s current value as `committed_root`.
6. Apply a pending recovery file for this zone, if any (below).
7. Holding the lease, run garbage collection once (removes leftovers from a writer
   that crashed between upload and commit).

`main()`'s demo seed data goes away.

### While mounted

The in-memory tree stays authoritative; reads are served from memory. Every
mutation marks the inode (and so its ancestors) dirty. No DNS traffic on writes.

### Flush (commit)

Triggers: `fsync`, `flush` (called on `close()`), `destroy` (unmount), and a
background timer (`--flush-interval`, default 5 s) when anything is dirty.

1. Serialize dirty inodes bottom-up, computing chunk and object hashes.
2. Collect objects whose hash is not already in the zone (known set from AXFR plus
   previous uploads).
3. Upload them in UPDATE messages packed to stay under ~60 KB each. Adding a record that
   already exists is harmless (same content, same name).
4. Commit: one UPDATE that replaces `_root` with the new value, with prerequisites
   "`_root` TXT equals `committed_root`" and "`_lock` equals our value". This is the
   atomic step.
5. On success: `committed_root` = new value; clear dirty flags; run GC.

Failures:
- Network/server error in 3 or 4: keep dirty state, return `EIO` from `fsync`/`flush`
  (the kernel ignores errors from `release`, so `flush` is where `close()` sees them),
  retry on the next trigger. The zone still holds the previous commit.
- Prerequisite failure in 4: lease lost (above).

### Unmount and the recovery file

On `destroy`: final flush, retried for up to ~30 s. If it still fails, or the lease
was lost with unsaved changes, write a **recovery file** and log its path loudly
(stderr and log); the process exits non-zero.

- Location: `$XDG_STATE_HOME/dnsfs/<zone>.recovery` (default
  `~/.local/state/dnsfs/`), mode 0600, written atomically (temp file + rename).
  If one already exists, the new one gets a timestamp suffix instead of overwriting.
- Content: the `base_root` it was built on, the new root hash, and every object
  (`.d`/`.n`, already encoded) reachable from the new root that is not known to be in
  the zone. Since objects are content-addressed this is a self-contained snapshot diff.
- At the next writable mount (step 6 above):
  - `_root` still equals `base_root` → upload the objects, commit the new root
    (normal commit path), delete the file. Changes are back.
  - `_root` has moved on (someone else wrote meanwhile) → do not apply; rename the file
    to `<zone>.recovery.conflict-<timestamp>` and warn. Nothing is merged automatically.
- `dnsfs-rs recover <file> <output-dir>` materializes the recovery tree as ordinary
  files in `<output-dir>` (reading missing objects from the zone), so conflicts can be
  merged by hand. It needs no lease and writes nothing to DNS.

### Garbage collection

Only the lease holder runs GC: at mount (step 7) and after each successful commit.
It deletes `.d`/`.n` records not reachable from `committed_root`, in batched UPDATEs,
each carrying the prerequisite "`_lock` equals our value". A crash mid-GC only
leaves garbage for the next run. Because no other writer can commit while we hold
the lease, GC cannot delete objects another writer is about to reference.

### FUSE operations in scope

Beyond wiring the existing ops to the store: implement `mkdir`, `rmdir`, `fsync`,
`flush`, `statfs`, and `destroy`; rework `symlink`/`readlink` and the
read-through-symlink logic to POSIX semantics (stored target text, no inode number
or mountpoint-based absolute path). Fix the `todo!()` panics in `inode.rs` that these
paths reach (return proper errors). A wider cleanup of `rename`/`unlink` edge cases is
out of scope unless a test exposes a bug.

### Code structure

- `src/dns.rs` — DNS client: TSIG key loading, AXFR, UPDATE batching, prerequisites.
- `src/lease.rs` — acquire/renew/release, renewal thread, lost-lease signal.
- `src/store.rs` — object model: chunking, hashing, JSON (de)serialization, load tree
  from objects, compute dirty objects, reachability for GC.
- `src/recovery.rs` — write/read/apply recovery files; `recover` subcommand.
- `src/main.rs` — FUSE ops; mark dirty in mutations; flush hooks; CLI (`clap`).
- Two locks: the tree (taken by FUSE requests) and the backend (held for every DNS
  call). A flush snapshots under both, then talks to DNS holding only the backend
  lock, so a slow or unreachable server never blocks reads and writes. `fsync` and
  close-flushes are answered from a flush worker thread, not the FUSE thread.
- Drop the unused `fuse` 0.3 dependency.

DNS library: `hickory-dns` (client/proto with TSIG support) — the builder verifies its
current API for TSIG-signed AXFR and UPDATE with prerequisites; if a piece is missing,
building those messages with `hickory-proto` directly is acceptable.

### Testing

- Unit tests: chunking/hashing round-trips, Merkle hash stability, JSON encoding, batch
  packing under the size limit, GC reachability, recovery-file round-trip.
- Integration tests against a throwaway authoritative server (BIND or Knot in Docker)
  with a TSIG key allowing AXFR+UPDATE on a test zone:
  - mount, write files/dirs/symlinks, unmount, remount, compare;
  - kill -9 mid-flush → remount sees the previous commit intact;
  - second writable mount is refused; `--read-only` works alongside; `--force` takes over
    and the first mount turns read-only;
  - expired lease of a killed writer is taken over;
  - DNS server stopped before unmount → recovery file written; server back → next mount
    applies it; with `_root` moved meanwhile → `.conflict` file and `recover` extracts it.

## Calls made by Claude (check these)

- Lease length 60 s, renew every 20 s; recovery retry window ~30 s at unmount.
- Recovery file location under `$XDG_STATE_HOME/dnsfs/`; no automatic merge on conflict,
  `recover` subcommand instead.
- GC at mount is allowed only because the lease makes it safe.
- POSIX symlinks (target text), replacing today's inode-number + absolute-path scheme.
- Scope includes `mkdir`/`rmdir`/`fsync`/`flush`/`statfs`/`destroy`.
- Chunk size 8 KiB, base64 data, JSON metadata, 128-bit SHA-256 names.

## Left to the builder

- Exact JSON field names, base64 variant, chunk size tuning (keep ≤ the limits above).
- Whether integration tests run via `cargo test` with ignored tests or a script.
- Logging detail; BIND vs Knot for tests; TSIG algorithm support beyond hmac-sha256.
