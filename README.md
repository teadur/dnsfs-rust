# DNSFS

A FUSE filesystem whose contents live in a DNS zone. Files, directories and
symlinks (with mode, owner and times) are stored as TXT records in a zone you
control, written with TSIG-signed dynamic updates (RFC 2136) and read back
with a zone transfer (AXFR). Unmount, mount it again on another machine, and
the files are still there.

Originally a fun idea by James Riley Wynne III
([JRWynneIII/dnsfs](https://github.com/JRWynneIII/dnsfs)); this fork adds the
real DNS backend.

## Status

Works and is tested against BIND 9.20, but it is a toy: small files, one
writer, no encryption. Do not keep anything in it you cannot lose or that
others must not read.

How it stays consistent: data is split into content-addressed chunks and
inode objects (records named by their hash), and a single `_root` record
names the current tree. A flush uploads the new objects, then swaps `_root`
in one atomic update whose prerequisites are "`_root` is still what we
committed last" and "we still hold the lease". A crash at any point leaves the
previous tree intact; it can only lose writes made since the last flush.
Unreferenced objects are garbage-collected by the writer.

## Build

    cargo build --release

The binary is `target/release/dnsfs-rs`. It needs FUSE 3 (`fusermount3`,
package `fuse3` on Debian/Ubuntu).

## Server setup

Use a dedicated zone (e.g. `fs.example.org`) on a primary server, and a TSIG
key that may transfer the zone and update any name in it.

BIND:

    tsig-keygen -a hmac-sha256 dnsfs > /etc/bind/dnsfs.key

```
include "/etc/bind/dnsfs.key";

zone "fs.example.org" {
    type primary;
    file "/var/lib/bind/fs.example.org.zone";   # SOA + NS only, writable by named
    allow-transfer { key dnsfs; };
    update-policy { grant dnsfs zonesub ANY; };
};
```

The same key file (`key "dnsfs" { algorithm hmac-sha256; secret "..."; };`) is
what `--key-file` reads; copy it to the client with mode 0600.

- Knot DNS: a `key:` entry, an `acl:` with `key: dnsfs` and
  `action: [transfer, update]`, referenced from the zone's `acl:`.
- PowerDNS (authoritative): `dnsupdate=yes` in `pdns.conf`,
  `pdnsutil generate-tsig-key dnsfs hmac-sha256`, then
  `pdnsutil set-meta fs.example.org TSIG-ALLOW-AXFR dnsfs` and
  `pdnsutil set-meta fs.example.org TSIG-ALLOW-DNSUPDATE dnsfs`.

## Usage

    dnsfs-rs mount <mountpoint> --server <host[:port]> --zone <zone> --key-file <file>
              [--read-only] [--force] [--flush-interval 5s] [--lease 60s] [--allow-other]

    dnsfs-rs recover <recovery-file> <output-dir> --server <host[:port]> --zone <zone> --key-file <file>

`mount` stays in the foreground until the filesystem is unmounted
(`fusermount3 -u <mountpoint>`, or Ctrl-C / SIGTERM, which unmount it
cleanly; a second signal exits at once without saving). It exits 0 when
everything was saved, 1 otherwise. An empty zone is formatted at the first
writable mount.

- `--server`: the primary server, port 53 unless given.
- `--read-only`: mount without taking the write lease; works while another
  host has the zone mounted for writing (you see its last commit as of mount
  time).
- `--force`: take the write lease even if another mount holds it. That mount
  notices within a third of its lease length and turns read-only.
- `--flush-interval`: how often changes are committed in the background
  (durations like `500ms`, `5s`, `2m`).
- `--lease`: write lease length (at least `3s`), renewed every third of it.
- `--allow-other`: let other users access the mount (needs
  `user_allow_other` in `/etc/fuse.conf`).

Logging goes to stderr; set `RUST_LOG=info` (or `debug`) for more.

## How it works

**Locking.** One writable mount per zone. A writable mount takes a lease, the
`_lock` record (holder id and expiry time), renews it every lease/3 and
deletes it at unmount. Another writable mount is refused while the lease is
valid; `--force` takes it over. Every write carries the prerequisite "`_lock`
is ours", so a mount that lost its lease cannot change the zone: it turns
read-only (writes fail with `EROFS`). A renewal or commit that the server
applied after the mount stopped waiting for its reply is recognised as the
mount's own, not as a lost lease. After any update whose outcome is unknown,
the mount renews the lease before it writes again: the new `_lock` value cuts
off every update still queued at the server, so a stale delete cannot land
after a newer save.

**Flushing.** Changes are committed every `--flush-interval`, on `fsync`, when
a file that was written is closed, and at unmount. If a commit fails (server
unreachable), `close`/`fsync` return `EIO`, the changes stay in memory and the
next flush retries. At unmount the final flush is retried for about 30
seconds.

**Recovery files.** If the final flush still fails, or the lease was lost with
unsaved changes, the unsaved tree is written to
`$XDG_STATE_HOME/dnsfs/<zone>.recovery` (default `~/.local/state/dnsfs/`,
mode 0600) and the path is printed. The next writable mount of that zone on
this machine applies it if `_root` has not changed since; otherwise it renames
it to `<zone>.recovery.conflict-<timestamp>` and mounts the current tree.
`dnsfs-rs recover <file> <dir>` writes the tree from such a file out as plain
files, so you can merge by hand. It writes nothing to DNS.

## Limits

- About 14.8 MB per file and about 1000 entries per directory, fewer with
  long names (each inode object must fit one record of at most 64000 bytes).
  A write or truncate that would make a file larger fails with `EFBIG`; a
  create, mkdir, symlink or rename that would overflow a directory fails with
  `ENOSPC`. The mount keeps working and other changes are still committed.
- Names and symlink targets must be valid UTF-8 (`EINVAL` otherwise);
  symlink targets are at most 4096 bytes (`ENAMETOOLONG`).
- Zones of tens of MB: the whole zone is transferred at mount and the tree is
  held in memory.
- One writer at a time; readers see the tree as of their mount.
- Anyone who can transfer or query the zone can read the contents. There is
  no encryption.
- Leases compare wall-clock times between hosts: keep clocks in sync (NTP).
- No hard links, xattrs or sparse files.

## Known limitations

- While the DNS server is unreachable, `fsync` and closing a file you wrote
  wait for the save to succeed or time out (tens of seconds). Other operations
  on the mount keep working meanwhile; the unsaved changes go out with the
  next successful save.
- A signal (Ctrl-C) during startup, before the mount is up, leaves the lease
  held until it expires; the next writable mount is refused until then (or use
  `--force`).
- If the lease cannot be released at unmount (server unreachable), the next
  writable mount is refused until the lease expires (up to the lease length);
  use `--force` to take it over sooner.
- A crash or `kill -9` loses changes made since the last flush.
- If the clock was ahead when the lease was taken and is corrected later, the
  lease keeps its late end (renewals never shorten it). The mount logs a
  warning. Unmounting still releases the lease, but after a crash the next
  writable mount needs `--force`. If the server becomes unreachable, the mount
  also stays writable until that late end; the zone itself stays protected.
- If the server applies a save late, after the mount already wrote a recovery
  file for the same changes, the next mount reports that file as a conflict
  instead of applying it. Nothing is lost: extract it with `dnsfs-rs recover`.

## Tests

Unit tests need nothing:

    cargo test

Integration and end-to-end tests need Docker (a BIND container on
127.0.0.1:5353 serving zone `fs.test.`) and FUSE:

    scripts/test-dns.sh up
    cargo test -- --ignored --test-threads=1
    scripts/test-dns.sh down

`tests/stress.rs` loses, delays and reorders updates at random and checks that
the committed tree stays complete. `DNSFS_STRESS_SEEDS=300` runs it for longer
than the default 40 seeds.
