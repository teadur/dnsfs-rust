//! End-to-end tests: run the `dnsfs-rs` binary against the BIND test server
//! (`scripts/test-dns.sh up`) and use the mount through the kernel.
//!
//!     cargo test --test e2e -- --ignored --test-threads=1
//!
//! Every test resets the zone and runs the binary with its own
//! `XDG_STATE_HOME`, so recovery files never touch the real
//! `~/.local/state`. `Mount` (and `Paused`) clean up in `Drop`, so a failing
//! test leaves neither a stale mount nor a paused BIND container behind.

mod common;

use std::fs;
use std::io::Write;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use common::{client, reset_zone, SERVER, ZONE};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_dnsfs-rs");
const KEY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bind/dnsfs-test.key");
const TEST_DNS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/test-dns.sh");
const MOUNT_TIMEOUT: Duration = Duration::from_secs(20);
const EXIT_TIMEOUT: Duration = Duration::from_secs(20);

/// One test's scratch space: mountpoints and state directories.
struct Scratch {
    dir: TempDir,
}

impl Scratch {
    /// Reset the zone and make a fresh scratch directory.
    fn new() -> Scratch {
        reset_zone(&client());
        Scratch {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    /// A directory under the scratch dir (created).
    fn path(&self, name: &str) -> PathBuf {
        let p = self.dir.path().join(name);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// The recovery file the binary writes with `XDG_STATE_HOME=<state>`.
    fn recovery_file(&self, state: &str) -> PathBuf {
        self.path(state).join("dnsfs/fs.test.recovery")
    }
}

/// A running `dnsfs-rs mount`. Drop kills it and lazily unmounts.
struct Mount {
    child: Option<Child>,
    mnt: PathBuf,
    stderr: PathBuf,
}

/// Arguments for `dnsfs-rs mount`.
struct MountArgs<'a> {
    mnt: &'a str,
    state: &'a str,
    extra: &'a [&'a str],
    env: &'a [(&'a str, &'a str)],
}

impl Mount {
    /// Spawn the binary (does not wait for the mount).
    fn spawn(s: &Scratch, a: MountArgs) -> Mount {
        let mnt = s.path(a.mnt);
        let stderr = s.dir.path().join(format!("{}.stderr", a.mnt));
        let err_file = fs::File::create(&stderr).unwrap();
        let mut cmd = Command::new(BIN);
        cmd.arg("mount")
            .arg(&mnt)
            .args(["--server", SERVER, "--zone", ZONE])
            .args(if a.extra.contains(&"--key-file") {
                &[][..]
            } else {
                &["--key-file", KEY][..]
            })
            .args(a.extra)
            .env("XDG_STATE_HOME", s.path(a.state))
            .env_remove("RUST_LOG")
            .env_remove("DNSFS_TEST_ABORT_BEFORE_COMMIT")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(err_file);
        for (k, v) in a.env {
            cmd.env(k, v);
        }
        let child = cmd.spawn().expect("spawn dnsfs-rs");
        Mount {
            child: Some(child),
            mnt,
            stderr,
        }
    }

    /// Spawn and wait until the filesystem is mounted.
    fn start(s: &Scratch, a: MountArgs) -> Mount {
        let mut m = Mount::spawn(s, a);
        m.wait_mounted();
        m
    }

    fn stderr(&self) -> String {
        fs::read_to_string(&self.stderr).unwrap_or_default()
    }

    fn pid(&self) -> i32 {
        self.child.as_ref().expect("child").id() as i32
    }

    fn wait_mounted(&mut self) {
        let deadline = Instant::now() + MOUNT_TIMEOUT;
        loop {
            if is_mounted(&self.mnt) {
                return;
            }
            if let Some(st) = self.child.as_mut().unwrap().try_wait().unwrap() {
                panic!(
                    "dnsfs-rs exited ({st}) before mounting; stderr:\n{}",
                    self.stderr()
                );
            }
            assert!(
                Instant::now() < deadline,
                "not mounted after {MOUNT_TIMEOUT:?}; stderr:\n{}",
                self.stderr()
            );
            sleep(Duration::from_millis(50));
        }
    }

    /// Wait for the process to exit; returns its status.
    fn wait_exit(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(st) = self.child.as_mut().expect("child").try_wait().unwrap() {
                self.child = None;
                return st;
            }
            assert!(
                Instant::now() < deadline,
                "dnsfs-rs still running after {timeout:?}; stderr:\n{}",
                self.stderr()
            );
            sleep(Duration::from_millis(50));
        }
    }

    /// `fusermount3 -u` (retried while busy), then wait for exit.
    fn unmount(&mut self, timeout: Duration) -> ExitStatus {
        unmount(&self.mnt);
        let st = self.wait_exit(timeout);
        assert!(
            !is_mounted(&self.mnt),
            "still mounted after the process exited"
        );
        st
    }

    fn signal(&self, sig: i32) {
        assert_eq!(unsafe { libc::kill(self.pid(), sig) }, 0, "kill");
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.mnt.join(rel)
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = Command::new("fusermount3")
            .arg("-uz")
            .arg(&self.mnt)
            .stderr(Stdio::null())
            .status();
    }
}

/// BIND paused (`scripts/test-dns.sh pause`) until dropped.
struct Paused;

impl Paused {
    fn new() -> Paused {
        assert!(
            Command::new(TEST_DNS)
                .arg("pause")
                .status()
                .unwrap()
                .success(),
            "pause BIND"
        );
        Paused
    }
}

impl Drop for Paused {
    fn drop(&mut self) {
        let _ = Command::new(TEST_DNS).arg("unpause").status();
    }
}

/// Pauses and unpauses BIND through a helper shell. Start it before the test
/// opens files on the mount: a process spawned while the test holds open
/// files gets copies of them, its `exec` closes those copies, and every
/// close sends FUSE FLUSH (committing them, or waiting on a paused server).
struct DnsSwitch {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    paused: bool,
}

impl DnsSwitch {
    fn new() -> DnsSwitch {
        let mut child = Command::new("sh")
            .args([
                "-c",
                r#"while read c; do "$0" "$c" >/dev/null 2>&1 && echo ok || echo fail; done"#,
                TEST_DNS,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn the pause helper");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        DnsSwitch {
            child,
            stdin,
            stdout,
            paused: false,
        }
    }

    fn run(&mut self, cmd: &str) -> bool {
        let Some(stdin) = self.stdin.as_mut() else {
            return false;
        };
        if writeln!(stdin, "{cmd}").is_err() {
            return false;
        }
        let mut line = String::new();
        self.stdout.read_line(&mut line).is_ok() && line.trim() == "ok"
    }

    fn pause(&mut self) {
        assert!(self.run("pause"), "pause BIND");
        self.paused = true;
    }

    fn unpause(&mut self) {
        assert!(self.run("unpause"), "unpause BIND");
        self.paused = false;
    }
}

impl Drop for DnsSwitch {
    fn drop(&mut self) {
        if self.paused {
            self.run("unpause");
        }
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

/// Undo the escaping of a /proc/self/mountinfo path field (`\040` etc.).
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push(u8::from_str_radix(&s[i + 1..i + 4], 8).unwrap());
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// True if a `fuse.dnsfs` filesystem is mounted at `mnt`.
fn is_mounted(mnt: &Path) -> bool {
    let want = mnt.to_string_lossy();
    fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .any(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let fstype = f.iter().position(|x| *x == "-").and_then(|i| f.get(i + 1));
            f.len() > 4 && unescape(f[4]) == want && fstype == Some(&"fuse.dnsfs")
        })
}

/// `fusermount3 -u`, retried for a while (the kernel can report EBUSY briefly).
fn unmount(mnt: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let out = Command::new("fusermount3")
            .arg("-u")
            .arg(mnt)
            .output()
            .unwrap();
        if out.status.success() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "fusermount3 -u failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        sleep(Duration::from_millis(200));
    }
}

fn lock_record() -> Option<dnsfs_rs::dns::Txt> {
    client().get_txt("_lock").expect("query _lock")
}

fn errno(r: std::io::Result<()>) -> Option<i32> {
    r.err().and_then(|e| e.raw_os_error())
}

/// 20 KB of deterministic, non-repeating bytes (three chunks).
fn big_content() -> Vec<u8> {
    let mut x: u32 = 12345;
    (0..20_000)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (x >> 16) as u8
        })
        .collect()
}

fn mount_args<'a>(mnt: &'a str, state: &'a str, extra: &'a [&'a str]) -> MountArgs<'a> {
    MountArgs {
        mnt,
        state,
        extra,
        env: &[],
    }
}

fn assert_exit(st: ExitStatus, code: i32, m: &Mount) {
    assert_eq!(
        st.code(),
        Some(code),
        "exit status {st}; stderr:\n{}",
        m.stderr()
    );
}

#[test]
#[ignore]
fn persist_across_remount() {
    let s = Scratch::new();
    let big = big_content();
    let mut m = Mount::start(&s, mount_args("mnt", "state", &["--flush-interval", "1s"]));
    fs::create_dir_all(m.p("a/b")).unwrap();
    fs::write(m.p("a/b/hello.txt"), b"hello, dns\n").unwrap();
    fs::write(m.p("empty"), b"").unwrap();
    fs::write(m.p("a/big.bin"), &big).unwrap();
    std::os::unix::fs::symlink("b/hello.txt", m.p("a/link")).unwrap();
    fs::set_permissions(m.p("a/b/hello.txt"), fs::Permissions::from_mode(0o640)).unwrap();
    assert_exit(m.unmount(EXIT_TIMEOUT), 0, &m);
    assert_eq!(lock_record(), None, "lease released at unmount");

    let mut m = Mount::start(&s, mount_args("mnt", "state", &[]));
    assert_eq!(fs::read(m.p("a/b/hello.txt")).unwrap(), b"hello, dns\n");
    assert_eq!(
        fs::metadata(m.p("a/b/hello.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(fs::read(m.p("empty")).unwrap(), b"");
    assert_eq!(fs::read(m.p("a/big.bin")).unwrap(), big);
    assert_eq!(
        fs::read_link(m.p("a/link")).unwrap(),
        PathBuf::from("b/hello.txt")
    );
    assert_eq!(fs::read(m.p("a/link")).unwrap(), b"hello, dns\n");
    let mut names: Vec<String> = fs::read_dir(m.p(""))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["a", "empty"]);
    let mut names: Vec<String> = fs::read_dir(m.p("a"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["b", "big.bin", "link"]);
    assert_exit(m.unmount(EXIT_TIMEOUT), 0, &m);
    assert!(
        m.stderr().is_empty(),
        "clean run prints nothing: {}",
        m.stderr()
    );
}

#[test]
#[ignore]
fn sigterm_unmounts_and_flushes() {
    let s = Scratch::new();
    // A long flush interval: only the shutdown flush can save the directory.
    let mut m = Mount::start(&s, mount_args("mnt", "state", &["--flush-interval", "60s"]));
    fs::create_dir(m.p("made-before-sigterm")).unwrap();
    m.signal(libc::SIGTERM);
    let st = m.wait_exit(EXIT_TIMEOUT);
    assert_exit(st, 0, &m);
    assert!(!is_mounted(&m.mnt), "unmounted after SIGTERM");
    assert_eq!(lock_record(), None, "lease released after SIGTERM");

    let mut m = Mount::start(&s, mount_args("mnt", "state", &[]));
    assert!(m.p("made-before-sigterm").is_dir());
    m.signal(libc::SIGINT);
    assert_exit(m.wait_exit(EXIT_TIMEOUT), 0, &m);
    assert!(!is_mounted(&m.mnt), "unmounted after SIGINT");
}

#[test]
#[ignore]
fn crash_before_commit_keeps_previous_tree() {
    let s = Scratch::new();
    let mut m = Mount::start(&s, mount_args("mnt", "state", &[]));
    fs::write(m.p("doc.txt"), b"version 1").unwrap();
    assert_exit(m.unmount(EXIT_TIMEOUT), 0, &m);

    let mut m = Mount::start(
        &s,
        MountArgs {
            mnt: "mnt",
            state: "state",
            extra: &["--lease", "3s", "--flush-interval", "1s"],
            env: &[("DNSFS_TEST_ABORT_BEFORE_COMMIT", "1")],
        },
    );
    // Closing the file flushes: the process aborts after uploading the new
    // objects, before swapping `_root`. The write may report an error.
    let _ = fs::write(m.p("doc.txt"), b"version 2, never committed");
    let st = m.wait_exit(EXIT_TIMEOUT);
    assert_eq!(
        st.signal(),
        Some(libc::SIGABRT),
        "aborted: {st}; stderr:\n{}",
        m.stderr()
    );
    drop(m); // clears the dead mount

    sleep(Duration::from_secs(4)); // the dead writer's lease expires
    let mut m = Mount::start(&s, mount_args("mnt", "state", &[]));
    assert_eq!(fs::read(m.p("doc.txt")).unwrap(), b"version 1");
    assert_exit(m.unmount(EXIT_TIMEOUT), 0, &m);
    assert!(!s.recovery_file("state").exists());
}

#[test]
#[ignore]
fn second_writer_refused_readonly_allowed() {
    let s = Scratch::new();
    let mut a = Mount::start(&s, mount_args("a", "state", &[]));
    fs::write(a.p("shared.txt"), b"from a").unwrap();

    let mut b = Mount::spawn(&s, mount_args("b", "state", &[]));
    let st = b.wait_exit(EXIT_TIMEOUT);
    assert_exit(st, 1, &b);
    let err = b.stderr();
    assert_eq!(err.trim_end().lines().count(), 1, "one line: {err}");
    assert!(
        err.contains("mounted for writing") && err.contains("--force"),
        "{err}"
    );
    assert!(!is_mounted(&b.mnt));

    let mut r = Mount::start(&s, mount_args("ro", "state", &["--read-only"]));
    assert_eq!(fs::read(r.p("shared.txt")).unwrap(), b"from a");
    assert_eq!(errno(fs::write(r.p("new.txt"), b"x")), Some(libc::EROFS));
    assert_eq!(errno(fs::create_dir(r.p("dir"))), Some(libc::EROFS));
    assert_exit(r.unmount(EXIT_TIMEOUT), 0, &r);

    // The read-only mount did not disturb the writer.
    fs::write(a.p("after.txt"), b"still writable").unwrap();
    assert_exit(a.unmount(EXIT_TIMEOUT), 0, &a);
}

/// Poll `access(W_OK)` until the mount reports EROFS.
fn wait_read_only(m: &Mount) {
    let path = std::ffi::CString::new(m.mnt.as_os_str().as_encoded_bytes()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let r = unsafe { libc::access(path.as_ptr(), libc::W_OK) };
        if r != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EROFS) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "mount did not turn read-only; stderr:\n{}",
            m.stderr()
        );
        sleep(Duration::from_millis(100));
    }
}

#[test]
#[ignore]
fn force_takes_over_first_goes_readonly() {
    let s = Scratch::new();
    // Lease 3 s: renewed every second, so the takeover is noticed quickly.
    let mut a = Mount::start(&s, mount_args("a", "state-a", &["--lease", "3s"]));
    fs::write(a.p("one.txt"), b"one").unwrap();

    let mut b = Mount::start(&s, mount_args("b", "state-b", &["--force"]));
    assert_eq!(fs::read(b.p("one.txt")).unwrap(), b"one");

    wait_read_only(&a);
    assert_eq!(errno(fs::write(a.p("two.txt"), b"two")), Some(libc::EROFS));
    assert_eq!(errno(fs::create_dir(a.p("dir"))), Some(libc::EROFS));
    assert_eq!(fs::read(a.p("one.txt")).unwrap(), b"one", "still readable");

    fs::write(b.p("from-b.txt"), b"b").unwrap();
    assert_exit(b.unmount(EXIT_TIMEOUT), 0, &b);
    // A had nothing unsaved: clean exit, no recovery file.
    assert_exit(a.unmount(EXIT_TIMEOUT), 0, &a);
    assert!(!s.recovery_file("state-a").exists());

    let mut c = Mount::start(&s, mount_args("c", "state-a", &[]));
    assert_eq!(fs::read(c.p("from-b.txt")).unwrap(), b"b");
    assert!(!c.p("two.txt").exists());
    assert_exit(c.unmount(EXIT_TIMEOUT), 0, &c);
}

#[test]
#[ignore]
fn expired_lease_taken_over() {
    let s = Scratch::new();
    let mut a = Mount::start(&s, mount_args("a", "state", &["--lease", "3s"]));
    {
        let mut f = fs::File::create(a.p("saved.txt")).unwrap();
        f.write_all(b"synced").unwrap();
        f.sync_all().unwrap();
    }
    a.signal(libc::SIGKILL);
    a.wait_exit(EXIT_TIMEOUT);
    drop(a);
    assert!(
        lock_record().is_some(),
        "the killed writer still holds the lease"
    );

    // Still held: refused without --force.
    let mut b = Mount::spawn(&s, mount_args("b", "state", &[]));
    assert_exit(b.wait_exit(EXIT_TIMEOUT), 1, &b);

    sleep(Duration::from_secs(4));
    let mut b = Mount::start(&s, mount_args("b", "state", &[]));
    assert_eq!(fs::read(b.p("saved.txt")).unwrap(), b"synced");
    fs::write(b.p("new.txt"), b"writable").unwrap();
    assert_exit(b.unmount(EXIT_TIMEOUT), 0, &b);
}

#[test]
#[ignore]
fn server_down_at_unmount_writes_recovery_then_applied() {
    let s = Scratch::new();
    let rec = s.recovery_file("state");
    let mut m = Mount::start(&s, mount_args("mnt", "state", &["--flush-interval", "60s"]));
    fs::write(m.p("committed.txt"), b"on close").unwrap(); // flushed on close
    fs::create_dir(m.p("pending")).unwrap(); // not flushed yet
    std::os::unix::fs::symlink("../committed.txt", m.p("pending/link")).unwrap();

    let paused = Paused::new();
    // The final flush retries for 30 s, then the recovery file is written;
    // releasing the lease fails too.
    let st = m.unmount(Duration::from_secs(120));
    assert_exit(st, 1, &m);
    assert!(
        rec.is_file(),
        "recovery file written; stderr:\n{}",
        m.stderr()
    );
    assert_eq!(
        fs::metadata(&rec).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(m.stderr().contains("recovery file"), "{}", m.stderr());
    drop(paused);

    // The lease was not released: take it over; the recovery file applies.
    let mut m = Mount::start(&s, mount_args("mnt", "state", &["--force"]));
    assert_eq!(
        fs::read_link(m.p("pending/link")).unwrap(),
        PathBuf::from("../committed.txt")
    );
    assert_eq!(fs::read(m.p("committed.txt")).unwrap(), b"on close");
    assert!(!rec.exists(), "recovery file removed once applied");
    assert_exit(m.unmount(EXIT_TIMEOUT), 0, &m);

    let mut m = Mount::start(&s, mount_args("mnt", "state", &["--read-only"]));
    assert!(
        m.p("pending/link").symlink_metadata().is_ok(),
        "recovered changes committed"
    );
    assert_exit(m.unmount(EXIT_TIMEOUT), 0, &m);
}

/// An fsync stuck on an unreachable server does not stall the rest of the
/// mount: lookups, reads, writes and directory listings still answer. Once
/// that fsync fails, closing the file fails too, for each descriptor.
#[test]
#[ignore]
fn mount_stays_responsive_while_fsync_waits_on_dns() {
    let s = Scratch::new();
    // The default lease: a renewal falls inside the pause, times out, and is
    // applied once BIND resumes; the mount must recognise that late value as
    // its own lease rather than turn read-only.
    let mut m = Mount::start(&s, mount_args("mnt", "state", &["--flush-interval", "60s"]));
    fs::write(m.p("old.txt"), b"committed").unwrap();
    // Declared before the switch so that, if an assertion fails, BIND is
    // unpaused before these files are closed.
    let mut meanwhile = None;
    let mut dup_slot: Option<fs::File>;
    let mut dns = DnsSwitch::new();

    let mut f = fs::File::create(m.p("synced.txt")).unwrap();
    // A second descriptor for the same open file (same FUSE file handle).
    dup_slot = Some(f.try_clone().unwrap());
    dns.pause();
    f.write_all(b"fsync while the server is down").unwrap();
    // The syncer hands `f` back so the two closes happen in a known order.
    let syncer = std::thread::spawn(move || {
        let r = f.sync_all();
        (r, f)
    });
    sleep(Duration::from_millis(1500)); // the fsync is waiting on DNS; kernel caches expired
    if syncer.is_finished() {
        let (r, _f) = syncer.join().unwrap();
        panic!("fsync should be waiting on the paused server, but returned {r:?}");
    }

    let t = Instant::now();
    assert_eq!(fs::read(m.p("old.txt")).unwrap(), b"committed");
    // Kept open: closing it would (by design) wait for its own flush.
    let file = meanwhile.insert(fs::File::create(m.p("meanwhile.txt")).unwrap());
    file.write_all(b"written meanwhile").unwrap();
    let names: Vec<_> = fs::read_dir(m.p(""))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(names.iter().any(|n| n == "old.txt"), "{names:?}");
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "mount stalled behind the fsync: {:?}",
        t.elapsed()
    );

    // Still paused: the fsync times out with EIO, and closing the file after
    // that failed fsync must not report success for the uncommitted data.
    let (r, f) = syncer.join().unwrap();
    assert_eq!(
        r.as_ref().map_err(|e| e.raw_os_error()),
        Err(Some(libc::EIO)),
        "{r:?}"
    );
    assert_eq!(
        close_fd(f),
        (-1, Some(libc::EIO)),
        "close after a failed fsync must fail too"
    );
    // ...and so must a close of another descriptor after that failed close.
    assert_eq!(
        close_fd(dup_slot.take().unwrap()),
        (-1, Some(libc::EIO)),
        "a failed close must not clear the next one"
    );
    dns.unpause();
    drop(meanwhile);
    assert_exit(m.unmount(EXIT_TIMEOUT), 0, &m);

    let mut m = Mount::start(&s, mount_args("mnt", "state", &["--read-only"]));
    assert_eq!(
        fs::read(m.p("synced.txt")).unwrap(),
        b"fsync while the server is down"
    );
    assert_eq!(
        fs::read(m.p("meanwhile.txt")).unwrap(),
        b"written meanwhile"
    );
    assert_exit(m.unmount(EXIT_TIMEOUT), 0, &m);
}

/// `close` through libc, so its error is not lost: (return code, errno).
fn close_fd(f: fs::File) -> (i32, Option<i32>) {
    let rc = unsafe { libc::close(std::os::fd::IntoRawFd::into_raw_fd(f)) };
    (
        rc,
        if rc == 0 {
            None
        } else {
            std::io::Error::last_os_error().raw_os_error()
        },
    )
}

/// Closing a file whose data an fsync already committed returns at once,
/// even while other files have unsaved changes and the server is down.
#[test]
#[ignore]
fn close_after_fsync_does_not_wait_for_other_files() {
    let s = Scratch::new();
    let mut m = Mount::start(&s, mount_args("mnt", "state", &["--flush-interval", "60s"]));
    let mut other = None;
    let mut dns = DnsSwitch::new();
    let mut synced = fs::File::create(m.p("synced.txt")).unwrap();
    synced.write_all(b"committed by fsync").unwrap();
    synced.sync_all().unwrap();
    let file = other.insert(fs::File::create(m.p("other.txt")).unwrap());

    dns.pause();
    file.write_all(b"unsaved while the server is down").unwrap();
    let t = Instant::now();
    assert_eq!(close_fd(synced), (0, None));
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "close waited on other files' commit: {:?}",
        t.elapsed()
    );
    dns.unpause();
    drop(other); // flushed now that the server is back
    assert_exit(m.unmount(EXIT_TIMEOUT), 0, &m);

    let mut m = Mount::start(&s, mount_args("mnt", "state", &["--read-only"]));
    assert_eq!(fs::read(m.p("synced.txt")).unwrap(), b"committed by fsync");
    assert_eq!(
        fs::read(m.p("other.txt")).unwrap(),
        b"unsaved while the server is down"
    );
    assert_exit(m.unmount(EXIT_TIMEOUT), 0, &m);
}

#[test]
#[ignore]
fn recovery_conflict_and_extract() {
    let s = Scratch::new();
    let mut a = Mount::start(
        &s,
        mount_args(
            "a",
            "state-a",
            &["--lease", "3s", "--flush-interval", "60s"],
        ),
    );
    fs::write(a.p("base.txt"), b"base").unwrap(); // committed on close
    fs::create_dir(a.p("unsaved")).unwrap();
    std::os::unix::fs::symlink("../base.txt", a.p("unsaved/link")).unwrap();

    // B takes over and moves `_root` on; A's changes can no longer be committed.
    let mut b = Mount::start(&s, mount_args("b", "state-b", &["--force"]));
    fs::write(b.p("from-b.txt"), b"b").unwrap();
    assert_exit(b.unmount(EXIT_TIMEOUT), 0, &b);
    assert_exit(a.unmount(EXIT_TIMEOUT), 1, &a);
    let rec = s.recovery_file("state-a");
    assert!(
        rec.is_file(),
        "A wrote a recovery file; stderr:\n{}",
        a.stderr()
    );

    // The next mount with A's state finds `_root` moved: conflict, file kept aside.
    let mut c = Mount::start(&s, mount_args("c", "state-a", &[]));
    assert!(
        c.stderr().contains("conflict") || c.stderr().contains("not applied"),
        "{}",
        c.stderr()
    );
    assert!(c.p("from-b.txt").is_file());
    assert!(!c.p("unsaved").exists(), "conflicting changes not applied");
    assert_exit(c.unmount(EXIT_TIMEOUT), 0, &c);
    assert!(!rec.exists());
    let conflict: Vec<PathBuf> = fs::read_dir(rec.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("fs.test.recovery.conflict-")
        })
        .collect();
    assert_eq!(conflict.len(), 1, "{conflict:?}");

    // `recover` materializes A's tree.
    let out = s.dir.path().join("out");
    let r = Command::new(BIN)
        .arg("recover")
        .arg(&conflict[0])
        .arg(&out)
        .args(["--server", SERVER, "--zone", ZONE, "--key-file", KEY])
        .env_remove("RUST_LOG")
        .output()
        .unwrap();
    assert!(
        r.status.success(),
        "recover failed: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(fs::read(out.join("base.txt")).unwrap(), b"base");
    assert_eq!(
        fs::read_link(out.join("unsaved/link")).unwrap(),
        PathBuf::from("../base.txt")
    );
    assert!(!out.join("from-b.txt").exists());
    // Extracting again into the non-empty directory is refused.
    let again = Command::new(BIN)
        .arg("recover")
        .arg(&conflict[0])
        .arg(&out)
        .args(["--server", SERVER, "--zone", ZONE, "--key-file", KEY])
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(1));
}

#[test]
#[ignore]
fn bad_key_mount_fails_cleanly() {
    let s = Scratch::new();
    let key = fs::read_to_string(KEY).unwrap();
    // Same key name and algorithm, different secret.
    let start = key.find("secret \"").expect("secret in key file") + "secret \"".len();
    let end = start + key[start..].find('"').unwrap();
    let wrong = format!(
        "{}{}{}",
        &key[..start],
        "d3JvbmcgYnV0IHZhbGlkIGJhc2U2NCBzZWNyZXQ=",
        &key[end..]
    );
    let bad = s.dir.path().join("bad.key");
    fs::write(&bad, wrong).unwrap();
    let bad = bad.to_str().unwrap().to_string();

    for extra in [vec![], vec!["--read-only"]] {
        let mut args = vec!["--key-file", bad.as_str()];
        args.extend(extra);
        let mut m = Mount::spawn(&s, mount_args("mnt", "state", &args));
        let st = m.wait_exit(EXIT_TIMEOUT);
        assert_exit(st, 1, &m);
        let err = m.stderr();
        assert_eq!(err.trim_end().lines().count(), 1, "one line: {err}");
        assert!(!err.contains("panicked"), "{err}");
        assert!(!is_mounted(&m.mnt));
    }
    assert_eq!(lock_record(), None);

    // A missing key file too.
    let mut m = Mount::spawn(
        &s,
        mount_args("mnt", "state", &["--key-file", "/nonexistent/dnsfs.key"]),
    );
    assert_exit(m.wait_exit(EXIT_TIMEOUT), 1, &m);
    assert_eq!(m.stderr().trim_end().lines().count(), 1, "{}", m.stderr());
}

#[test]
fn usage_errors_exit_2() {
    for args in [
        vec!["mount"],
        vec![
            "mount",
            "/tmp",
            "--server",
            SERVER,
            "--zone",
            ZONE,
            "--key-file",
            KEY,
            "--lease",
            "soon",
        ],
        vec![
            "mount",
            "/tmp",
            "--server",
            SERVER,
            "--zone",
            ZONE,
            "--key-file",
            KEY,
            "--flush-interval",
            "0s",
        ],
        vec!["bogus"],
    ] {
        let out = Command::new(BIN).args(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let out = Command::new(BIN).arg("--help").output().unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("mount") && help.contains("recover"), "{help}");
}
