mod fs;
mod inode;
mod mount;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use dnsfs_rs::dns::{parse_key_file, DnsClient};
use dnsfs_rs::recovery;
use mount::{run_mount, MountOptions};

/// A FUSE filesystem stored in a DNS zone (TXT records, TSIG-signed RFC 2136 updates).
#[derive(Parser)]
#[command(name = "dnsfs-rs", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// Where the zone lives and how to authenticate.
#[derive(Args)]
struct Conn {
    /// Primary DNS server: host or host:port (port 53 by default).
    #[arg(long)]
    server: String,
    /// The zone holding the filesystem, e.g. fs.example.org.
    #[arg(long)]
    zone: String,
    /// TSIG key file in BIND format (key "name" { algorithm ...; secret "..."; };).
    #[arg(long)]
    key_file: PathBuf,
}

#[derive(Subcommand)]
enum Cmd {
    /// Mount the zone's filesystem and serve it until unmounted.
    Mount {
        mountpoint: PathBuf,
        #[command(flatten)]
        conn: Conn,
        /// Mount read-only (no lease; works while another host writes).
        #[arg(long)]
        read_only: bool,
        /// Take the write lease even if another mount holds it (that mount turns read-only).
        #[arg(long)]
        force: bool,
        /// Commit changes at most this often (e.g. 5s, 500ms, 2m).
        #[arg(long, default_value = "5s", value_parser = parse_flush_interval)]
        flush_interval: Duration,
        /// Write lease length, renewed every third of it (at least 3s).
        #[arg(long, default_value = "60s", value_parser = parse_lease)]
        lease: Duration,
        /// Let other users access the mount (needs user_allow_other in /etc/fuse.conf).
        #[arg(long)]
        allow_other: bool,
    },
    /// Write the tree saved in a recovery file out as plain files.
    Recover {
        /// The recovery file (e.g. ~/.local/state/dnsfs/<zone>.recovery.conflict-<ts>).
        file: PathBuf,
        /// Output directory (must be empty or not exist).
        out_dir: PathBuf,
        #[command(flatten)]
        conn: Conn,
    },
}

/// `<number><unit>` with unit `ms`, `s`, `m` or `h`; a bare number is seconds.
fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid duration {s:?} (use e.g. 5s, 500ms, 2m)"))?;
    let ms = match unit {
        "ms" => Some(n),
        "" | "s" => n.checked_mul(1000),
        "m" => n.checked_mul(60_000),
        "h" => n.checked_mul(3_600_000),
        _ => {
            return Err(format!(
                "invalid duration unit in {s:?} (use ms, s, m or h)"
            ))
        }
    };
    ms.map(Duration::from_millis)
        .ok_or_else(|| format!("duration {s:?} is too long"))
}

fn parse_flush_interval(s: &str) -> Result<Duration, String> {
    let d = parse_duration(s)?;
    if d.is_zero() {
        return Err("the flush interval must be positive".into());
    }
    Ok(d)
}

fn parse_lease(s: &str) -> Result<Duration, String> {
    let d = parse_duration(s)?;
    // Renewed every lease/3 (at least every second), and stored in whole seconds.
    if d < Duration::from_secs(3) {
        return Err("the lease must be at least 3s".into());
    }
    if d > Duration::from_secs(86_400) {
        return Err("the lease must be at most 24h".into());
    }
    Ok(d)
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let code = match Cli::parse().cmd {
        Cmd::Mount {
            mountpoint,
            conn,
            read_only,
            force,
            flush_interval,
            lease,
            allow_other,
        } => {
            // Absolute, so the signal thread can find it in mountinfo.
            let mountpoint = std::fs::canonicalize(&mountpoint).unwrap_or(mountpoint);
            signals::install(mountpoint.clone());
            run_mount(MountOptions {
                mountpoint,
                server: conn.server,
                zone: conn.zone,
                key_file: conn.key_file,
                read_only,
                force,
                flush_interval,
                lease,
                allow_other,
            })
        }
        Cmd::Recover {
            file,
            out_dir,
            conn,
        } => recover(&file, &out_dir, &conn),
    };
    std::process::exit(code);
}

/// `dnsfs-rs recover`: extract a recovery file; objects it does not carry are
/// read from the zone. Writes nothing to DNS.
fn recover(file: &Path, out: &Path, conn: &Conn) -> i32 {
    let f = match recovery::read(file) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("dnsfs: cannot read recovery file {}: {e}", file.display());
            return 1;
        }
    };
    let norm = |z: &str| z.trim_end_matches('.').to_ascii_lowercase();
    if norm(&f.zone) != norm(&conn.zone) {
        eprintln!(
            "dnsfs: {} belongs to zone {}, not {}",
            file.display(),
            f.zone,
            conn.zone
        );
        return 1;
    }
    let key = match std::fs::read_to_string(&conn.key_file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!(
                "dnsfs: cannot read key file {}: {e}",
                conn.key_file.display()
            );
            return 1;
        }
    };
    let client =
        match parse_key_file(&key).and_then(|k| DnsClient::new(&conn.server, &conn.zone, k)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("dnsfs: {e}");
                return 1;
            }
        };
    match recovery::extract(&f, &client, out) {
        Ok(()) => {
            eprintln!("dnsfs: extracted {} to {}", file.display(), out.display());
            0
        }
        Err(e) => {
            eprintln!("dnsfs: extracting {} failed: {e}", file.display());
            1
        }
    }
}

/// SIGINT/SIGTERM handling for `mount`: the first signal unmounts the
/// filesystem (`fusermount3 -u`), so the FUSE session ends and `destroy` runs
/// the final flush, writes a recovery file if needed and releases the lease;
/// the process then exits with the mount's exit code. If the unmount fails
/// (busy), a second signal exits at once after a lazy unmount, abandoning
/// unsaved changes. A signal that arrives before the filesystem is mounted
/// exits at once (a lease taken during startup then expires on its own).
mod signals {
    use super::*;

    pub fn install(mountpoint: PathBuf) {
        // Block the signals in this thread before any other thread exists
        // (all threads inherit the mask), then take them with sigwait.
        // Child processes get a clean mask from std::process::Command.
        let set = unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGINT);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            set
        };
        std::thread::spawn(move || handle(set, &mountpoint));
    }

    fn handle(set: libc::sigset_t, mountpoint: &Path) {
        let mut requested = false;
        loop {
            let mut sig: libc::c_int = 0;
            if unsafe { libc::sigwait(&set, &mut sig) } != 0 {
                continue;
            }
            let name = if sig == libc::SIGINT {
                "SIGINT"
            } else {
                "SIGTERM"
            };
            if requested {
                eprintln!("dnsfs: {name} again: exiting without a clean unmount; unsaved changes are lost");
                let _ = fusermount(&["-uz"], mountpoint);
                std::process::exit(1);
            }
            if !is_mounted(mountpoint) {
                eprintln!("dnsfs: {name} before the filesystem was mounted; exiting");
                std::process::exit(1);
            }
            log::info!("{name}: unmounting {}", mountpoint.display());
            requested = true;
            if let Err(e) = fusermount(&["-u"], mountpoint) {
                eprintln!(
                    "dnsfs: unmounting {} failed: {e}; retry the unmount, or send the signal again to exit \
                     without saving",
                    mountpoint.display()
                );
            }
        }
    }

    /// Run `fusermount3 <args> <mountpoint>`, falling back to `fusermount`.
    fn fusermount(args: &[&str], mountpoint: &Path) -> Result<(), String> {
        let mut last = String::new();
        for prog in ["fusermount3", "fusermount"] {
            match Command::new(prog).args(args).arg(mountpoint).output() {
                Ok(o) if o.status.success() => return Ok(()),
                Ok(o) => return Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
                Err(e) => last = format!("{prog}: {e}"),
            }
        }
        Err(last)
    }

    /// True if a FUSE filesystem is mounted at `mountpoint` (/proc/self/mountinfo).
    fn is_mounted(mountpoint: &Path) -> bool {
        let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
            return true;
        };
        let want = mountpoint.to_string_lossy();
        info.lines().any(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let fstype = f.iter().position(|x| *x == "-").and_then(|i| f.get(i + 1));
            f.len() > 4 && unescape(f[4]) == want && fstype.is_some_and(|t| t.starts_with("fuse"))
        })
    }

    /// Undo mountinfo's octal escapes (`\040` for a space, etc.).
    fn unescape(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'\\'
                && i + 3 < b.len()
                && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
            {
                out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
                i += 4;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn mountinfo_unescape() {
            assert_eq!(super::unescape(r"/tmp/a\040b\134c"), "/tmp/a b\\c");
            assert_eq!(super::unescape(r"/x\04"), r"/x\04");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("5s"), Ok(Duration::from_secs(5)));
        assert_eq!(parse_duration("500ms"), Ok(Duration::from_millis(500)));
        assert_eq!(parse_duration("2m"), Ok(Duration::from_secs(120)));
        assert_eq!(parse_duration("1h"), Ok(Duration::from_secs(3600)));
        assert_eq!(parse_duration("7"), Ok(Duration::from_secs(7)));
        for bad in ["", "s", "5x", "-1s", "1.5s", "5 s", "99999999999999999999h"] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
        assert!(parse_flush_interval("0s").is_err());
        assert_eq!(parse_flush_interval("1s"), Ok(Duration::from_secs(1)));
        assert!(parse_lease("2s").is_err());
        assert_eq!(parse_lease("3s"), Ok(Duration::from_secs(3)));
        assert!(parse_lease("25h").is_err());
    }

    #[test]
    fn cli_parses() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let c = Cli::try_parse_from([
            "dnsfs-rs",
            "mount",
            "/mnt",
            "--server",
            "ns:5353",
            "--zone",
            "fs.test",
            "--key-file",
            "k",
            "--lease",
            "3s",
        ])
        .unwrap();
        match c.cmd {
            Cmd::Mount {
                flush_interval,
                lease,
                read_only,
                force,
                allow_other,
                conn,
                ..
            } => {
                assert_eq!(flush_interval, Duration::from_secs(5));
                assert_eq!(lease, Duration::from_secs(3));
                assert!(!read_only && !force && !allow_other);
                assert_eq!(conn.server, "ns:5353");
            }
            Cmd::Recover { .. } => panic!("expected mount"),
        }
    }
}
