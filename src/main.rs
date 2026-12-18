mod fs;
mod inode;
mod mount;

use std::path::PathBuf;
use std::time::Duration;

use mount::{run_mount, MountOptions};

/// Temporary argument parsing (Task 7 replaces it with the clap CLI):
/// `dnsfs-rs <mountpoint> <server> <zone> <key-file> [--read-only] [--force]
/// [--allow-other] [--flush-interval SECS] [--lease SECS]`.
fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let usage = "usage: dnsfs-rs <mountpoint> <server> <zone> <key-file> [--read-only] [--force] \
                 [--allow-other] [--flush-interval SECS] [--lease SECS]";
    let mut positional = Vec::new();
    let mut opts = MountOptions {
        mountpoint: PathBuf::new(),
        server: String::new(),
        zone: String::new(),
        key_file: PathBuf::new(),
        read_only: false,
        force: false,
        flush_interval: Duration::from_secs(5),
        lease: Duration::from_secs(60),
        allow_other: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut secs = |name: &str| -> Duration {
            match args.next().and_then(|v| v.parse::<u64>().ok()).filter(|s| *s > 0) {
                Some(s) => Duration::from_secs(s),
                None => {
                    eprintln!("dnsfs: {name} needs a positive number of seconds\n{usage}");
                    std::process::exit(2);
                }
            }
        };
        match a.as_str() {
            "--read-only" => opts.read_only = true,
            "--force" => opts.force = true,
            "--allow-other" => opts.allow_other = true,
            "--flush-interval" => opts.flush_interval = secs("--flush-interval"),
            "--lease" => opts.lease = secs("--lease"),
            _ if a.starts_with("--") => {
                eprintln!("dnsfs: unknown option {a}\n{usage}");
                std::process::exit(2);
            }
            _ => positional.push(a),
        }
    }
    let [mountpoint, server, zone, key_file]: [String; 4] = match positional.try_into() {
        Ok(p) => p,
        Err(_) => {
            eprintln!("{usage}");
            std::process::exit(2);
        }
    };
    opts.mountpoint = mountpoint.into();
    opts.server = server;
    opts.zone = zone;
    opts.key_file = key_file.into();
    std::process::exit(run_mount(opts));
}
