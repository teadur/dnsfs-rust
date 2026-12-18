mod inode;
mod fs;
#[allow(dead_code)]
mod store;
use log::info;
use std::env;
use std::collections::BTreeMap;
use fuser::MountOption;
use fs::TreeFilesystem;

fn main() {
    env_logger::init();
    let mut data = BTreeMap::new();
    data.insert("/foo".to_string(), "bar".to_string());
    data.insert("/answer".to_string(), "42".to_string());

    let mountpoint = match env::args().nth(1) {
        Some(path) => path,
        None => {
            info!("Usage: {} <MOUNTPOINT>", env::args().nth(0).unwrap());
            return;
        }
    };

    info!("Mount point set to {}", &mountpoint);
    let fs = TreeFilesystem::new(&data, &mountpoint);

    let mut options = Vec::new();
    options.push(MountOption::FSName("jakefs".to_string()));
    options.push(MountOption::AutoUnmount);
    //options.push(MountOption::Suid);
    options.push(MountOption::AllowOther);

    let ret = fuser::mount2(fs, &mountpoint, &options);
    if let Err(e) = ret {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            info!("Permission Denied: add 'user_allow_other' in fuse.conf");
            std::process::exit(1);
        }
    }
}
