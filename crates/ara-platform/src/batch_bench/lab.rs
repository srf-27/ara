//! Fail closed before tun-rs can attempt to create /dev/net/tun.
use std::{
    io::{self, ErrorKind},
    path::Path,
};

const NODE: &str = "/dev/net/tun";

fn require_pinned_mount(info: &str) -> io::Result<()> {
    let mut matches = info.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        (fields.nth(4)? == NODE).then_some(fields)
    });
    let Some(mut mount) = matches.next() else {
        return Err(ErrorKind::PermissionDenied.into());
    };
    let options = mount.next().unwrap_or_default();
    // No stacked mounts, peer groups or propagation masters. Require a read-only
    // file mount, not just an inherited /dev directory in a new mount namespace.
    if matches.next().is_some()
        || mount.next() != Some("-")
        || mount.count() != 3
        || !options.split(',').any(|s| s == "ro")
        || options.split(',').any(|s| matches!(s, "rw" | "nodev"))
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn require_device(path: &Path) -> io::Result<()> {
    let net = path.parent().ok_or(ErrorKind::InvalidInput)?;
    let dev = net.parent().ok_or(ErrorKind::InvalidInput)?;
    for dir in [dev, net] {
        if !dir.symlink_metadata()?.is_dir() {
            return Err(ErrorKind::InvalidData.into());
        }
    }
    let node = path.symlink_metadata()?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        // Linux dev_t encoding for this low major/minor pair.
        if node.file_type().is_char_device() && node.rdev() == ((10 << 8) | 200) {
            return Ok(());
        }
    }
    Err(io::Error::new(
        ErrorKind::InvalidData,
        format!(
            "expected existing TUN character device 10:200, got {:?}",
            node.file_type()
        ),
    ))
}

#[cfg(target_os = "linux")]
pub(super) fn preflight() -> io::Result<()> {
    use std::{env, fs};
    if !matches!(env::var("ARA_TUN_LAB").as_deref(), Ok("isolated")) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    for ns in ["net", "mnt"] {
        let ours = fs::read_link(format!("/proc/thread-self/ns/{ns}"))?;
        if ours == fs::read_link(format!("/proc/1/ns/{ns}"))? {
            return Err(ErrorKind::PermissionDenied.into());
        }
    }
    require_pinned_mount(&fs::read_to_string("/proc/thread-self/mountinfo")?)?;
    require_device(Path::new(NODE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_private_read_only_device_mount_is_accepted() {
        let valid = "1 2 0:5 /net/tun /dev/net/tun ro,nosuid - devtmpfs devtmpfs rw";
        require_pinned_mount(valid).unwrap();
        for info in [
            String::new(),
            valid.replace("devtmpfs devtmpfs rw", ""),
            valid.replace("/dev/net/tun", "/dev"),
            valid.replace("ro,", "rw,"),
            valid.replace("ro,", "ro,nodev,"),
            valid.replace(" - ", " shared:1 - "),
            valid.replace(" - ", " master:1 - "),
            format!("{valid}\n{valid}"),
        ] {
            assert!(require_pinned_mount(&info).is_err());
        }
    }

    #[test]
    fn missing_or_wrong_node_is_rejected_without_opening_it() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(
            require_device(&base.join("no-such-tun-node"))
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            require_device(&base.join("Cargo.toml")).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        #[cfg(target_os = "linux")]
        for path in ["/dev/null", "/proc/self/exe"] {
            assert!(require_device(Path::new(path)).is_err());
        }
    }
}
