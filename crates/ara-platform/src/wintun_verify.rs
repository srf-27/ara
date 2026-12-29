//! Verified `wintun.dll` resolution for Windows L3 TUN adapters (`IMP-04`).

use std::{
    fs,
    io::{self, ErrorKind, Read},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

pub const WINTUN_VERSION: &str = "0.14.1";
pub const WINTUN_ZIP_SHA256: &str =
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";
pub const WINTUN_AMD64_SHA256: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
pub const WINTUN_ARM64_SHA256: &str =
    "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80";
pub const WINTUN_X86_SHA256: &str =
    "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931";

pub fn expected_wintun_sha256_for_arch() -> io::Result<&'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(WINTUN_AMD64_SHA256)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(WINTUN_ARM64_SHA256)
    }
    #[cfg(target_arch = "x86")]
    {
        Ok(WINTUN_X86_SHA256)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")))]
    {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "unsupported CPU architecture for official Wintun DLL",
        ))
    }
}

fn sha256_hex_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Strictly resolves `<exe_dir>/wintun.dll` without searching CWD or `PATH`, rejecting
/// symlinks/reparse points, directories, and SHA-256 mismatches.
pub fn resolve_and_verify_wintun_in_dir(
    exe_dir: &Path,
    expected_sha256: &str,
) -> io::Result<PathBuf> {
    let path = exe_dir.join("wintun.dll");
    let meta = fs::symlink_metadata(&path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            io::Error::new(
                ErrorKind::NotFound,
                format!(
                    "missing verified wintun.dll next to executable ({}); reinstall Ara or run deploy/installer/fetch_wintun.ps1",
                    path.display()
                ),
            )
        } else {
            err
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "wintun.dll must be a regular non-symlink file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "wintun.dll cannot be a reparse point",
            ));
        }
    }
    let actual = sha256_hex_file(&path)?;
    if !actual.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "wintun.dll SHA-256 mismatch; refusing to load untrusted DLL",
        ));
    }
    Ok(path)
}

pub fn verified_wintun_dll_for_current_exe() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let exe_dir = exe.parent().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "executable path has no parent directory",
        )
    })?;
    let expected = expected_wintun_sha256_for_arch()?;
    resolve_and_verify_wintun_in_dir(exe_dir, expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imp04_wintun_verify_rejects_missing_tampered_and_symlink_and_accepts_pinned_hash() {
        let dir = std::env::temp_dir().join(format!(
            "ara-imp04-wintun-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        // Missing file rejected.
        let err = resolve_and_verify_wintun_in_dir(&dir, WINTUN_AMD64_SHA256).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);

        // Directory at wintun.dll path rejected.
        let dll = dir.join("wintun.dll");
        fs::create_dir(&dll).unwrap();
        let err = resolve_and_verify_wintun_in_dir(&dir, WINTUN_AMD64_SHA256).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        fs::remove_dir(&dll).unwrap();

        // Symlink rejected (on Unix always; on Windows if symlink creation is permitted).
        #[cfg(unix)]
        {
            let target = dir.join("real.dll");
            fs::write(&target, b"dummy").unwrap();
            std::os::unix::fs::symlink(&target, &dll).unwrap();
            let err = resolve_and_verify_wintun_in_dir(&dir, WINTUN_AMD64_SHA256).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
            fs::remove_file(&dll).unwrap();
        }

        // Tampered file rejected.
        let payload = b"synthetic-wintun-bytes-for-hash-check";
        fs::write(&dll, payload).unwrap();
        let err = resolve_and_verify_wintun_in_dir(&dir, WINTUN_AMD64_SHA256).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        // Exact matching SHA-256 accepted.
        let digest = Sha256::digest(payload);
        let mut expected = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut expected, "{b:02x}");
        }
        let ok = resolve_and_verify_wintun_in_dir(&dir, &expected).unwrap();
        assert_eq!(ok, dll);

        let _ = fs::remove_dir_all(&dir);
    }
}
