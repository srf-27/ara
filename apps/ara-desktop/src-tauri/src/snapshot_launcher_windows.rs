use ara_client::ipc::SnapshotClient;
use std::{
    fs::{self, File},
    io::{self, Read},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const BIN: &str = "ara-client.exe";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const READY_TIMEOUT: Duration = Duration::from_secs(3);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
const REAP_TIMEOUT: Duration = Duration::from_millis(250);

fn denied(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

fn installed_client(desktop: &Path) -> io::Result<PathBuf> {
    let directory = desktop
        .parent()
        .filter(|p| p.is_absolute())
        .ok_or_else(|| denied("no trusted Ara installation directory"))?;
    // Never search PATH: only accept a regular PE binary installed beside ara-desktop.
    let candidate = directory.join(BIN);
    let meta = fs::symlink_metadata(&candidate)?;
    if !meta.file_type().is_file() {
        return Err(denied("untrusted Ara client executable"));
    }
    let mut magic = [0u8; 2];
    File::open(&candidate)?.read_exact(&mut magic)?;
    if magic != *b"MZ" {
        return Err(denied("the installed Ara client is not a native PE binary"));
    }
    Ok(candidate)
}

fn wait_ready<R: Read + Send + 'static>(mut reader: R, timeout: Duration) -> io::Result<()> {
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("ara-ready-wait".into())
        .spawn(move || {
            let mut buf = [0u8; 2];
            let outcome = match reader.read(&mut buf) {
                Ok(1) if buf[0] == 0x01 => Ok(()),
                Ok(0) => Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Ara service closed before readiness",
                )),
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Ara service readiness",
                )),
                Err(err) => Err(err),
            };
            let _ = tx.send(outcome);
        })?;
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Ara service readiness deadline",
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Ara service readiness watcher terminated",
        )),
    }
}

pub(super) struct OwnedService {
    stdin: Option<ChildStdin>,
    process: Child,
}

impl OwnedService {
    pub(super) fn start() -> io::Result<(Self, SnapshotClient)> {
        let client_exe = installed_client(&std::env::current_exe()?)?;
        let mut child = Command::new(client_exe)
            .args(["snapshot-serve", "--parent-pid"])
            .arg(std::process::id().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;

        let stdin = child.stdin.take();
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| denied("missing Ara service readiness channel"))?;
        let mut owned = Self {
            stdin,
            process: child,
        };

        wait_ready(stdout, READY_TIMEOUT)?;
        let snapshot = SnapshotClient::pin(owned.process.id())?;
        if owned.process.try_wait()?.is_some() {
            return Err(denied("launched Ara service already exited"));
        }
        Ok((owned, snapshot))
    }

    fn wait_bounded(&mut self, time: Duration) -> bool {
        let deadline = Instant::now() + time;
        loop {
            match self.process.try_wait() {
                Ok(Some(_)) => return true,
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return true,
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for OwnedService {
    fn drop(&mut self) {
        // Closing stdin asks the foreground service to exit gracefully and drop its pipe.
        drop(self.stdin.take());
        if !self.wait_bounded(STOP_TIMEOUT) {
            let _ = self.process.kill();
            self.wait_bounded(REAP_TIMEOUT);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn installed_client_requires_regular_pe_sibling() {
        let dir = std::env::temp_dir().join(format!("ara-desktop-win-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let desktop = dir.join("ara-desktop.exe");

        assert!(installed_client(&desktop).is_err());

        let sibling = dir.join(BIN);
        fs::write(&sibling, b"@echo off\r\n").expect("write fake script");
        assert_eq!(
            installed_client(&desktop).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        fs::write(&sibling, b"MZ\x90\x00").expect("write PE header");
        assert_eq!(installed_client(&desktop).unwrap(), sibling);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wait_ready_accepts_only_single_0x01_byte() {
        assert!(wait_ready(Cursor::new(vec![0x01]), Duration::from_secs(1)).is_ok());
        assert_eq!(
            wait_ready(Cursor::new(Vec::<u8>::new()), Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            wait_ready(Cursor::new(vec![0x02]), Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            wait_ready(Cursor::new(vec![0x01, 0x02]), Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
