#![cfg(all(target_os = "linux", not(target_env = "ohos")))]

use ara_platform::batch_bench::LinuxQueue;
use std::{
    env, fs,
    io::{self, ErrorKind},
    thread,
    time::Duration,
};

fn require_lab_binding() -> io::Result<()> {
    let net = fs::read_link("/proc/thread-self/ns/net")?;
    let mnt = fs::read_link("/proc/thread-self/ns/mnt")?;
    let expected = format!("{},{}", net.display(), mnt.display());
    if env::var("ARA_TUN_LIFECYCLE_LAB").ok().as_deref() != Some(expected.as_str()) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "pre-provisioned lab's net and mount namespace binding required",
        ));
    }
    Ok(())
}

fn observe_idle(queue: LinuxQueue) -> io::Result<()> {
    let result = queue.run(|port| match port.read(Duration::from_millis(100)) {
        Err(e) if e.kind() == ErrorKind::TimedOut => Ok(true),
        // Port uses EOF for a dropped worker channel. Only run's own error
        // can establish device EOF; the driver must not forward this result.
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
        Ok(_) => Err(io::Error::new(
            ErrorKind::InvalidData,
            "unexpected traffic in the idle TUN lab",
        )),
    });
    if matches!(&result, Err(e) if e.kind() == ErrorKind::UnexpectedEof) {
        eprintln!("native_reader_eof=OBSERVED; lifecycle=FAIL");
    }
    if !result? {
        return Err(io::Error::other("reader channel closed without device EOF"));
    }
    Ok(())
}

fn run_generation() -> io::Result<()> {
    require_lab_binding()?;
    // Keep the platform's node and namespace preflight in the only opener.
    let [first, second]: [LinuxQueue; 2] = LinuxQueue::open(2, false)?
        .try_into()
        .map_err(|_| io::Error::other("expected two native queues"))?;
    if first.name()? != second.name()?
        || first.offloads() != (false, false)
        || second.offloads() != (false, false)
    {
        return Err(io::Error::other("unexpected device pairing or offloads"));
    }

    thread::scope(|s| {
        let first = thread::Builder::new().spawn_scoped(s, || observe_idle(first))?;
        let second = observe_idle(second);
        first
            .join()
            .map_err(|_| io::Error::other("queue panic"))??;
        second
    })
}

#[test]
#[ignore = "requires an explicitly authorized, pre-provisioned Linux TUN lab"]
fn native_linux_tun_lifecycle() -> io::Result<()> {
    // Both owned handles are released before starting the second generation.
    run_generation()?;
    run_generation()?;
    println!(
        "native_tun_lifecycle=PASS queues_per_generation=2 generations=2 \
         traffic=NOT_RUN native_eof_recovery=NOT_RUN physical_gate=NOT_RUN"
    );
    Ok(())
}
