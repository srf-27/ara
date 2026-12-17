//! S2-4 lab bridge. Run one pair per queue, never one thread per packet.
//! The driver owns traffic generation/validation. Returning from it interrupts this
//! device generation and discards queued work; observe delivery before returning.

use super::{PacketBuffer, TunDevice};
use std::{
    io::{self, ErrorKind},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread,
    time::Duration,
};

const BATCH: usize = 64;
const DEPTH: usize = 4;
const BACKOFF: Duration = Duration::from_millis(1);
const DRAIN: Duration = Duration::from_micros(200);

pub(super) fn may_drain(count: usize, elapsed: Duration) -> bool {
    count < BATCH && elapsed < DRAIN
}

type Batch = Vec<PacketBuffer>;

/// Bounded handoff to a controlled lab driver; neither channel can escape the run.
pub struct Port {
    incoming: Receiver<Batch>,
    outgoing: SyncSender<Batch>,
    mtu: usize,
}

impl Port {
    pub fn read(&self, timeout: Duration) -> io::Result<Vec<PacketBuffer>> {
        self.incoming
            .recv_timeout(timeout)
            .map_err(|err| match err {
                mpsc::RecvTimeoutError::Timeout => ErrorKind::TimedOut.into(),
                mpsc::RecvTimeoutError::Disconnected => ErrorKind::UnexpectedEof.into(),
            })
    }

    /// Enqueue an entire batch or none. Successful enqueue is not proof of delivery.
    pub fn try_write(&self, packets: &[PacketBuffer]) -> io::Result<()> {
        if packets.is_empty()
            || packets.len() > BATCH
            || packets.iter().any(|p| p.is_empty() || p.len() > self.mtu)
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.outgoing
            .try_send(packets.to_vec())
            .map_err(|err| match err {
                mpsc::TrySendError::Full(_) => ErrorKind::WouldBlock.into(),
                mpsc::TrySendError::Disconnected(_) => ErrorKind::BrokenPipe.into(),
            })
    }
}

struct OnDrop<F: FnMut()>(F);

impl<F: FnMut()> Drop for OnDrop<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

fn workers<T>(
    mtu: u16,
    interrupt: impl Fn() -> io::Result<()>,
    mut read: impl FnMut() -> io::Result<Batch> + Send,
    mut write: impl FnMut(Batch, &AtomicBool) -> io::Result<()> + Send,
    driver: impl FnOnce(&Port) -> io::Result<T>,
) -> io::Result<T> {
    let stopped = &AtomicBool::new(false);
    let stop = || stopped.store(true, Ordering::Release);
    // Retire the generation exactly once, after both joins. An event can latch
    // even if its first wake failed, so no worker may depend on that wake.
    let mut retired = Ok(());
    let retire = OnDrop(|| retired = interrupt());
    let result = thread::scope(|scope| {
        let (tx, incoming) = mpsc::sync_channel(DEPTH);
        let (outgoing, rx) = mpsc::sync_channel(DEPTH);
        let port = Port {
            incoming,
            outgoing,
            mtu: usize::from(mtu),
        };
        // Also cancel on driver unwind or failure to spawn the second thread.
        let _shutdown = OnDrop(stop);
        let reader = thread::Builder::new()
            .name("tun-reader".into())
            .spawn_scoped(scope, move || {
                let _stop_writer = OnDrop(stop);
                while !stopped.load(Ordering::Acquire) {
                    match read() {
                        Ok(packets) if packets.is_empty() => {
                            return Err(ErrorKind::UnexpectedEof.into());
                        }
                        Ok(packets) => {
                            if tx.send(packets).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::park_timeout(BACKOFF);
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            })?;
        let writer = thread::Builder::new()
            .name("tun-writer".into())
            .spawn_scoped(scope, move || {
                let _stop_reader = OnDrop(stop);
                for packets in rx {
                    if stopped.load(Ordering::Acquire) {
                        break;
                    }
                    write(packets, stopped)?;
                }
                Ok::<_, io::Error>(())
            })?;
        let result = driver(&port);
        stop();
        drop(port); // Disconnect both channel waits before joining.
        reader.thread().unpark();
        writer.thread().unpark();
        let r = reader
            .join()
            .map_err(|_| io::Error::other("reader panic"))?;
        let w = writer
            .join()
            .map_err(|_| io::Error::other("writer panic"))?;
        w?;
        r?;
        result
    });
    drop(retire);
    retired?;
    result
}

mod sealed {
    use super::*;

    pub trait Nonblocking: TunDevice {
        fn try_read(&self, scratch: &mut [u8]) -> io::Result<Batch>;

        fn try_write(&self, packets: &[PacketBuffer]) -> io::Result<usize> {
            self.send_batch(packets)
        }
    }

    impl Nonblocking for crate::MockTunDevice {
        fn try_read(&self, _: &mut [u8]) -> io::Result<Batch> {
            let queues = self.queues.lock().unwrap_or_else(|e| e.into_inner());
            // A mock producer already notifies this condition. Don't miss a batch
            // while backing off; timeout still bounds shutdown if no wake arrives.
            let (mut queues, _) = self
                .readable
                .wait_timeout_while(queues, BACKOFF, |q| !q.interrupted && q.inbound.is_empty())
                .unwrap_or_else(|e| e.into_inner());
            if queues.interrupted {
                return Err(ErrorKind::Interrupted.into());
            }
            let n = queues.inbound.len().min(BATCH);
            if n == 0 {
                return Err(ErrorKind::WouldBlock.into());
            }
            Ok(queues.inbound.drain(..n).collect())
        }
    }

    #[cfg(target_os = "windows")]
    impl Nonblocking for crate::OsTunDevice {
        fn try_read(&self, scratch: &mut [u8]) -> io::Result<Batch> {
            if self.interrupt.is_trigger() {
                return Err(ErrorKind::Interrupted.into());
            }
            let first = self.inner.try_recv(scratch)?;
            if first == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            let start = std::time::Instant::now();
            let mut packets = Vec::with_capacity(BATCH);
            packets.push(PacketBuffer::copy_from_slice(&scratch[..first]));
            while may_drain(packets.len(), start.elapsed()) {
                match self.inner.try_recv(scratch) {
                    Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                    Ok(n) => packets.push(PacketBuffer::copy_from_slice(&scratch[..n])),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(packets)
        }

        fn try_write(&self, packets: &[PacketBuffer]) -> io::Result<usize> {
            // Wintun sends one packet at a time. Don't let C4's prefix count
            // mask a later OS error and cause a retry with unknown progress.
            self.send_batch(&packets[..packets.len().min(1)])
        }
    }
}

/// Only the offline mock and Windows OsTunDevice provide bounded benchmark I/O.
pub trait BenchDevice: sealed::Nonblocking {}
impl<D: sealed::Nonblocking> BenchDevice for D {}

pub fn run<T>(
    device: &dyn BenchDevice,
    driver: impl FnOnce(&Port) -> io::Result<T>,
) -> io::Result<T> {
    let mut scratch = vec![0; usize::from(u16::MAX)];
    workers(
        device.mtu(),
        || device.interrupt(),
        || device.try_read(&mut scratch),
        |packets, stopped| {
            let mut left = &packets[..];
            while !left.is_empty() && !stopped.load(Ordering::Acquire) {
                match device.try_write(left) {
                    Ok(0) => return Err(ErrorKind::WriteZero.into()),
                    Ok(n) => left = left.get(n..).ok_or(ErrorKind::InvalidData)?,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => thread::park_timeout(BACKOFF),
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        },
        driver,
    )
}

#[cfg(any(test, target_os = "linux"))]
mod lab;

#[cfg(target_os = "linux")]
pub(super) fn require_linux_lab() -> io::Result<()> {
    lab::preflight()
}
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
mod linux;
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
pub use linux::LinuxQueue;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceGeneration, MockTunDevice};
    use std::time::Instant;

    fn pop(tun: &MockTunDevice) -> PacketBuffer {
        let start = Instant::now();
        loop {
            if let Some(packet) = tun.pop_outbound() {
                return packet;
            }
            assert!(start.elapsed() < Duration::from_secs(2), "writer stalled");
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn r3_failed_first_wake_is_reported_and_workers_stop() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (done, completed) = mpsc::sync_channel(1);
        let job = thread::spawn(move || {
            let calls = AtomicUsize::new(0);
            let (started, ready) = mpsc::sync_channel(1);
            let (writer, exited) = mpsc::sync_channel::<()>(0);
            let reader = writer.clone();
            let result = workers(
                1500,
                || {
                    assert_eq!(exited.try_recv(), Err(mpsc::TryRecvError::Disconnected));
                    // Like a latched event: the first wake failed, subsequent calls lie.
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(io::Error::other("first wake failed"))
                    } else {
                        Ok(())
                    }
                },
                move || {
                    let _live = &reader;
                    let _ = started.try_send(());
                    Err(ErrorKind::WouldBlock.into())
                },
                move |_, _| {
                    let _live = &writer;
                    unreachable!()
                },
                |_| {
                    ready.recv_timeout(Duration::from_secs(2)).unwrap();
                    Ok(())
                },
            );
            done.send((result, calls.into_inner())).unwrap();
        });
        let (result, calls) = completed
            .recv_timeout(Duration::from_secs(4))
            .expect("workers did not terminate independently of interrupt");
        job.join().unwrap();
        assert_eq!(calls, 1);
        assert_eq!(result.unwrap_err().to_string(), "first wake failed");
    }

    #[test]
    fn r3_external_read_interrupt_fails_the_trial() {
        let result = workers(
            1500,
            || Ok(()),
            || Err(ErrorKind::Interrupted.into()),
            |_, _| unreachable!(),
            |port| {
                let _ = port.read(Duration::from_secs(2));
                Ok(())
            },
        );
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Interrupted);
    }

    #[test]
    fn r3_unknown_send_progress_is_fatal_even_at_shutdown() {
        for kind in [ErrorKind::Interrupted, ErrorKind::WouldBlock] {
            let (attempt, observed) = mpsc::sync_channel(1);
            let result = workers(
                1500,
                || Ok(()),
                || Err(ErrorKind::WouldBlock.into()),
                |packets, _| {
                    assert_eq!(packets.len(), 2);
                    attempt.try_send(()).unwrap();
                    Err(kind.into())
                },
                |port| {
                    port.try_write(&[
                        PacketBuffer::from_static(b"x"),
                        PacketBuffer::from_static(b"y"),
                    ])?;
                    observed.recv_timeout(Duration::from_secs(2)).unwrap();
                    Ok(())
                },
            );
            assert_eq!(result.unwrap_err().kind(), kind);
            assert_eq!(observed.try_recv(), Err(mpsc::TryRecvError::Empty));
        }
    }

    #[test]
    fn drain_budget_has_two_independent_limits() {
        assert!(may_drain(63, Duration::from_micros(199)));
        assert!(!may_drain(64, Duration::ZERO));
        assert!(!may_drain(1, Duration::from_micros(200)));
    }

    #[test]
    fn eof_does_not_turn_into_a_successful_empty_batch() {
        let result = workers(
            1500,
            || Ok(()),
            || Ok(Vec::new()),
            |_, _| unreachable!(),
            |port| port.read(Duration::from_secs(2)),
        );
        assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn partial_writes_keep_order_and_shutdown_interrupts_both_threads() {
        let tun = MockTunDevice::new(DeviceGeneration::INITIAL, 1500, 1);
        let a = PacketBuffer::from_static(b"a");
        let b = PacketBuffer::from_static(b"b");
        tun.push_inbound(a.clone()).unwrap();
        run(&tun, |port| {
            assert_eq!(
                port.read(Duration::from_secs(2))?.as_slice(),
                std::slice::from_ref(&a)
            );
            assert_eq!(
                port.try_write(&vec![a.clone(); BATCH + 1])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidInput
            );
            assert_eq!(
                port.try_write(&[PacketBuffer::new()]).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
            port.try_write(&[a.clone(), b.clone()])?;
            assert_eq!(pop(&tun), a);
            assert_eq!(pop(&tun), b);
            port.try_write(&[b.clone(), a])?;
            // Leave the second packet pending on a permanently full sink.
            for _ in 0..=DEPTH + 1 {
                if let Err(e) = port.try_write(std::slice::from_ref(&b)) {
                    assert_eq!(e.kind(), ErrorKind::WouldBlock);
                    return Ok(());
                }
            }
            panic!("queue unbounded")
        })
        .unwrap();
        assert!(tun.is_interrupted());
    }
}
