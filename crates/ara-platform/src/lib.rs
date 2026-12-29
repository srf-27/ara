//! Contract 4. OS TUN/Wintun device abstraction and desired-state network reconciler.
//!
//! Native Wintun session/adapter handles and Unix file descriptors stay private
//! inside this crate and are never exposed across public APIs.

use ara_proto::PacketBuffer;
use ipnet::IpNet;
use std::time::{Duration, Instant};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{self, ErrorKind},
    net::Ipv4Addr,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU16, Ordering},
    },
};

thread_local! {
    static RECV_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}
#[cfg(target_os = "linux")]
struct LinuxRxOffloadScratch {
    input: Vec<u8>,
    segs: Vec<Vec<u8>>,
    sizes: [usize; tun_rs::IDEAL_BATCH_SIZE],
}
#[cfg(target_os = "linux")]
struct LinuxTxOffloadScratch {
    gro: tun_rs::GROTable,
    bufs: Vec<Vec<u8>>,
}
#[cfg(target_os = "linux")]
thread_local! {
    static LINUX_RX_SCRATCH: RefCell<Option<LinuxRxOffloadScratch>> = const { RefCell::new(None) };
    static LINUX_TX_SCRATCH: RefCell<Option<LinuxTxOffloadScratch>> = const { RefCell::new(None) };
}
use tokio::sync::broadcast;
use tun_rs::{DeviceBuilder, InterruptEvent, Layer, SyncDevice};

pub mod app_routing;

/// Experimental, not a new frozen device contract.
pub mod batch_bench;
pub mod coordinator;
#[cfg(target_os = "linux")]
pub mod linux_route;
pub mod recovery;
#[cfg(windows)]
pub mod windows_observation;
pub mod wintun_verify;

pub const MIN_IPV4_MTU: u16 = 576;
pub const MIN_IPV6_MTU: u16 = 1280;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceGeneration(pub u64);

impl DeviceGeneration {
    pub const INITIAL: Self = Self(1);

    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkChanged {
    Link,
    Address,
    Route,
    Mtu,
    DeviceLost,
    RepairRequested,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredNetwork {
    pub addresses: Vec<IpNet>,
    pub routes: Vec<IpNet>,
    pub mtu: u16,
    pub disable_offload: bool,
}

impl DesiredNetwork {
    pub fn validate(&self) -> io::Result<()> {
        let has_ipv6 = self
            .addresses
            .iter()
            .chain(&self.routes)
            .any(|net| matches!(net, IpNet::V6(_)));
        let min_mtu = if has_ipv6 { MIN_IPV6_MTU } else { MIN_IPV4_MTU };
        if self.mtu < min_mtu {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    fn normalized(&self) -> Self {
        let mut addresses = self.addresses.clone();
        addresses.sort();
        addresses.dedup();
        let mut routes: Vec<IpNet> = self.routes.iter().map(|net| net.trunc()).collect();
        routes.sort();
        routes.dedup();
        Self {
            addresses,
            routes,
            mtu: self.mtu,
            disable_offload: self.disable_offload,
        }
    }
}

pub trait TunDevice: Send + Sync {
    fn recv_batch(&self, packets: &mut [PacketBuffer]) -> io::Result<usize>;
    fn send_batch(&self, packets: &[PacketBuffer]) -> io::Result<usize>;
    fn interrupt(&self) -> io::Result<()>;
    fn mtu(&self) -> u16;
}

pub trait NetworkReconciler {
    fn observe(&self) -> broadcast::Receiver<NetworkChanged>;
    fn reconcile(&mut self, desired: &DesiredNetwork) -> io::Result<DeviceGeneration>;
}

/// Opaque OS-backed L3 TUN device. Does not implement `AsRawFd`, `AsRawHandle`, or `Deref`.
pub struct OsTunDevice {
    inner: SyncDevice,
    interrupt: InterruptEvent,
    mtu: AtomicU16,
    generation: DeviceGeneration,
    #[cfg(target_os = "linux")]
    offload_active: bool,
    #[cfg(target_os = "linux")]
    rx_overflow: Mutex<VecDeque<PacketBuffer>>,
    #[cfg(target_os = "linux")]
    isolated_route_netns: Option<std::path::PathBuf>,
}

impl OsTunDevice {
    pub fn open(
        name: Option<&str>,
        desired: &DesiredNetwork,
        generation: DeviceGeneration,
    ) -> io::Result<Self> {
        if generation.0 == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        desired.validate()?;
        let normalized = desired.normalized();
        #[cfg(windows)]
        let verified_wintun_dll = wintun_verify::verified_wintun_dll_for_current_exe()?;

        let make_builder = |offload: bool| {
            let mut builder = DeviceBuilder::new().layer(Layer::L3).mtu(normalized.mtu);
            if let Some(name) = name {
                builder = builder.name(name);
            }
            #[cfg(windows)]
            {
                builder = builder.wintun_file(verified_wintun_dll.to_string_lossy().into_owned());
            }
            #[cfg(target_os = "linux")]
            {
                builder = builder.offload(offload);
            }
            #[cfg(not(target_os = "linux"))]
            let _ = offload;
            let mut extra_v4 = Vec::new();
            let mut primary_v4_set = false;
            for net in &normalized.addresses {
                match net {
                    IpNet::V4(v4) if !primary_v4_set => {
                        builder =
                            builder.ipv4(v4.addr(), v4.prefix_len(), Option::<Ipv4Addr>::None);
                        primary_v4_set = true;
                    }
                    IpNet::V4(v4) => extra_v4.push(*v4),
                    IpNet::V6(v6) => {
                        builder = builder.ipv6(v6.addr(), v6.prefix_len());
                    }
                }
            }
            (builder, extra_v4)
        };

        #[cfg(target_os = "linux")]
        let (device, extra_v4) = if !normalized.disable_offload {
            let (b_on, extra_on) = make_builder(true);
            match b_on.build_sync() {
                Ok(dev) => (dev, extra_on),
                Err(err) => {
                    tracing::warn!(error = %err, "TUN offload unavailable; falling back to offload=false");
                    let (b_off, extra_off) = make_builder(false);
                    (b_off.build_sync()?, extra_off)
                }
            }
        } else {
            let (b_off, extra_off) = make_builder(false);
            (b_off.build_sync()?, extra_off)
        };
        #[cfg(not(target_os = "linux"))]
        let (device, extra_v4) = {
            let (b, extra) = make_builder(false);
            (b.build_sync()?, extra)
        };

        #[cfg(unix)]
        device.set_nonblocking(true)?;
        for v4 in extra_v4 {
            device.add_address_v4(v4.addr(), v4.prefix_len())?;
        }

        let interrupt = InterruptEvent::new()?;
        let actual_mtu = device.mtu().unwrap_or(normalized.mtu);
        #[cfg(target_os = "linux")]
        let offload_active = device.tcp_gso();
        Ok(Self {
            inner: device,
            interrupt,
            mtu: AtomicU16::new(actual_mtu),
            generation,
            #[cfg(target_os = "linux")]
            offload_active,
            #[cfg(target_os = "linux")]
            rx_overflow: Mutex::new(VecDeque::new()),
            #[cfg(target_os = "linux")]
            isolated_route_netns: None,
        })
    }

    pub fn offload_active(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.offload_active
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Open a fresh unnamed device only in the pre-provisioned private Linux TUN lab.
    #[cfg(target_os = "linux")]
    pub fn open_isolated_linux(
        desired: &DesiredNetwork,
        generation: DeviceGeneration,
    ) -> io::Result<Self> {
        if !desired.routes.is_empty()
            || desired
                .addresses
                .iter()
                .any(|address| address.prefix_len() == 0)
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        batch_bench::require_linux_lab()?;
        let mut device = Self::open(None, desired, generation)?;
        if desired.addresses.as_slice() == [IpNet::V4(linux_route::LAB_ADDRESS)] {
            device.isolated_route_netns = Some(std::fs::read_link("/proc/thread-self/ns/net")?);
        }
        Ok(device)
    }

    pub fn generation(&self) -> DeviceGeneration {
        self.generation
    }

    fn finish_read(&self, result: io::Result<usize>) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        let result = result.map_err(|err| {
            // tun-rs' interruptible poll reports a bare Other on POLLERR.
            // TUNGETIFF on this very fd distinguishes a detached queue.
            let detached = err.raw_os_error() == Some(libc::EBADFD)
                || (err.kind() == ErrorKind::Other
                    && err.raw_os_error().is_none()
                    && self
                        .inner
                        .name()
                        .is_err_and(|e| e.raw_os_error() == Some(libc::EBADFD)));
            if detached {
                io::Error::new(ErrorKind::UnexpectedEof, err)
            } else {
                err
            }
        });
        received_packet(result, || self.interrupt())
    }

    fn try_recv_nonblocking(&self, scratch: &mut [u8]) -> io::Result<usize> {
        #[cfg(target_os = "windows")]
        {
            self.inner.try_recv(scratch)
        }
        // open() sets O_NONBLOCK on Unix, so a direct recv() avoids a redundant poll() per drained packet.
        #[cfg(unix)]
        {
            self.inner.recv(scratch)
        }
        #[cfg(not(any(target_os = "windows", unix)))]
        {
            match self
                .inner
                .recv_intr_timeout(scratch, &self.interrupt, Some(Duration::ZERO))
            {
                Err(e) if e.kind() == ErrorKind::TimedOut => Err(ErrorKind::WouldBlock.into()),
                other => other,
            }
        }
    }
}

fn received_packet(
    result: io::Result<usize>,
    retire: impl FnOnce() -> io::Result<()>,
) -> io::Result<usize> {
    match result {
        Ok(0) => {
            retire()?;
            Err(ErrorKind::UnexpectedEof.into())
        }
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
            retire()?;
            Err(err)
        }
        other => other,
    }
}

fn send_packets(
    packets: &[PacketBuffer],
    mtu: u16,
    interrupted: impl Fn() -> bool,
    mut try_send: impl FnMut(&PacketBuffer) -> io::Result<usize>,
) -> io::Result<usize> {
    for (sent, packet) in packets.iter().enumerate() {
        let error = if interrupted() {
            ErrorKind::Interrupted.into()
        } else if packet.is_empty() || packet.len() > usize::from(mtu) {
            ErrorKind::InvalidInput.into()
        } else {
            match try_send(packet) {
                Ok(n) if n == packet.len() => continue,
                Ok(_) => ErrorKind::WriteZero.into(),
                Err(err) => err,
            }
        };
        return if sent == 0 { Err(error) } else { Ok(sent) };
    }
    Ok(packets.len())
}

impl OsTunDevice {
    /// Limit the wait for the first packet; the normal bounded drain follows.
    pub fn recv_batch_timeout(
        &self,
        packets: &mut [PacketBuffer],
        timeout: Duration,
    ) -> io::Result<usize> {
        self.recv_batch_wait(packets, Some(timeout))
    }

    fn recv_batch_wait(
        &self,
        packets: &mut [PacketBuffer],
        timeout: Option<Duration>,
    ) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        if self.interrupt.is_trigger() {
            return Err(ErrorKind::Interrupted.into());
        }

        #[cfg(target_os = "linux")]
        if self.offload_active {
            {
                let mut ovf = self.rx_overflow.lock().unwrap_or_else(|e| e.into_inner());
                let mut count = 0;
                while count < packets.len() {
                    let Some(pkt) = ovf.pop_front() else {
                        break;
                    };
                    packets[count] = pkt;
                    count += 1;
                }
                if count > 0 {
                    return Ok(count);
                }
            }
            let mtu = usize::from(self.mtu().max(MIN_IPV6_MTU));
            return LINUX_RX_SCRATCH.with(|cell| {
                let mut slot = cell.borrow_mut();
                let st = slot.get_or_insert_with(|| LinuxRxOffloadScratch {
                    input: vec![0u8; tun_rs::VIRTIO_NET_HDR_LEN + usize::from(u16::MAX)],
                    segs: vec![vec![0u8; mtu]; tun_rs::IDEAL_BATCH_SIZE],
                    sizes: [0usize; tun_rs::IDEAL_BATCH_SIZE],
                });
                for seg in &mut st.segs {
                    if seg.len() < mtu {
                        seg.resize(mtu, 0);
                    }
                }
                let n = loop {
                    match self
                        .inner
                        .recv_multiple(&mut st.input, &mut st.segs, &mut st.sizes, 0)
                    {
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            self.inner
                                .wait_readable_intr_timeout(&self.interrupt, timeout)?;
                        }
                        other => break self.finish_read(other)?,
                    }
                };
                if n == 0 {
                    return Err(ErrorKind::UnexpectedEof.into());
                }
                let take = n.min(packets.len());
                for (i, dst) in packets.iter_mut().enumerate().take(take) {
                    *dst = PacketBuffer::copy_from_slice(&st.segs[i][..st.sizes[i]]);
                }
                if n > take {
                    let mut ovf = self.rx_overflow.lock().unwrap_or_else(|e| e.into_inner());
                    for i in take..n {
                        ovf.push_back(PacketBuffer::copy_from_slice(&st.segs[i][..st.sizes[i]]));
                    }
                }
                Ok(take)
            });
        }

        RECV_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            if scratch.len() < usize::from(u16::MAX) {
                scratch.resize(usize::from(u16::MAX), 0);
            }
            // Fast path: grab an already-queued packet with a single non-blocking read before polling.
            let first_raw = match self.try_recv_nonblocking(&mut scratch) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    self.inner
                        .recv_intr_timeout(&mut scratch, &self.interrupt, timeout)
                }
                other => other,
            };
            let first_len = self.finish_read(first_raw)?;
            // The drain budget excludes the interruptible wait for the first packet.
            let start = Instant::now();
            packets[0] = PacketBuffer::copy_from_slice(&scratch[..first_len]);
            let mut count = 1;

            while count < packets.len() && batch_bench::may_drain(count, start.elapsed()) {
                if self.interrupt.is_trigger() {
                    break;
                }
                match self.finish_read(self.try_recv_nonblocking(&mut scratch)) {
                    Err(_) => break,
                    Ok(len) => {
                        packets[count] = PacketBuffer::copy_from_slice(&scratch[..len]);
                        count += 1;
                    }
                }
            }
            Ok(count)
        })
    }
}

impl TunDevice for OsTunDevice {
    fn recv_batch(&self, packets: &mut [PacketBuffer]) -> io::Result<usize> {
        self.recv_batch_wait(packets, None)
    }

    fn send_batch(&self, packets: &[PacketBuffer]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if self.offload_active {
            if packets.is_empty() {
                return Ok(0);
            }
            if self.interrupt.is_trigger() {
                return Err(ErrorKind::Interrupted.into());
            }
            let mtu = usize::from(self.mtu());
            let mut valid_len = 0usize;
            for pkt in packets {
                if pkt.is_empty() || pkt.len() > mtu {
                    break;
                }
                valid_len += 1;
            }
            if valid_len == 0 {
                return Err(ErrorKind::InvalidInput.into());
            }
            let offset = tun_rs::VIRTIO_NET_HDR_LEN;
            return LINUX_TX_SCRATCH.with(|cell| {
                let mut slot = cell.borrow_mut();
                let st = slot.get_or_insert_with(|| LinuxTxOffloadScratch {
                    gro: tun_rs::GROTable::default(),
                    bufs: (0..tun_rs::IDEAL_BATCH_SIZE)
                        .map(|_| Vec::with_capacity(offset + mtu))
                        .collect(),
                });
                let mut sent = 0usize;
                for chunk in packets[..valid_len].chunks(tun_rs::IDEAL_BATCH_SIZE) {
                    if self.interrupt.is_trigger() {
                        return if sent == 0 {
                            Err(ErrorKind::Interrupted.into())
                        } else {
                            Ok(sent)
                        };
                    }
                    let bufs = &mut st.bufs[..chunk.len()];
                    for (buf, pkt) in bufs.iter_mut().zip(chunk) {
                        buf.clear();
                        buf.resize(offset, 0);
                        buf.extend_from_slice(pkt);
                    }
                    match self.inner.send_multiple(&mut st.gro, bufs, offset) {
                        Ok(bytes) if bytes > 0 => sent += chunk.len(),
                        Ok(_) => {
                            return if sent == 0 {
                                Err(ErrorKind::WriteZero.into())
                            } else {
                                Ok(sent)
                            };
                        }
                        Err(err) => {
                            return if sent == 0 { Err(err) } else { Ok(sent) };
                        }
                    }
                }
                Ok(sent)
            });
        }
        send_packets(
            packets,
            self.mtu(),
            || self.interrupt.is_trigger(),
            |packet| {
                #[cfg(target_os = "windows")]
                {
                    self.inner.try_send(packet)
                }
                // open() sets O_NONBLOCK; send_intr would wait for writable even then.
                #[cfg(unix)]
                {
                    self.inner.send(packet)
                }
            },
        )
    }

    fn interrupt(&self) -> io::Result<()> {
        self.interrupt.trigger()
    }

    fn mtu(&self) -> u16 {
        self.mtu.load(Ordering::Acquire)
    }
}

struct MockQueues {
    inbound: VecDeque<PacketBuffer>,
    outbound: VecDeque<PacketBuffer>,
    interrupted: bool,
}

pub struct MockTunDevice {
    generation: DeviceGeneration,
    mtu: AtomicU16,
    capacity: usize,
    queues: Mutex<MockQueues>,
    readable: Condvar,
}

impl MockTunDevice {
    pub fn new(generation: DeviceGeneration, mtu: u16, capacity: usize) -> Self {
        assert!(generation.0 > 0, "DeviceGeneration must be non-zero");
        assert!(mtu >= MIN_IPV4_MTU, "MTU must be at least {MIN_IPV4_MTU}");
        assert!(capacity > 0, "MockTunDevice capacity must be positive");
        Self {
            generation,
            mtu: AtomicU16::new(mtu),
            capacity,
            queues: Mutex::new(MockQueues {
                inbound: VecDeque::with_capacity(capacity),
                outbound: VecDeque::with_capacity(capacity),
                interrupted: false,
            }),
            readable: Condvar::new(),
        }
    }

    pub fn generation(&self) -> DeviceGeneration {
        self.generation
    }

    pub fn is_interrupted(&self) -> bool {
        self.queues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .interrupted
    }

    pub fn set_mtu(&self, mtu: u16) -> io::Result<()> {
        if mtu < MIN_IPV4_MTU {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.mtu.store(mtu, Ordering::Release);
        Ok(())
    }

    pub fn push_inbound(&self, packet: PacketBuffer) -> io::Result<()> {
        let limit = usize::from(self.mtu());
        if packet.is_empty() || packet.len() > limit {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut guard = self.queues.lock().unwrap_or_else(|e| e.into_inner());
        if guard.interrupted {
            return Err(ErrorKind::Interrupted.into());
        }
        if guard.inbound.len() >= self.capacity {
            return Err(ErrorKind::WouldBlock.into());
        }
        guard.inbound.push_back(packet);
        drop(guard);
        self.readable.notify_one();
        Ok(())
    }

    pub fn pop_outbound(&self) -> Option<PacketBuffer> {
        self.queues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .outbound
            .pop_front()
    }
}

impl TunDevice for MockTunDevice {
    fn recv_batch(&self, packets: &mut [PacketBuffer]) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        let mut guard = self.queues.lock().unwrap_or_else(|e| e.into_inner());
        if guard.interrupted {
            return Err(ErrorKind::Interrupted.into());
        }
        while guard.inbound.is_empty() {
            guard = self.readable.wait(guard).unwrap_or_else(|e| e.into_inner());
            if guard.interrupted {
                return Err(ErrorKind::Interrupted.into());
            }
        }
        let mut count = 0;
        while count < packets.len() {
            let Some(packet) = guard.inbound.pop_front() else {
                break;
            };
            packets[count] = packet;
            count += 1;
        }
        Ok(count)
    }

    fn send_batch(&self, packets: &[PacketBuffer]) -> io::Result<usize> {
        let mut guard = self.queues.lock().unwrap_or_else(|e| e.into_inner());
        let interrupted = guard.interrupted;
        send_packets(
            packets,
            self.mtu(),
            || interrupted,
            |packet| {
                if guard.outbound.len() >= self.capacity {
                    return Err(ErrorKind::WouldBlock.into());
                }
                guard.outbound.push_back(packet.clone());
                Ok(packet.len())
            },
        )
    }

    fn interrupt(&self) -> io::Result<()> {
        let mut guard = self.queues.lock().unwrap_or_else(|e| e.into_inner());
        guard.interrupted = true;
        drop(guard);
        self.readable.notify_all();
        Ok(())
    }

    fn mtu(&self) -> u16 {
        self.mtu.load(Ordering::Acquire)
    }
}

pub struct MockNetworkReconciler {
    capacity: usize,
    changes: broadcast::Sender<NetworkChanged>,
    next_generation: DeviceGeneration,
    device: Option<Arc<MockTunDevice>>,
    applied: Option<DesiredNetwork>,
    device_lost: bool,
}

impl MockNetworkReconciler {
    pub fn new(capacity: usize) -> Self {
        assert!(
            capacity > 0,
            "MockNetworkReconciler capacity must be positive"
        );
        let (changes, _) = broadcast::channel(capacity);
        Self {
            capacity,
            changes,
            next_generation: DeviceGeneration::INITIAL,
            device: None,
            applied: None,
            device_lost: false,
        }
    }

    pub fn notify(&mut self, change: NetworkChanged) {
        if change == NetworkChanged::DeviceLost {
            self.device_lost = true;
            if let Some(device) = &self.device {
                let _ = device.interrupt();
            }
        }
        let _ = self.changes.send(change);
    }

    pub fn device(&self) -> Option<Arc<MockTunDevice>> {
        self.device.clone()
    }

    pub fn applied(&self) -> Option<&DesiredNetwork> {
        self.applied.as_ref()
    }
}

impl NetworkReconciler for MockNetworkReconciler {
    fn observe(&self) -> broadcast::Receiver<NetworkChanged> {
        self.changes.subscribe()
    }

    fn reconcile(&mut self, desired: &DesiredNetwork) -> io::Result<DeviceGeneration> {
        desired.validate()?;
        let normalized = desired.normalized();

        let needs_replacement = match (&self.device, &self.applied) {
            (Some(dev), Some(prev)) => {
                self.device_lost
                    || dev.is_interrupted()
                    || prev.disable_offload != normalized.disable_offload
            }
            _ => true,
        };

        if needs_replacement {
            if let Some(old) = self.device.take() {
                let _ = old.interrupt();
            }
            let current = self.next_generation;
            self.next_generation = current
                .next()
                .ok_or_else(|| io::Error::other("DeviceGeneration exhausted"))?;
            let fresh = Arc::new(MockTunDevice::new(current, normalized.mtu, self.capacity));
            self.device = Some(fresh);
            self.applied = Some(normalized);
            self.device_lost = false;
            return Ok(current);
        }

        let dev = self.device.as_ref().expect("active device verified");
        dev.set_mtu(normalized.mtu)?;
        self.applied = Some(normalized);
        Ok(dev.generation())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn native_eof_retires_the_generation_but_batch_exhaustion_does_not() {
        for eof in [Ok(0), Err(ErrorKind::UnexpectedEof.into())] {
            let interrupt = InterruptEvent::new().unwrap();
            let drained =
                received_packet(Err(ErrorKind::WouldBlock.into()), || interrupt.trigger());
            assert_eq!(drained.unwrap_err().kind(), ErrorKind::WouldBlock);
            assert!(!interrupt.is_trigger());

            let read = received_packet(eof, || interrupt.trigger());
            assert_eq!(read.unwrap_err().kind(), ErrorKind::UnexpectedEof);
            assert!(interrupt.is_trigger());
        }
    }

    #[test]
    fn os_batch_does_not_retry_or_count_partial_packets() {
        let packets = [
            PacketBuffer::from_static(b"first"),
            PacketBuffer::from_static(b"second"),
        ];
        for (result, expected) in [
            (None, ErrorKind::WouldBlock),
            (Some(1), ErrorKind::WriteZero),
        ] {
            for completed in 0..=1 {
                let mut calls = 0;
                let sent = send_packets(
                    &packets,
                    1280,
                    || false,
                    |payload| {
                        calls += 1;
                        if calls <= completed {
                            Ok(payload.len())
                        } else {
                            result.ok_or_else(|| ErrorKind::WouldBlock.into())
                        }
                    },
                );
                if completed == 0 {
                    assert_eq!(sent.unwrap_err().kind(), expected);
                } else {
                    assert_eq!(sent.unwrap(), completed);
                }
                assert_eq!(calls, completed + 1);
            }
        }
    }

    #[test]
    fn os_batch_checks_interruption_between_packets() {
        let packets = [
            PacketBuffer::from_static(b"first"),
            PacketBuffer::from_static(b"second"),
        ];
        let interrupted = Cell::new(false);
        let sent = send_packets(
            &packets,
            1280,
            || interrupted.get(),
            |payload| {
                assert!(!interrupted.replace(true));
                Ok(payload.len())
            },
        );
        assert_eq!(sent.unwrap(), 1);
        assert_eq!(
            send_packets(&packets, 1280, || true, |_| unreachable!())
                .unwrap_err()
                .kind(),
            ErrorKind::Interrupted,
        );
    }
}
