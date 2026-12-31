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
    installed_routes: Mutex<Vec<InstalledRoute>>,
}

struct InstalledRoute {
    prefix: IpNet,
    #[cfg(target_os = "linux")]
    if_name: String,
    #[cfg(windows)]
    row: ::windows::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2,
}

#[cfg(windows)]
unsafe impl Send for InstalledRoute {}
#[cfg(windows)]
unsafe impl Sync for InstalledRoute {}

impl Drop for OsTunDevice {
    fn drop(&mut self) {
        let routes = self
            .installed_routes
            .get_mut()
            .map(std::mem::take)
            .unwrap_or_default();
        for route in routes {
            remove_installed_route(route);
        }
    }
}

fn install_device_routes(device: &SyncDevice, routes: &[IpNet]) -> Vec<InstalledRoute> {
    let mut installed = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let Ok(if_name) = device.name() else {
            return installed;
        };
        for &prefix in routes {
            let fam = if matches!(prefix, IpNet::V6(_)) {
                "-6"
            } else {
                "-4"
            };
            let status = std::process::Command::new("ip")
                .args([
                    fam,
                    "route",
                    "replace",
                    &prefix.to_string(),
                    "dev",
                    &if_name,
                ])
                .status();
            if status.is_ok_and(|s| s.success()) {
                installed.push(InstalledRoute {
                    prefix,
                    if_name: if_name.clone(),
                });
            } else {
                tracing::warn!(%prefix, %if_name, "failed to install TUN route");
            }
        }
    }
    #[cfg(windows)]
    {
        use ::windows::Win32::NetworkManagement::{
            IpHelper::{
                ConvertInterfaceIndexToLuid, CreateIpForwardEntry2, InitializeIpForwardEntry,
                MIB_IPFORWARD_ROW2,
            },
            Ndis::NET_LUID_LH,
        };
        use ::windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
        let Ok(if_index) = device.if_index() else {
            return installed;
        };
        let mut luid = NET_LUID_LH::default();
        if unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) }.is_err() {
            return installed;
        }
        for &prefix in routes {
            let mut row = MIB_IPFORWARD_ROW2::default();
            // SAFETY: InitializeIpForwardEntry initializes defaults before field assignment.
            unsafe { InitializeIpForwardEntry(&mut row) };
            row.InterfaceLuid = luid;
            row.InterfaceIndex = if_index;
            row.Metric = 15;
            row.DestinationPrefix.PrefixLength = prefix.prefix_len();
            match prefix {
                IpNet::V4(v4) => {
                    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
                    row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                        u32::from_ne_bytes(v4.network().octets());
                    row.NextHop.Ipv4.sin_family = AF_INET;
                }
                IpNet::V6(v6) => {
                    row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
                    row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte = v6.network().octets();
                    row.NextHop.Ipv6.sin6_family = AF_INET6;
                }
            }
            let st = unsafe { CreateIpForwardEntry2(&row) };
            if st.is_ok() {
                installed.push(InstalledRoute { prefix, row });
            } else {
                tracing::warn!(%prefix, error = ?st, "failed to install Wintun route");
            }
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = (device, routes);
    installed
}

fn remove_installed_route(route: InstalledRoute) {
    #[cfg(target_os = "linux")]
    {
        let fam = if matches!(route.prefix, IpNet::V6(_)) {
            "-6"
        } else {
            "-4"
        };
        let _ = std::process::Command::new("ip")
            .args([
                fam,
                "route",
                "del",
                &route.prefix.to_string(),
                "dev",
                &route.if_name,
            ])
            .status();
    }
    #[cfg(windows)]
    {
        let _ = unsafe {
            ::windows::Win32::NetworkManagement::IpHelper::DeleteIpForwardEntry2(&route.row)
        };
        let _ = route.prefix;
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = route;
}

/// Enumerate active non-loopback IPv4/IPv6 prefixes from OS adapters (excluding `exclude_iface`).
#[cfg(windows)]
pub fn host_interface_prefixes(exclude_iface: &str) -> Vec<IpNet> {
    interface_networks(exclude_iface)
        .into_iter()
        .map(|(network, _)| network.trunc())
        .collect()
}

#[cfg(windows)]
fn interface_networks(exclude_iface: &str) -> Vec<(IpNet, u32)> {
    use ::windows::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::IpHelper::{
            GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
            GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
        },
        NetworkManagement::Ndis::IfOperStatusUp,
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
    };
    let mut out = Vec::new();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len = 16 * 1024u32;
    let mut buf = vec![0u8; buf_len as usize];
    for attempt in 0..3 {
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut buf_len,
            )
        };
        if ret == 0 {
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW.0 && attempt < 2 && buf_len <= 1024 * 1024 {
            buf.resize(buf_len as usize, 0);
            continue;
        }
        return out;
    }
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        // SAFETY: buffer was populated by GetAdaptersAddresses with valid linked list pointers.
        let adapter = unsafe { &*cur };
        if adapter.OperStatus == IfOperStatusUp && adapter.IfType != 24 {
            let friendly = if adapter.FriendlyName.is_null() {
                String::new()
            } else {
                unsafe { adapter.FriendlyName.to_string().unwrap_or_default() }
            };
            if !friendly.eq_ignore_ascii_case(exclude_iface) {
                let mut uni = adapter.FirstUnicastAddress;
                while !uni.is_null() {
                    let u = unsafe { &*uni };
                    let sa = u.Address.lpSockaddr;
                    if !sa.is_null() {
                        let family = unsafe { (*sa).sa_family };
                        let pfx_len = u.OnLinkPrefixLength;
                        if family == AF_INET && pfx_len > 0 && pfx_len <= 32 {
                            let s4 = unsafe { &*(sa.cast::<SOCKADDR_IN>()) };
                            let ip =
                                Ipv4Addr::from(unsafe { s4.sin_addr.S_un.S_addr }.to_ne_bytes());
                            if !ip.is_loopback()
                                && !ip.is_link_local()
                                && let Ok(n) = ipnet::Ipv4Net::new(ip, pfx_len)
                            {
                                out.push((IpNet::V4(n), unsafe {
                                    adapter.Anonymous1.Anonymous.IfIndex
                                }));
                            }
                        } else if family == AF_INET6 && pfx_len > 0 && pfx_len <= 128 {
                            let s6 = unsafe { &*(sa.cast::<SOCKADDR_IN6>()) };
                            let ip = std::net::Ipv6Addr::from(unsafe { s6.sin6_addr.u.Byte });
                            if !ip.is_loopback()
                                && !ip.is_unicast_link_local()
                                && let Ok(n) = ipnet::Ipv6Net::new(ip, pfx_len)
                            {
                                out.push((IpNet::V6(n), adapter.Ipv6IfIndex));
                            }
                        }
                    }
                    uni = u.Next;
                }
            }
        }
        cur = adapter.Next;
    }
    out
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
        let installed_routes = install_device_routes(&device, &normalized.routes);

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
            installed_routes: Mutex::new(installed_routes),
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

    pub fn generation(&self) -> DeviceGeneration {
        self.generation
    }

    #[cfg(windows)]
    pub fn if_index(&self) -> io::Result<u32> {
        self.inner.if_index()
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

            while count < packets.len() && start.elapsed() < Duration::from_micros(250) {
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
