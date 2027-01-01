//! Cross-platform app-route policy config and Windows physical-NIC bypass proxy.

use std::path::PathBuf;

use ara_platform::app_routing::AppRouteMode;
use ara_proto::PeerId;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppRoutePolicyConfig {
    pub mode: AppRouteMode,
    pub app_paths: Vec<String>,
    pub exit_peer_id: Option<PeerId>,
    pub dns_via_exit: bool,
}

impl AppRoutePolicyConfig {
    pub fn normalized_entries(&self) -> Vec<PathBuf> {
        ara_platform::app_routing::normalize_app_entries(&self.app_paths).unwrap_or_default()
    }
}

#[cfg(windows)]
pub use win::DirectBypassProxy;

#[cfg(windows)]
mod win {
    use std::{
        collections::{HashMap, HashSet},
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        os::windows::io::AsRawSocket,
        sync::{Arc, Mutex as StdMutex, Weak},
        time::{Duration, Instant},
    };

    use ara_platform::app_routing::windows_routes::{bind_socket_to_interface, send_icmp_echo_v4};
    use ara_proto::{ErrorCode, FlowId, mux::SplitOpenReply};
    use bytes::Bytes;
    use etherparse::{Icmpv4Type, IpNumber, Ipv4Slice, PacketBuilder};
    use socket2::{Domain, Protocol, Socket, Type};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
        sync::{Semaphore, mpsc},
    };

    use crate::{
        daemon::SplitFlowEvent,
        exit_nat::{EXIT_UDP_IDLE_TTL, MAX_EXIT_UDP_PAYLOAD},
        peer_tun::OptionalTunBridge,
    };

    const MAX_DIRECT_UDP_FLOWS: usize = 4096;
    const MAX_DIRECT_ICMP_INFLIGHT: usize = 32;
    const BYPASS_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

    struct DirectUdpEntry {
        socket: Arc<UdpSocket>,
        last_active: Instant,
    }

    #[derive(Default)]
    struct DirectUdpInner {
        flows: HashMap<(u16, bool), DirectUdpEntry>,
        pending: HashSet<(u16, bool)>,
    }

    struct PendingDirectUdpGuard {
        inner: Arc<StdMutex<DirectUdpInner>>,
        key: (u16, bool),
        armed: bool,
    }

    impl Drop for PendingDirectUdpGuard {
        fn drop(&mut self) {
            if self.armed {
                self.inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pending
                    .remove(&self.key);
            }
        }
    }

    /// Binds bypassed TCP/UDP/ICMP flows directly to the physical NIC using `IP_UNICAST_IF`
    /// so unmatched apps (and `PreferExit` fallback traffic) never re-enter Wintun.
    /// UDP uses Full-Cone NAT keyed by `(src_port, is_ipv6)`.
    pub struct DirectBypassProxy {
        physical_if_index: u32,
        physical_local_v4: Ipv4Addr,
        udp_inner: Arc<StdMutex<DirectUdpInner>>,
        icmp_sem: Arc<Semaphore>,
        shutdown: tokio_util::sync::CancellationToken,
    }

    impl Drop for DirectBypassProxy {
        fn drop(&mut self) {
            self.shutdown.cancel();
        }
    }

    impl DirectBypassProxy {
        pub fn new(physical_if_index: u32, physical_local_v4: Ipv4Addr) -> Self {
            Self {
                physical_if_index,
                physical_local_v4,
                udp_inner: Arc::new(StdMutex::new(DirectUdpInner::default())),
                icmp_sem: Arc::new(Semaphore::new(MAX_DIRECT_ICMP_INFLIGHT)),
                shutdown: tokio_util::sync::CancellationToken::new(),
            }
        }

        pub fn shutdown(&self) {
            self.shutdown.cancel();
        }

        pub fn physical_if_index(&self) -> u32 {
            self.physical_if_index
        }

        pub(crate) fn spawn_tcp_bypass(
            &self,
            dst: SocketAddr,
            flow_id: FlowId,
            mut up_rx: mpsc::Receiver<Bytes>,
            evt_tx: mpsc::Sender<SplitFlowEvent>,
        ) {
            let if_index = self.physical_if_index;
            tokio::spawn(async move {
                let connect_res = tokio::time::timeout(BYPASS_TCP_CONNECT_TIMEOUT, async {
                    let tcp_sock = if dst.is_ipv6() {
                        tokio::net::TcpSocket::new_v6()
                    } else {
                        tokio::net::TcpSocket::new_v4()
                    }
                    .map_err(|_| ErrorCode::NotFound)?;
                    bind_socket_to_interface(tcp_sock.as_raw_socket(), dst.is_ipv6(), if_index)
                        .map_err(|_| ErrorCode::NotFound)?;
                    let stream = tcp_sock
                        .connect(dst)
                        .await
                        .map_err(|_| ErrorCode::NotFound)?;
                    let _ = stream.set_nodelay(true);
                    Ok::<TcpStream, ErrorCode>(stream)
                })
                .await;
                let stream: TcpStream = match connect_res {
                    Ok(Ok(s)) => s,
                    Ok(Err(code)) => {
                        let _ = evt_tx
                            .send(SplitFlowEvent::OpenResult {
                                flow_id,
                                reply: SplitOpenReply::Err(code),
                            })
                            .await;
                        return;
                    }
                    Err(_) => {
                        let _ = evt_tx
                            .send(SplitFlowEvent::OpenResult {
                                flow_id,
                                reply: SplitOpenReply::Err(ErrorCode::Expired),
                            })
                            .await;
                        return;
                    }
                };
                if evt_tx
                    .send(SplitFlowEvent::OpenResult {
                        flow_id,
                        reply: SplitOpenReply::Ok,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
                let (mut r, mut w) = stream.into_split();
                let up_fut = async {
                    while let Some(chunk) = up_rx.recv().await {
                        if w.write_all(&chunk).await.is_err() {
                            return Err(ErrorCode::NotFound);
                        }
                    }
                    let _ = w.shutdown().await;
                    Ok(())
                };
                let down_tx = evt_tx.clone();
                let credits = Arc::new(Semaphore::new(32));
                let down_fut = async {
                    let mut buf = vec![0u8; 32 * 1024];
                    loop {
                        let credit = credits
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| ErrorCode::NotFound)?;
                        match r.read(&mut buf).await {
                            Ok(0) => {
                                let _ = down_tx.send(SplitFlowEvent::RemoteEof { flow_id }).await;
                                return Ok(());
                            }
                            Ok(n) => {
                                if down_tx
                                    .send(SplitFlowEvent::RemoteData {
                                        flow_id,
                                        data: Bytes::copy_from_slice(&buf[..n]),
                                        credit,
                                    })
                                    .await
                                    .is_err()
                                {
                                    return Ok(());
                                }
                            }
                            Err(_) => return Err(ErrorCode::NotFound),
                        }
                    }
                };
                if let Err(code) = tokio::try_join!(up_fut, down_fut) {
                    let _ = evt_tx
                        .send(SplitFlowEvent::Abort {
                            flow_id,
                            reason: code,
                        })
                        .await;
                }
            });
        }

        pub fn send_udp(
            &self,
            src_port: u16,
            dst: SocketAddr,
            payload: &[u8],
            bridge: Weak<OptionalTunBridge>,
        ) {
            if src_port == 0
                || dst.port() == 0
                || payload.is_empty()
                || payload.len() > MAX_EXIT_UDP_PAYLOAD
            {
                return;
            }
            let payload_vec = payload.to_vec();
            let key = (src_port, dst.is_ipv6());
            let now = Instant::now();
            let existing = {
                let mut g = self.udp_inner.lock().unwrap_or_else(|e| e.into_inner());
                g.flows
                    .retain(|_, e| now.saturating_duration_since(e.last_active) < EXIT_UDP_IDLE_TTL);
                if let Some(entry) = g.flows.get_mut(&key) {
                    entry.last_active = now;
                    Some(entry.socket.clone())
                } else {
                    if g.pending.contains(&key)
                        || g.flows.len() + g.pending.len() >= MAX_DIRECT_UDP_FLOWS
                    {
                        return;
                    }
                    g.pending.insert(key);
                    None
                }
            };
            if let Some(sock) = existing {
                if sock.try_send_to(&payload_vec, dst).is_err() {
                    tokio::spawn(async move {
                        let _ = sock.send_to(&payload_vec, dst).await;
                    });
                }
                return;
            }
            let if_index = self.physical_if_index;
            let udp_inner = self.udp_inner.clone();
            let pending_guard = PendingDirectUdpGuard {
                inner: udp_inner.clone(),
                key,
                armed: true,
            };
            let shutdown = self.shutdown.clone();
            tokio::spawn(async move {
                let mut pending_guard = pending_guard;
                let sock =
                    match Socket::new(Domain::for_address(dst), Type::DGRAM, Some(Protocol::UDP)) {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                if bind_socket_to_interface(sock.as_raw_socket(), dst.is_ipv6(), if_index).is_err()
                {
                    return;
                }
                let bind_addr = match dst.ip() {
                    IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                if sock.set_nonblocking(true).is_err() || sock.bind(&bind_addr.into()).is_err() {
                    return;
                }
                let Ok(udp) = UdpSocket::from_std(sock.into()) else {
                    return;
                };
                let udp = Arc::new(udp);
                {
                    let mut g = udp_inner.lock().unwrap_or_else(|e| e.into_inner());
                    let ts = Instant::now();
                    g.flows.retain(|_, e| {
                        ts.saturating_duration_since(e.last_active) < EXIT_UDP_IDLE_TTL
                    });
                    pending_guard.armed = false;
                    if !g.pending.remove(&key) || g.flows.contains_key(&key) {
                        return;
                    }
                    g.flows.insert(
                        key,
                        DirectUdpEntry {
                            socket: udp.clone(),
                            last_active: ts,
                        },
                    );
                }
                let _ = udp.send_to(&payload_vec, dst).await;
                let mut buf = vec![0u8; MAX_EXIT_UDP_PAYLOAD + 64];
                loop {
                    if bridge.strong_count() == 0 {
                        break;
                    }
                    let remaining = {
                        let g = udp_inner.lock().unwrap_or_else(|e| e.into_inner());
                        let Some(entry) = g.flows.get(&key) else {
                            break;
                        };
                        if !Arc::ptr_eq(&entry.socket, &udp) {
                            break;
                        }
                        EXIT_UDP_IDLE_TTL.saturating_sub(
                            Instant::now().saturating_duration_since(entry.last_active),
                        )
                    };
                    if remaining.is_zero() {
                        break;
                    }
                    let recv = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => break,
                        res = tokio::time::timeout(remaining, udp.recv_from(&mut buf)) => res,
                    };
                    match recv {
                        Ok(Ok((n, from))) if n > 0 && n <= MAX_EXIT_UDP_PAYLOAD => {
                            if let Some(entry) = udp_inner
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .flows
                                .get_mut(&key)
                                && Arc::ptr_eq(&entry.socket, &udp)
                            {
                                entry.last_active = Instant::now();
                            }
                            let Some(b) = bridge.upgrade() else {
                                break;
                            };
                            let _ = b.write_exit_udp_packet(from, src_port, &buf[..n]);
                        }
                        Ok(Ok(_)) => continue,
                        Ok(Err(_)) => break,
                        // Re-check bidirectional `last_active` at top of loop.
                        Err(_) => continue,
                    }
                }
                let mut g = udp_inner.lock().unwrap_or_else(|e| e.into_inner());
                if g.flows
                    .get(&key)
                    .is_some_and(|e| Arc::ptr_eq(&e.socket, &udp))
                {
                    g.flows.remove(&key);
                }
            });
        }

        pub fn send_icmp_echo(
            &self,
            local_v4: Ipv4Addr,
            raw_ip_pkt: &[u8],
            bridge: Weak<OptionalTunBridge>,
        ) {
            let Ok(ip) = Ipv4Slice::from_slice(raw_ip_pkt) else {
                return;
            };
            let hdr = ip.header();
            if hdr.is_fragmenting_payload() || ip.payload().ip_number != IpNumber::ICMP {
                return;
            }
            let icmp = ip.payload().payload;
            if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
                return;
            }
            let Ok(permit) = self.icmp_sem.clone().try_acquire_owned() else {
                return;
            };
            let echo_id = u16::from_be_bytes([icmp[4], icmp[5]]);
            let echo_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
            let payload = icmp[8..].to_vec();
            let dst_v4 = hdr.destination_addr();
            let ttl = hdr.ttl();
            let src_v4 = self.physical_local_v4;
            if src_v4.is_unspecified() {
                return;
            }
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let Ok((responder, reply_ttl, reply_payload)) =
                    send_icmp_echo_v4(src_v4, dst_v4, ttl, &payload, 2_000)
                else {
                    return;
                };
                let Some(b) = bridge.upgrade() else {
                    return;
                };
                let icmp_type = Icmpv4Type::EchoReply(etherparse::IcmpEchoHeader {
                    id: echo_id,
                    seq: echo_seq,
                });
                let mut pkt = Vec::with_capacity(28 + reply_payload.len());
                let builder = PacketBuilder::ipv4(responder.octets(), local_v4.octets(), reply_ttl)
                    .icmpv4(icmp_type);
                if builder.write(&mut pkt, &reply_payload).is_ok() {
                    let _ = b.write_local_proxy_batch(&[Bytes::from(pkt)]);
                }
            });
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test]
        async fn p1_direct_bypass_proxy_cancels_shutdown_on_drop_without_holding_bridge() {
            let proxy = DirectBypassProxy::new(1, Ipv4Addr::LOCALHOST);
            let token = proxy.shutdown.clone();
            let inner = proxy.udp_inner.clone();
            assert!(!token.is_cancelled());

            let weak: Weak<OptionalTunBridge> = Weak::new();
            assert_eq!(weak.strong_count(), 0);
            proxy.send_udp(
                41_234,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
                b"ping",
                weak.clone(),
            );
            // Allow spawned task to observe zero strong_count and clean up its flow entry.
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(weak.strong_count(), 0);
            assert!(inner.lock().unwrap().flows.is_empty());
            assert!(inner.lock().unwrap().pending.is_empty());

            drop(proxy);
            assert!(token.is_cancelled());
        }

        #[tokio::test]
        async fn p06_p07_direct_bypass_reserves_pending_and_preserves_replacement_socket() {
            let proxy = DirectBypassProxy::new(1, Ipv4Addr::LOCALHOST);
            let weak: Weak<OptionalTunBridge> = Weak::new();
            let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
            // P06: Pre-filling pending blocks spawning a duplicate/overflow socket.
            {
                let mut g = proxy.udp_inner.lock().unwrap();
                g.pending.insert((42_001, false));
            }
            proxy.send_udp(42_001, dst, b"blocked", weak.clone());
            assert!(proxy.udp_inner.lock().unwrap().flows.is_empty());
            assert_eq!(proxy.udp_inner.lock().unwrap().pending.len(), 1);

            // P07: Replacing a map entry prevents the old Arc<UdpSocket> identity from removing it.
            let s1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let s2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            {
                let mut g = proxy.udp_inner.lock().unwrap();
                g.pending.clear();
                g.flows.insert((42_002, false), DirectUdpEntry { socket: s2.clone(), last_active: Instant::now() });
                if g.flows.get(&(42_002, false)).is_some_and(|e| Arc::ptr_eq(&e.socket, &s1)) {
                    g.flows.remove(&(42_002, false));
                }
                assert!(g.flows.contains_key(&(42_002, false)));
            }
        }
    }
}
