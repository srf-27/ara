//! Linux C5 native underlay smoke; the two UDP sockets retain their own veth netns.
use super::{bdp, bdp::udp::NativeWire, kernel};
use crate::{link, quic};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    fs::{self, File},
    io,
    net::{Ipv4Addr, UdpSocket},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    sync::Arc,
    time::Duration,
};

fn reject(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

fn installed(prepared: bool) -> io::Result<([UdpSocket; 2], Duration)> {
    kernel::check_process()?;
    let channel = Socket::from(io::stdin().as_fd().try_clone_to_owned()?);
    if channel.domain()? != Domain::UNIX
        || channel.r#type()? != Type::SEQPACKET
        || getsockopt(&channel, PeerCredentials)?.uid() != 0
    {
        return Err(reject("untrusted veth issuer"));
    }
    channel.set_read_timeout(Some(Duration::from_secs(2)))?;
    let (tag, fds) = kernel::bundle(channel.as_raw_fd(), 5)?;
    if tag != "C5_NATIVE_V1" {
        return Err(reject("wrong veth receipt tag"));
    }
    let [proof, left, left_ns, right, right_ns]: [OwnedFd; 5] = fds
        .try_into()
        .map_err(|_| reject("bad veth receipt count"))?;
    let proof = kernel::read_proof(File::from(proof))?;
    let w = proof.split_ascii_whitespace().collect::<Vec<_>>();
    let read = |i: usize| w[i].parse::<u64>().map_err(io::Error::other);
    let outer = fs::metadata("/proc/self/ns/net")?.ino();
    if w.len() != 10
        || w[0] != "C5_NATIVE_V1"
        || read(1)? == 0
        || read(1)? == outer
        || read(2)? != outer
        || fs::metadata("/proc/1/ns/net").is_ok_and(|m| m.ino() != read(1).unwrap_or(0))
    {
        return Err(reject("veth outer namespace proof mismatch"));
    }
    let base = read(1)?;
    let echo = Duration::from_nanos(read(9)?);
    let lns = read(3)?;
    let rns = read(6)?;
    let lc = read(4)?;
    let rc = read(7)?;
    if lns == rns
        || lc == rc
        || [lns, rns].iter().any(|x| [0, base, outer].contains(x))
        || [lc, rc].contains(&kernel::cookie(&channel)?)
    {
        return Err(reject(
            "veth endpoints did not inherit independent namespaces",
        ));
    }
    let mut sockets = Vec::new();
    for (i, (endpoint, ns, claimed_net, claimed_cookie, claimed_ino)) in [
        (left, left_ns, lns, lc, read(5)?),
        (right, right_ns, rns, rc, read(8)?),
    ]
    .into_iter()
    .enumerate()
    {
        let identity = fs::read_link(format!("/proc/self/fd/{}", ns.as_raw_fd()))?;
        let endpoint_ino = fs::metadata(format!("/proc/self/fd/{}", endpoint.as_raw_fd()))?.ino();
        let endpoint = Socket::from(endpoint);
        let addr = endpoint
            .local_addr()?
            .as_socket()
            .ok_or_else(|| reject("not an IP socket"))?;
        if identity.to_string_lossy() != format!("net:[{claimed_net}]")
            || File::from(ns).metadata()?.ino() != claimed_net
            || endpoint_ino != claimed_ino
            || kernel::cookie(&endpoint)? != claimed_cookie
            || endpoint.domain()? != Domain::IPV4
            || endpoint.r#type()? != Type::DGRAM
            || endpoint.protocol()? != Some(Protocol::UDP)
            || !endpoint.nonblocking()?
            || endpoint.peer_addr().is_ok()
            || addr.ip() != Ipv4Addr::new(198, 18, 42, i as u8 + 1)
            || addr.port() == 0
        {
            return Err(reject("wrong native UDP descriptor role/address/namespace"));
        }
        if prepared && endpoint.recv_buffer_size()? != bdp::kernel_buffer_size() {
            return Err(reject("prepared veth socket does not have exactly 4 MiB"));
        }
        println!(
            "C5_VETH_FD side={i} ns={claimed_net} cookie={claimed_cookie} inode={endpoint_ino} addr={addr} actual_rcvbuf={}",
            endpoint.recv_buffer_size()?
        );
        sockets.push(UdpSocket::from(endpoint));
    }
    let sockets: [UdpSocket; 2] = sockets
        .try_into()
        .map_err(|_| reject("unexpected endpoints"))?;
    Ok((sockets, echo))
}

#[derive(Clone, Copy)]
enum Mode {
    Smoke {
        split: bool,
    },
    Echo {
        bbr: bool,
    },
    DirectCubic {
        pacing: bool,
        credit: Option<u32>,
    },
    Zero {
        split: bool,
        bbr: bool,
        pct: u64,
        pacing: bool,
        send_window_cap: Option<u64>,
        adaptive: bool,
    },
}

async fn run(mode: Mode, sockets: [UdpSocket; 2], rtt: Duration) -> io::Result<()> {
    let start = std::time::Instant::now();
    let (buffered, bbr, credit_cap, send_window_cap) = match mode {
        Mode::Echo { bbr } => (false, bbr, None, None),
        Mode::Zero {
            bbr,
            send_window_cap,
            ..
        } => (true, bbr, None, send_window_cap),
        Mode::Smoke { .. } => (false, true, None, None),
        Mode::DirectCubic { credit, .. } => (true, false, credit, None),
    };
    let addrs = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let wire = [NativeWire::new(addrs[1]), NativeWire::new(addrs[0])];
    let pair = quic::Pair::new();
    let mut eps = sockets.into_iter().enumerate().map(|(i, socket)| {
        pair.endpoint_with(
            i,
            link::MTU,
            |cfg| {
                cfg.enable_segmentation_offload(false);
                if bbr {
                    cfg.congestion_controller_factory(Arc::new(
                        quinn::congestion::BbrConfig::default(),
                    ));
                }
                if let Some(window) = credit_cap {
                    cfg.stream_receive_window(window.into())
                        .receive_window(window.into())
                        .send_window(window.into());
                } else if buffered {
                    bdp::veth_credit(cfg);
                    if let Some(send_cap) = send_window_cap {
                        cfg.send_window(send_cap);
                    }
                }
            },
            |sc, loopback| {
                assert_eq!(loopback, "127.0.0.1:0".parse().unwrap());
                wire[i].listen(socket, sc)
            },
        )
    });
    let endpoints = [eps.next().unwrap(), eps.next().unwrap()];
    let bound = pair.bind_private_veth(&endpoints).await;
    let c = bound
        .sessions
        .each_ref()
        .map(|session| session.connection());
    let peers = [bound.context.server, bound.context.client];
    for conn in c {
        let cc = conn.congestion_state().into_any();
        assert!(if bbr {
            cc.is::<quinn::congestion::Bbr>()
        } else {
            cc.is::<quinn::congestion::Cubic>()
        });
    }
    let out = match mode {
        Mode::Smoke { split } => bdp::kernel_exchange(split, peers, c).await,
        Mode::DirectCubic { pacing, .. } => {
            bdp::direct_quinn::measure(c, rtt, pacing.then_some(&wire[0])).await
        }
        Mode::Echo { .. } => bdp::echo(peers, c).await.and_then(|rtt| {
            if !(Duration::from_millis(75)..=Duration::from_millis(90)).contains(&rtt) {
                return Err(io::Error::other(format!(
                    "canonical echo outside 75–90 ms: {rtt:?}"
                )));
            }
            println!("C5_VETH_ECHO rtt_ns={}", rtt.as_nanos());
            Ok(())
        }),
        Mode::Zero {
            split,
            bbr,
            pct,
            pacing,
            send_window_cap,
            adaptive,
        } => {
            bdp::veth_arm(
                split,
                bbr,
                pct,
                peers,
                c,
                rtt,
                pacing.then_some(&wire[0]),
                send_window_cap,
                adaptive,
            )
            .await
        }
    };
    bound.close();
    for ep in &endpoints {
        ep.wait_idle().await;
    }
    // Allow delivery of terminal packets while both endpoint drivers own their UDP wrappers.
    tokio::time::sleep(Duration::from_millis(450)).await;
    for (i, stats) in wire.iter().enumerate() {
        stats.report(i)?;
    }
    let elapsed = start.elapsed();
    println!(
        "C5_NATIVE_END elapsed_ns={} no_software_hop=true gate=NOT_EVALUATED",
        elapsed.as_nanos()
    );
    if buffered && elapsed > Duration::from_secs(45) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    out
}

fn arm(mode: Mode) {
    let use_inner_tcp = matches!(mode, Mode::Smoke { .. } | Mode::Zero { .. });
    let prepared = matches!(mode, Mode::Zero { .. } | Mode::DirectCubic { .. });
    let (sockets, rtt) = installed(prepared).expect("run using private kernel_veth.py");
    if use_inner_tcp {
        kernel::install_endpoints().expect("native inner TCP fixture");
    }
    let limit = if prepared {
        Duration::from_secs(45)
    } else {
        Duration::from_secs(25)
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(limit, run(mode, sockets, rtt))
                .await
                .expect("veth arm deadline")
                .expect("veth arm failed");
        });
}

#[test]
#[ignore = "actual Linux netem/veth underlay, 0% low-load integrity only"]
fn raw_smoke() {
    arm(Mode::Smoke { split: false });
}

#[test]
#[ignore = "actual Linux netem/veth underlay, 0% low-load integrity only"]
fn split_smoke() {
    arm(Mode::Smoke { split: true });
}

#[test]
#[ignore = "private netem control-plane echo only"]
fn echo_cubic() {
    arm(Mode::Echo { bbr: false });
}
#[test]
#[ignore = "private netem BBR control-plane echo only"]
fn echo_bbr() {
    arm(Mode::Echo { bbr: true });
}

macro_rules! zero {
    ($test:ident,$split:expr,$bbr:expr) => {
        #[test]
        #[ignore = "0%-loss calibration with explicitly preprovisioned private sockets"]
        fn $test() {
            arm(Mode::Zero {
                split: $split,
                bbr: $bbr,
                pct: 0,
                pacing: false,
                send_window_cap: None,
                adaptive: true,
            });
        }
    };
}
zero!(zero_raw_cubic, false, false);
zero!(zero_split_cubic, true, false);
zero!(zero_raw_bbr, false, true);
zero!(zero_split_bbr, true, true);

macro_rules! loss_arm {
    ($test:ident,$split:expr,$bbr:expr,$pct:expr) => {
        #[test]
        #[ignore = "seeded native veth loss arm; only run after 0% calibration reaches 4/4"]
        fn $test() {
            arm(Mode::Zero {
                split: $split,
                bbr: $bbr,
                pct: $pct,
                pacing: false,
                send_window_cap: None,
                adaptive: true,
            });
        }
    };
}
loss_arm!(loss5_raw_cubic, false, false, 5);
loss_arm!(loss5_split_cubic, true, false, 5);
loss_arm!(loss5_raw_bbr, false, true, 5);
loss_arm!(loss5_split_bbr, true, true, 5);
loss_arm!(loss15_raw_cubic, false, false, 15);
loss_arm!(loss15_split_cubic, true, false, 15);
loss_arm!(loss15_raw_bbr, false, true, 15);
loss_arm!(loss15_split_bbr, true, true, 15);
loss_arm!(loss25j5_raw_cubic, false, false, 25);
loss_arm!(loss25j5_split_cubic, true, false, 25);
loss_arm!(loss25j5_raw_bbr, false, true, 25);
loss_arm!(loss25j5_split_bbr, true, true, 25);
loss_arm!(loss25_raw_cubic, false, false, 25);
loss_arm!(loss25_split_cubic, true, false, 25);
loss_arm!(loss25_raw_bbr, false, true, 25);
loss_arm!(loss25_split_bbr, true, true, 25);
loss_arm!(burst20_raw_cubic, false, false, 20);
loss_arm!(burst20_split_cubic, true, false, 20);
loss_arm!(burst20_raw_bbr, false, true, 20);
loss_arm!(burst20_split_bbr, true, true, 20);
loss_arm!(burst20exp_raw_cubic, false, false, 20);
loss_arm!(burst20exp_split_cubic, true, false, 20);
loss_arm!(burst20exp_raw_bbr, false, true, 20);
loss_arm!(burst20exp_split_bbr, true, true, 20);

#[test]
#[ignore = "Direct Quinn CUBIC over the private veth, diagnostic only; never a calibration member"]
fn zero_direct_cubic() {
    arm(Mode::DirectCubic {
        pacing: false,
        credit: None,
    });
}

#[test]
#[ignore = "Direct Quinn CUBIC same-clock pacing attribution diagnostic, never a calibration member"]
fn zero_direct_cubic_pacing() {
    arm(Mode::DirectCubic {
        pacing: true,
        credit: None,
    });
}

#[test]
#[ignore = "Direct Quinn CUBIC single-variable 1.4 MB credit-cap diagnostic, never a calibration member"]
fn zero_direct_cubic_window_pacing() {
    arm(Mode::DirectCubic {
        pacing: true,
        credit: Some(1_400_000),
    });
}

#[test]
#[ignore = "Split BBR same-clock pacing attribution diagnostic, never a calibration member"]
fn zero_split_bbr_pacing() {
    arm(Mode::Zero {
        split: true,
        bbr: true,
        pct: 0,
        pacing: true,
        send_window_cap: None,
        adaptive: false,
    });
}

#[test]
#[ignore = "Raw CUBIC same-clock pacing attribution diagnostic, never a calibration member"]
fn zero_raw_cubic_pacing() {
    arm(Mode::Zero {
        split: false,
        bbr: false,
        pct: 0,
        pacing: true,
        send_window_cap: None,
        adaptive: false,
    });
}

#[test]
#[ignore = "Split CUBIC same-clock pacing attribution diagnostic, never a calibration member"]
fn zero_split_cubic_pacing() {
    arm(Mode::Zero {
        split: true,
        bbr: false,
        pct: 0,
        pacing: true,
        send_window_cap: None,
        adaptive: false,
    });
}

#[test]
#[ignore = "Split CUBIC single-variable 1.4 MB send_window-only diagnostic, never a calibration member"]
fn zero_split_cubic_send_window_pacing() {
    arm(Mode::Zero {
        split: true,
        bbr: false,
        pct: 0,
        pacing: true,
        send_window_cap: Some(1_400_000),
        adaptive: false,
    });
}

macro_rules! zero_adaptive {
    ($test:ident,$split:expr,$bbr:expr) => {
        #[test]
        #[ignore = "Adaptive delta-RTT backpressure diagnostic, never a calibration member"]
        fn $test() {
            arm(Mode::Zero {
                split: $split,
                bbr: $bbr,
                pct: 0,
                pacing: true,
                send_window_cap: None,
                adaptive: true,
            });
        }
    };
}
zero_adaptive!(zero_raw_cubic_adaptive_pacing, false, false);
zero_adaptive!(zero_split_cubic_adaptive_pacing, true, false);
zero_adaptive!(zero_raw_bbr_adaptive_pacing, false, true);
zero_adaptive!(zero_split_bbr_adaptive_pacing, true, true);
