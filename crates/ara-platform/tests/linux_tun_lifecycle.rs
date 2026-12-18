#![cfg(all(target_os = "linux", not(target_env = "ohos")))]

use ara_platform::{
    DesiredNetwork, DeviceGeneration, OsTunDevice, TunDevice, batch_bench::LinuxQueue,
};
use ara_proto::PacketBuffer;
use std::{
    env, fs,
    io::{self, ErrorKind},
    net::UdpSocket,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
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

#[test]
#[ignore = "requires the private TUN network and mount namespaces"]
fn native_linux_lab_route_refuses_exact_existing_row() {
    require_lab_binding().unwrap();
    let device = OsTunDevice::open_isolated_linux(
        &DesiredNetwork {
            addresses: vec![ara_platform::linux_route::LAB_ADDRESS.into()],
            routes: vec![],
            mtu: 1500,
            disable_offload: true,
        },
        DeviceGeneration::INITIAL,
    )
    .unwrap();
    device.install_isolated_lab_route().unwrap();
    assert_eq!(
        device.install_isolated_lab_route().unwrap_err().kind(),
        ErrorKind::AlreadyExists,
    );
    assert!(!device.ensure_isolated_lab_route().unwrap());
    println!("native_linux_lab_route_existing_row=REFUSED_AND_PRESERVED");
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

fn native_datagram_round_trip(generation: DeviceGeneration, remove_link: bool) -> io::Result<()> {
    require_lab_binding()?;
    const NAME: &str = "ara-c4-loss0";
    // Refuse to touch anything but a newly opened link in the empty lab.
    let links = std::process::Command::new("ip")
        .args(["-o", "link", "show"])
        .output()?;
    let links_text = String::from_utf8_lossy(&links.stdout);
    if !links.status.success() || links_text.lines().count() != 1 || !links_text.contains(": lo:") {
        return Err(io::Error::other("expected only loopback in the TUN lab"));
    }
    let device = OsTunDevice::open(
        Some(NAME),
        &DesiredNetwork {
            addresses: vec!["198.18.0.1/24".parse().unwrap()],
            routes: vec![],
            mtu: 1500,
            disable_offload: true,
        },
        generation,
    )?;
    let socket = std::net::UdpSocket::bind(("198.18.0.1", 0))?;
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    let local_port = socket.local_addr()?.port();
    let peer_port = 9000u16;
    let payload = b"ara native tun";
    assert_eq!(
        socket.send_to(payload, ("198.18.0.2", peer_port))?,
        payload.len()
    );

    let mut packets = [PacketBuffer::copy_from_slice(&[])];
    assert_eq!(device.recv_batch(&mut packets)?, 1);
    let mut reply = packets[0].to_vec();
    assert_eq!(reply.len(), 28 + payload.len());
    assert_eq!(reply[0], 0x45); // IPv4 with no options
    assert_eq!(reply[9], 17);
    assert_eq!(&reply[12..20], &[198, 18, 0, 1, 198, 18, 0, 2]);
    assert_eq!(&reply[20..22], &local_port.to_be_bytes());
    assert_eq!(&reply[22..24], &peer_port.to_be_bytes());
    assert_eq!(&reply[28..], payload);

    // Swapping the IP endpoints preserves the IPv4 checksum; IPv4 permits
    // a zero UDP checksum, so no checksum state from kernel egress is reused.
    for i in 12..16 {
        reply.swap(i, i + 4);
    }
    reply[20..22].copy_from_slice(&peer_port.to_be_bytes());
    reply[22..24].copy_from_slice(&local_port.to_be_bytes());
    reply[26..28].fill(0);
    assert_eq!(
        device.send_batch(&[PacketBuffer::copy_from_slice(&reply)])?,
        1
    );
    let mut received = [0; 64];
    let (len, from) = socket.recv_from(&mut received)?;
    assert_eq!(from, ([198, 18, 0, 2], peer_port).into());
    assert_eq!(&received[..len], payload);
    if remove_link {
        assert!(
            std::process::Command::new("ip")
                .args(["link", "del", "dev", NAME])
                .status()?
                .success()
        );
        assert_eq!(
            device.recv_batch(&mut packets).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        assert_eq!(
            device.recv_batch(&mut packets).unwrap_err().kind(),
            ErrorKind::Interrupted
        );
        assert_eq!(
            device.send_batch(&packets).unwrap_err().kind(),
            ErrorKind::Interrupted
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires an explicitly authorized, pre-provisioned Linux TUN lab"]
fn native_linux_tun_lifecycle() -> io::Result<()> {
    // Both owned handles are released before starting the second generation.
    run_generation()?;
    run_generation()?;
    let old = DeviceGeneration::INITIAL;
    native_datagram_round_trip(old, true)?;
    native_datagram_round_trip(old.next().unwrap(), false)?;
    println!(
        "native_tun_lifecycle=PASS queues_per_generation=2 generations=2 \
         single_queue_udp_round_trip=PASS linux_link_removal_recovery=PASS literal_device_eof=NOT_RUN physical_gate=NOT_RUN"
    );
    Ok(())
}

const PAYLOAD: usize = 1400;
const FLOWS: usize = 8;
const WINDOW: usize = 32;
const ROUNDS: usize = 128;

fn echo(queue: LinuxQueue, done: &AtomicBool) -> io::Result<usize> {
    queue.run(|port| {
        let mut count = 0;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done.load(Ordering::Acquire) {
            if Instant::now() >= deadline {
                return Err(ErrorKind::TimedOut.into());
            }
            let mut packets = match port.read(Duration::from_millis(10)) {
                Err(e) if e.kind() == ErrorKind::TimedOut => continue,
                result => result?,
            };
            for packet in &mut packets {
                assert_eq!(packet.len(), PAYLOAD + 28);
                assert_eq!((packet[0], packet[9]), (0x45, 17));
                assert_eq!(&packet[12..20], &[198, 18, 0, 1, 198, 18, 0, 2]);
                assert_eq!(&packet[22..24], &9000u16.to_be_bytes());
                let mut data = std::mem::take(packet).try_into_mut().unwrap();
                data[12..20].rotate_left(4);
                data[20..24].rotate_left(2);
                data[26..28].fill(0);
                *packet = data.freeze();
            }
            for batch in packets.chunks(64) {
                let start = Instant::now();
                loop {
                    match port.try_write(batch) {
                        Err(e)
                            if e.kind() == ErrorKind::WouldBlock
                                && start.elapsed() < Duration::from_secs(1) =>
                        {
                            thread::yield_now()
                        }
                        result => {
                            result?;
                            break;
                        }
                    }
                }
            }
            count += packets.len();
        }
        Ok(count)
    })
}

fn cpu_ticks() -> io::Result<u64> {
    let stat = fs::read_to_string("/proc/self/stat")?;
    let fields = stat.rsplit_once(')').unwrap().1.split_whitespace();
    Ok(fields
        .skip(11)
        .take(2)
        .map(|n| n.parse::<u64>().unwrap())
        .sum())
}

fn traffic() -> io::Result<(Duration, u64)> {
    let mut flows = Vec::new();
    for _ in 0..FLOWS {
        let s = UdpSocket::bind(("198.18.0.1", 0))?;
        s.connect(("198.18.0.2", 9000))?;
        s.set_read_timeout(Some(Duration::from_secs(1)))?;
        s.set_write_timeout(Some(Duration::from_secs(1)))?;
        flows.push(s);
    }
    let cpu = cpu_ticks()?;
    let start = Instant::now();
    for round in 0..ROUNDS {
        for (flow, socket) in flows.iter().enumerate() {
            let mut sent = [flow as u8; PAYLOAD];
            for n in 0..WINDOW {
                sent[..8].copy_from_slice(&((round * WINDOW + n) as u64).to_be_bytes());
                assert_eq!(socket.send(&sent)?, PAYLOAD);
            }
        }
        for (flow, socket) in flows.iter().enumerate() {
            let mut seen = [false; WINDOW];
            let mut buf = [0; PAYLOAD + 1];
            for _ in 0..WINDOW {
                assert_eq!(socket.recv(&mut buf)?, PAYLOAD);
                let seq = u64::from_be_bytes(buf[..8].try_into().unwrap()) as usize;
                assert_eq!(seq / WINDOW, round);
                assert!(!std::mem::replace(&mut seen[seq % WINDOW], true));
                assert!(buf[8..PAYLOAD].iter().all(|&b| b == flow as u8));
            }
        }
    }
    Ok((start.elapsed(), cpu_ticks()? - cpu))
}

fn comparison_valid(offload: bool, actual: (bool, bool), counts: &[usize]) -> bool {
    actual == (offload, offload) && !counts.is_empty() && counts.iter().all(|&n| n != 0)
}

#[test]
fn batch_comparison_requires_observed_mode_and_participating_queues() {
    assert!(comparison_valid(true, (true, true), &[1, 31]));
    assert!(comparison_valid(false, (false, false), &[32]));
    assert!(!comparison_valid(false, (false, false), &[32, 0]));
    assert!(!comparison_valid(true, (true, false), &[1, 31]));
    assert!(!comparison_valid(false, (false, false), &[]));
}

#[test]
#[ignore = "requires the private Linux TUN lifecycle lab"]
fn native_linux_tun_batch() -> io::Result<()> {
    require_lab_binding()?;
    let ticks = Command::new("getconf").arg("CLK_TCK").output()?;
    assert!(ticks.status.success());
    let hz: f64 = std::str::from_utf8(&ticks.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    for (count, offload) in [(1, false), (2, false), (2, true)] {
        let queues = LinuxQueue::open(count, offload)?;
        let name = queues[0].name()?;
        let actual = queues[0].offloads();
        for queue in &queues {
            assert_eq!(queue.name()?, name);
            assert_eq!(queue.offloads(), actual);
        }
        assert!(
            Command::new("ip")
                .args(["addr", "add", "198.18.0.1/24", "dev", &name])
                .status()?
                .success()
        );
        let done = &AtomicBool::new(false);
        let (time, cpu, counts) = thread::scope(|scope| -> io::Result<_> {
            let workers: Vec<_> = queues
                .into_iter()
                .map(|q| scope.spawn(move || echo(q, done)))
                .collect();
            let result = traffic();
            done.store(true, Ordering::Release);
            let counts = workers
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect::<io::Result<Vec<_>>>()?;
            let (time, cpu) = result?;
            Ok((time, cpu, counts))
        })?;
        let frames = FLOWS * WINDOW * ROUNDS;
        assert_eq!(counts.iter().sum::<usize>(), frames);
        let bytes = frames * PAYLOAD;
        let secs = time.as_secs_f64();
        let comparison = if comparison_valid(offload, actual, &counts) {
            "VALID"
        } else {
            "INVALID"
        };
        println!(
            "native_tun_batch queues={count} requested={offload} actual={actual:?} per_queue={counts:?} verified={bytes} seconds={secs:.6} Mbps={:.3} process_cores={:.3} comparison={comparison} physical_gate=NOT_RUN",
            bytes as f64 * 8e-6 / secs,
            cpu as f64 / hz / secs
        );
    }
    Ok(())
}
