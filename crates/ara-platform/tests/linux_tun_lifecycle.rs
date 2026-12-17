#![cfg(all(target_os = "linux", not(target_env = "ohos")))]

use ara_platform::{
    DesiredNetwork, DeviceGeneration, OsTunDevice, TunDevice, batch_bench::LinuxQueue,
};
use ara_proto::PacketBuffer;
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
