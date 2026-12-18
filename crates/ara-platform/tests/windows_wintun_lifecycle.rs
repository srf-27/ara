#![cfg(target_os = "windows")]

use ara_platform::{DesiredNetwork, DeviceGeneration, OsTunDevice, TunDevice};
use ara_proto::PacketBuffer;
use std::{
    env,
    io::{self, ErrorKind},
    net::{Ipv4Addr, UdpSocket},
    thread,
    time::{Duration, Instant},
};

const ADAPTER_NAME: &str = "ara-c4-winlab0";
const LOCAL_CIDR: &str = "198.18.240.1/24";
const LOCAL_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 240, 1);
const PEER_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 240, 2);
const PEER_PORT: u16 = 9000;

fn require_wintun_lab() -> io::Result<()> {
    if env::var("ARA_WINTUN_LAB").ok().as_deref() != Some("1") {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "controlled Wintun lab requires ARA_WINTUN_LAB=1, administrator privileges, and official signed wintun.dll",
        ));
    }
    Ok(())
}

fn open_lab_device(generation: DeviceGeneration) -> io::Result<OsTunDevice> {
    OsTunDevice::open(
        Some(ADAPTER_NAME),
        &DesiredNetwork {
            addresses: vec![LOCAL_CIDR.parse().unwrap()],
            routes: vec![],
            mtu: 1500,
            disable_offload: true,
        },
        generation,
    )
}

fn bind_lab_socket() -> io::Result<UdpSocket> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match UdpSocket::bind((LOCAL_IP, 0)) {
            Ok(sock) => {
                sock.set_read_timeout(Some(Duration::from_secs(2)))?;
                return Ok(sock);
            }
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err),
        }
    }
}

fn udp_round_trip(device: &OsTunDevice, payload: &[u8]) -> io::Result<()> {
    let socket = bind_lab_socket()?;
    let local_port = socket.local_addr()?.port();
    let [l0, l1, l2, l3] = LOCAL_IP.octets();
    let [p0, p1, p2, p3] = PEER_IP.octets();
    let expected_addrs = [l0, l1, l2, l3, p0, p1, p2, p3];
    let mut packets = [PacketBuffer::copy_from_slice(&[])];

    // Background OS traffic (mDNS/SSDP/ICMPv6) may arrive on a fresh Wintun adapter;
    // drain non-matching packets and retry send until our exact UDP datagram is captured.
    let deadline = Instant::now() + Duration::from_secs(5);
    let reply = loop {
        assert_eq!(
            socket.send_to(payload, (PEER_IP, PEER_PORT))?,
            payload.len()
        );
        let received_count = device.recv_batch(&mut packets)?;
        assert_eq!(received_count, 1);
        let candidate = packets[0].to_vec();
        if candidate.len() == 28 + payload.len()
            && candidate[0] == 0x45
            && candidate[9] == 17
            && candidate[12..20] == expected_addrs
            && candidate[20..22] == local_port.to_be_bytes()
            && candidate[22..24] == PEER_PORT.to_be_bytes()
            && &candidate[28..] == payload
        {
            break candidate;
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "did not observe expected IPv4/UDP probe on Wintun adapter",
            ));
        }
    };

    let mut echo = reply;
    // Swapping IPv4 src/dst preserves the IPv4 header checksum; IPv4 allows UDP checksum 0.
    for i in 12..16 {
        echo.swap(i, i + 4);
    }
    echo[20..22].copy_from_slice(&PEER_PORT.to_be_bytes());
    echo[22..24].copy_from_slice(&local_port.to_be_bytes());
    echo[26..28].fill(0);

    assert_eq!(
        device.send_batch(&[PacketBuffer::copy_from_slice(&echo)])?,
        1
    );

    let mut buf = [0u8; 128];
    let (len, from) = socket.recv_from(&mut buf)?;
    assert_eq!(from, (PEER_IP, PEER_PORT).into());
    assert_eq!(&buf[..len], payload);
    Ok(())
}

fn verify_active_interrupt(device: &OsTunDevice) -> io::Result<()> {
    thread::scope(|s| {
        let reader = s.spawn(|| {
            let mut packets = [PacketBuffer::copy_from_slice(&[])];
            loop {
                match device.recv_batch(&mut packets) {
                    Ok(_) => continue,
                    Err(err) => return err.kind(),
                }
            }
        });
        thread::sleep(Duration::from_millis(80));
        device.interrupt()?;
        let kind = reader
            .join()
            .map_err(|_| io::Error::other("wintun reader thread panicked"))?;
        assert_eq!(kind, ErrorKind::Interrupted);
        Ok::<(), io::Error>(())
    })?;

    let mut packets = [PacketBuffer::copy_from_slice(&[])];
    assert_eq!(
        device.recv_batch(&mut packets).unwrap_err().kind(),
        ErrorKind::Interrupted
    );
    assert_eq!(
        device
            .send_batch(&[PacketBuffer::copy_from_slice(&[0u8; 28])])
            .unwrap_err()
            .kind(),
        ErrorKind::Interrupted
    );
    Ok(())
}

#[test]
fn wintun_lab_fails_closed_without_authorization() {
    if env::var("ARA_WINTUN_LAB").ok().as_deref() == Some("1") {
        return;
    }
    assert_eq!(
        require_wintun_lab().unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
}

#[test]
#[ignore = "requires administrator privileges, official signed wintun.dll, and ARA_WINTUN_LAB=1"]
fn native_windows_wintun_lifecycle() -> io::Result<()> {
    require_wintun_lab()?;

    let first = open_lab_device(DeviceGeneration::INITIAL)?;
    udp_round_trip(&first, b"ara wintun gen1")?;
    verify_active_interrupt(&first)?;
    drop(first);

    // Allow Wintun/PnP to complete adapter teardown before reopening the same name.
    thread::sleep(Duration::from_millis(200));

    let second = open_lab_device(DeviceGeneration::INITIAL.next().unwrap())?;
    udp_round_trip(&second, b"ara wintun gen2")?;
    drop(second);

    println!(
        "native_wintun_lifecycle=PASS generations=2 udp_round_trip=PASS \
         active_interrupt=PASS reopen_after_drop=PASS physical_gate=NOT_RUN"
    );
    Ok(())
}
