//! Capture metadata from an ephemeral Ara TUN in an explicitly isolated Linux lab.
use ara_platform::{DesiredNetwork, DeviceGeneration, OsTunDevice};
use ara_proto::PacketBuffer;
use ipnet::Ipv4Net;
use std::{
    io::{self, ErrorKind},
    time::{Duration, Instant},
};

#[derive(Debug)]
pub struct Observation {
    pub packets: u32,
    pub bytes: u64,
    pub generation: DeviceGeneration,
}

/// Open a fresh, unnamed link. A confirmed loss allows one replacement across
/// the entire observation; an explicit interrupt or expired deadline does not.
pub fn observe(
    address: Ipv4Net,
    packets: u32,
    timeout: Duration,
    mut on_open: impl FnMut(DeviceGeneration) -> io::Result<()>,
) -> io::Result<Observation> {
    if packets == 0 || timeout.is_zero() || address.prefix_len() == 0 {
        return Err(ErrorKind::InvalidInput.into());
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(ErrorKind::InvalidInput)?;
    let desired = DesiredNetwork {
        addresses: vec![address.into()],
        routes: vec![],
        mtu: 1500,
        disable_offload: true,
    };
    let mut total = Observation {
        packets: 0,
        bytes: 0,
        generation: DeviceGeneration::INITIAL,
    };
    // A partial batch can hide EOF behind its last good packet; the next read
    // would report Interrupted instead. This is a diagnostic, not a throughput benchmark.
    let mut slot = [PacketBuffer::new()];
    loop {
        if Instant::now() >= deadline {
            return Err(ErrorKind::TimedOut.into());
        }
        let device = OsTunDevice::open_isolated_linux(&desired, total.generation)?;
        on_open(total.generation)?;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(ErrorKind::TimedOut)?;
            match device.recv_batch_timeout(&mut slot, remaining) {
                Ok(1) => {
                    total.packets += 1;
                    total.bytes += slot[0].len() as u64;
                    if total.packets == packets {
                        return Ok(total);
                    }
                }
                Ok(_) => return Err(ErrorKind::InvalidData.into()),
                Err(e)
                    if e.kind() == ErrorKind::UnexpectedEof
                        && total.generation == DeviceGeneration::INITIAL =>
                {
                    total.generation = total.generation.next().ok_or(ErrorKind::InvalidData)?;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
    }
}
