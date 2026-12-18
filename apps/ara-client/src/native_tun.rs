//! Capture metadata from an ephemeral Ara TUN in an explicitly isolated Linux lab.
use ara_platform::{
    DesiredNetwork, DeviceGeneration, OsTunDevice,
    linux_route::{LAB_ADDRESS, LabRouteWake},
};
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

#[derive(Clone, Copy, Debug)]
pub enum Event {
    Ready(DeviceGeneration),
    LabRouteRestored(DeviceGeneration),
}

/// Open a fresh, unnamed link. A confirmed loss allows one replacement across
/// the entire observation; an explicit interrupt or expired deadline does not.
pub fn observe(
    address: Ipv4Net,
    packets: u32,
    timeout: Duration,
    repair_lab_route: bool,
    mut on_event: impl FnMut(Event) -> io::Result<()>,
) -> io::Result<Observation> {
    if packets == 0 || timeout.is_zero() || address.prefix_len() == 0 {
        return Err(ErrorKind::InvalidInput.into());
    }
    if repair_lab_route && address != LAB_ADDRESS {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "the route lab requires 198.18.0.1/24",
        ));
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
        let mut monitor = if repair_lab_route {
            let monitor = device.observe_isolated_lab_route()?;
            device.install_isolated_lab_route()?;
            Some(monitor)
        } else {
            None
        };
        on_event(Event::Ready(total.generation))?;
        loop {
            let read = (|| {
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
                    .ok_or(ErrorKind::TimedOut)?;
                let Some(monitor) = &mut monitor else {
                    return device.recv_batch_timeout(&mut slot, remaining);
                };
                loop {
                    match monitor.wait(deadline)? {
                        LabRouteWake::Tun => {
                            return device.recv_batch_timeout(&mut slot, Duration::ZERO);
                        }
                        LabRouteWake::Audit => {
                            if device.ensure_isolated_lab_route()? {
                                on_event(Event::LabRouteRestored(total.generation))?;
                            }
                        }
                    }
                }
            })();
            match read {
                Ok(1) => {
                    total.packets += 1;
                    total.bytes += slot[0].len() as u64;
                    if total.packets == packets {
                        return Ok(total);
                    }
                }
                Ok(_) => return Err(ErrorKind::InvalidData.into()),
                Err(e)
                    if repair_lab_route
                        && e.kind() == ErrorKind::TimedOut
                        && Instant::now() < deadline => {}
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
