//! Safe offline smoke run. No adapter, driver, IP addresses or network sockets.
use ara_platform::{DeviceGeneration, MockTunDevice, batch_bench};
use ara_proto::PacketBuffer;
use std::{
    io, thread,
    time::{Duration, Instant},
};

fn main() -> io::Result<()> {
    const WIDTH: usize = 32;
    const PAYLOAD: usize = 1400;
    const BATCHES: usize = 10_000;
    const MAX_WAIT: Duration = Duration::from_secs(2);
    let tun = MockTunDevice::new(DeviceGeneration::INITIAL, 1500, WIDTH);
    let mut verified = 0_u64;
    let start = Instant::now();
    batch_bench::run(&tun, |port| {
        let mut packets = Vec::with_capacity(WIDTH);
        for batch in 0..BATCHES {
            packets.clear();
            for slot in 0..WIDTH {
                let mut data = vec![0; PAYLOAD];
                data[..8].copy_from_slice(&((batch * WIDTH + slot) as u64).to_be_bytes());
                let packet = PacketBuffer::from(data);
                tun.push_inbound(packet.clone())?;
                packets.push(packet);
            }
            let mut seen = 0;
            while seen < WIDTH {
                let input = port.read(MAX_WAIT)?;
                if packets.get(seen..seen + input.len()) != Some(input.as_slice()) {
                    return Err(io::Error::other("read order/content mismatch"));
                }
                seen += input.len();
                port.try_write(&input)?;
                // More than four fragments can fill the handoff before we drain the mock.
                // Limit outstanding work to the most recent input batch.
                let deadline = Instant::now() + MAX_WAIT;
                for expected in input {
                    loop {
                        if let Some(delivered) = tun.pop_outbound() {
                            if delivered != expected {
                                return Err(io::Error::other("writer mismatch"));
                            }
                            verified += delivered.len() as u64;
                            break;
                        }
                        if Instant::now() >= deadline {
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                        thread::yield_now();
                    }
                }
            }
        }
        Ok(())
    })?;
    let seconds = start.elapsed().as_secs_f64();
    assert_eq!(verified, (WIDTH * BATCHES * PAYLOAD) as u64);
    assert!(tun.is_interrupted());
    println!(
        "source=synthetic_mock physical_gate=NOT_RUN payload_bytes={PAYLOAD} packets={} verified_bytes={verified} wall_s={seconds:.6} mock_mbps={:.3}",
        WIDTH * BATCHES,
        verified as f64 * 8.0 / seconds / 1e6
    );
    Ok(())
}
