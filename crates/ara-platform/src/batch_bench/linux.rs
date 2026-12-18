use super::{BATCH, Port, workers};
use ara_proto::PacketBuffer;
use std::io::{self, ErrorKind};
use tun_rs::{DeviceBuilder, GROTable, IDEAL_BATCH_SIZE, Layer, SyncDevice, VIRTIO_NET_HDR_LEN};

const MTU: u16 = 1500;

/// Lab-only, unnumbered, kernel-named TUN. Each clone is a separate queue, not a
/// duplicated descriptor. Assign one driver per queue in an isolated test namespace.
pub struct LinuxQueue(SyncDevice);

impl LinuxQueue {
    /// Requires ARA_TUN_LAB=isolated, private network and mount namespaces
    /// distinct from PID 1, and a pinned read-only /dev/net/tun device mount.
    pub fn open(count: usize, offload: bool) -> io::Result<Vec<Self>> {
        if !(1..=8).contains(&count) {
            return Err(ErrorKind::InvalidInput.into());
        }
        super::lab::preflight()?;
        let dev = DeviceBuilder::new()
            .layer(Layer::L3)
            .mtu(MTU)
            .multi_queue(true)
            .offload(offload)
            .build_sync()?;
        let mut queues = Vec::with_capacity(count);
        for _ in 1..count {
            let clone = dev.try_clone()?;
            clone.set_nonblocking(true)?;
            queues.push(Self(clone));
        }
        dev.set_nonblocking(true)?;
        queues.push(Self(dev));
        Ok(queues)
    }

    pub fn name(&self) -> io::Result<String> {
        self.0.name()
    }

    /// Actual (TCP, UDP) GSO. Older kernels can accept TCP but reject UDP.
    pub fn offloads(&self) -> (bool, bool) {
        (self.0.tcp_gso(), self.0.udp_gso())
    }

    pub fn run<T>(self, driver: impl FnOnce(&Port) -> io::Result<T>) -> io::Result<T> {
        let dev = self.0;
        let mut input = vec![0; VIRTIO_NET_HDR_LEN + u16::MAX as usize];
        let mut segments = vec![vec![0; usize::from(MTU)]; IDEAL_BATCH_SIZE];
        let mut sizes = [0; IDEAL_BATCH_SIZE];
        let mut gro = GROTable::default();
        let offset = if dev.tcp_gso() { VIRTIO_NET_HDR_LEN } else { 0 };
        let capacity = if dev.tcp_gso() {
            u16::MAX as usize
        } else {
            usize::from(MTU)
        };
        let mut output: Vec<_> = (0..BATCH)
            .map(|_| Vec::with_capacity(offset + capacity))
            .collect();
        workers(
            MTU,
            || Ok(()),
            || {
                let mut n = dev.recv_multiple(&mut input, &mut segments, &mut sizes, 0)?;
                // Without virtio, tun-rs reads just one packet per recv_multiple.
                if offset == 0 && n == 1 {
                    let start = std::time::Instant::now();
                    while n < segments.len() && super::may_drain(n, start.elapsed()) {
                        match dev.recv(&mut segments[n]) {
                            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                            Ok(len) => {
                                sizes[n] = len;
                                n += 1;
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                    }
                }
                if n == 0 || sizes[..n].contains(&0) {
                    return Err(ErrorKind::UnexpectedEof.into());
                }
                Ok((0..n)
                    .map(|i| PacketBuffer::copy_from_slice(&segments[i][..sizes[i]]))
                    .collect())
            },
            |packets, _| {
                let out = &mut output[..packets.len()];
                for (buf, packet) in out.iter_mut().zip(packets) {
                    buf.clear();
                    buf.resize(offset, 0);
                    buf.extend_from_slice(&packet);
                }
                // This API counts bytes, not C4 packets. A partial error must
                // fail the trial, never cause replay of already committed packets.
                let bytes = dev.send_multiple(&mut gro, out, offset)?;
                if bytes == 0 || (offset == 0 && bytes != out.iter().map(Vec::len).sum::<usize>()) {
                    return Err(ErrorKind::WriteZero.into());
                }
                Ok(())
            },
            driver,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_queue_counts_never_open_a_device() {
        for n in [0, 9] {
            assert!(
                matches!(LinuxQueue::open(n, false), Err(e) if e.kind() == ErrorKind::InvalidInput)
            );
        }
    }
}
