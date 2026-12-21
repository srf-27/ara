//! Contract 5. Synchronous ingress for a caller-driven TCP split proxy.

pub mod split;

use ara_proto::{ErrorCode, IpPacket};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "only Bypass allows forwarding the original packet"]
pub enum TcpDisposition {
    Bypass,
    Consumed,
    Rejected(ErrorCode),
}

pub trait TcpSplitIngress {
    fn ingest(&mut self, packet: &IpPacket, now: Instant) -> TcpDisposition;
    fn poll(&mut self, now: Instant) -> Option<IpPacket>;
    fn next_deadline(&self) -> Option<Instant>;
}

/// One scripted decision and one independently scheduled packet back to the host.
pub struct MockProxyIngress {
    pub disposition: TcpDisposition,
    pub output: Option<(Instant, IpPacket)>,
}

impl TcpSplitIngress for MockProxyIngress {
    fn ingest(&mut self, _packet: &IpPacket, _now: Instant) -> TcpDisposition {
        self.disposition
    }

    fn poll(&mut self, now: Instant) -> Option<IpPacket> {
        self.output
            .take_if(|(at, _)| *at <= now)
            .map(|(_, packet)| packet)
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.output.as_ref().map(|(at, _)| *at)
    }
}
