//! Contract 2. Bounded handoff to a physical path driver.

pub mod congestion;
mod quinn_session;
pub mod tls_fallback;

pub use congestion::{AraBbr, AraBbrConfig};

pub use quinn_session::{
    BoundQuinnSession, DATAGRAM_SEND_BUFFER_BYTES, LoopbackQuinnEndpoint, PeerAllowlist,
    PeerQuinnEndpoint, PendingQuinnIncoming, QuinnSession, quinn_client_config, quinn_mesh_configs,
    quinn_server_config,
};
pub use tls_fallback::{
    BoundTbSession, BoundTrSession, TB_APP_INBOUND_LIMIT, TB_PROTOCOL_MAX_STREAMS, TbStream,
    authorize_tls_stream,
};

use ara_proto::{ErrorCode, PacketBuffer};
use std::{
    io::{self, ErrorKind},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, Join, duplex, join},
    sync::mpsc::{self, error::TrySendError},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportStatsSnapshot {
    pub rtt: Duration,
    pub sent_packets: u64,
    pub udp_tx_datagrams: u64,
    pub udp_tx_bytes: u64,
    pub udp_rx_datagrams: u64,
    pub udp_rx_bytes: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub cwnd: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Quic,
    Tls,
}

/// Use shutdown() for FIN, or into_inner() to own and drop each direction separately.
pub type ReliableStream =
    Join<Box<dyn AsyncRead + Send + Unpin>, Box<dyn AsyncWrite + Send + Unpin>>;

/// Two pipes let dropping the reader signal BrokenPipe independently of the writer.
pub fn mock_stream_pair(capacity: usize) -> (ReliableStream, ReliableStream) {
    let (a_tx, b_rx) = duplex(capacity);
    let (b_tx, a_rx) = duplex(capacity);
    (
        join(Box::new(a_rx), Box::new(a_tx)),
        join(Box::new(b_rx), Box::new(b_tx)),
    )
}

pub enum TransportEvent {
    Datagram(PacketBuffer),
    IncomingStream(ReliableStream),
    Closed(ErrorCode),
}

pub enum PhysicalTransport {
    Quic(TransportIo),
    Tls(TransportIo),
}

pub struct TransportIo {
    max_datagram_size: usize,
    datagrams: Option<mpsc::Sender<PacketBuffer>>,
    events: Option<mpsc::Receiver<TransportEvent>>,
}

impl PhysicalTransport {
    pub fn kind(&self) -> TransportKind {
        match self {
            Self::Quic(_) => TransportKind::Quic,
            Self::Tls(_) => TransportKind::Tls,
        }
    }

    /// Success means queued. Only WouldBlock permits retrying the same packet on this path.
    pub fn try_send_datagram(&self, packet: &PacketBuffer) -> io::Result<()> {
        let (Self::Quic(io) | Self::Tls(io)) = self;
        if packet.len() > io.max_datagram_size {
            return Err(ErrorKind::InvalidInput.into());
        }
        let datagrams = io.datagrams.as_ref().ok_or(ErrorKind::BrokenPipe)?;
        let permit = datagrams.try_reserve().map_err(|e| match e {
            TrySendError::Full(()) => ErrorKind::WouldBlock,
            TrySendError::Closed(()) => ErrorKind::BrokenPipe,
        })?;
        permit.send(packet.clone());
        Ok(())
    }

    pub async fn next_event(&mut self) -> Option<TransportEvent> {
        let (Self::Quic(io) | Self::Tls(io)) = self;
        let event = io.events.as_mut()?.recv().await;
        if matches!(event, None | Some(TransportEvent::Closed(_))) {
            io.datagrams = None;
            // Closing alone retains unreachable streams queued behind Closed.
            io.events = None;
        }
        event
    }
}

/// Driver end of an in-memory path. Drop it to simulate abrupt path loss.
pub struct MockTransport {
    pub sent: mpsc::Receiver<PacketBuffer>,
    pub events: mpsc::Sender<TransportEvent>,
}

impl MockTransport {
    pub fn pair(
        kind: TransportKind,
        max_datagram_size: usize,
        capacity: usize,
    ) -> (PhysicalTransport, Self) {
        let (datagrams, sent) = mpsc::channel(capacity);
        let (events, incoming) = mpsc::channel(capacity);
        let io = TransportIo {
            max_datagram_size,
            datagrams: Some(datagrams),
            events: Some(incoming),
        };
        let path = match kind {
            TransportKind::Quic => PhysicalTransport::Quic(io),
            TransportKind::Tls => PhysicalTransport::Tls(io),
        };
        (path, Self { sent, events })
    }
}
