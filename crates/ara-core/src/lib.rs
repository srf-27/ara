//! Contract 3. Logical peer session and its offline driver.

mod direct_quinn;
mod file_quinn;
pub mod fragment;
pub mod path_probe;
pub mod redundancy;
pub mod scheduler;
pub mod session_v2;

use ara_proto::{ErrorCode, IpPacket, PathId, PeerId, SessionId};
use ara_transport::{ReliableStream, TransportKind};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathStatsSnapshot {
    pub path_id: PathId,
    pub transport: TransportKind,
    pub rtt: Duration,
    pub jitter: Duration,
    pub loss_ppm: u32,
    pub samples: u64,
    pub last_sample_at: Option<Instant>,
}

impl PathStatsSnapshot {
    pub fn is_fresh(&self, now: Instant, max_age: Duration) -> bool {
        self.samples > 0
            && self
                .last_sample_at
                .and_then(|at| now.checked_duration_since(at))
                .is_some_and(|age| age <= max_age)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub peer_id: PeerId,
    pub session_id: SessionId,
    pub paths: Arc<[PathStatsSnapshot]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamPurpose {
    Control,
    File,
    TcpSplit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    PathsChanged,
    Closed(ErrorCode),
}

pub struct StreamRequest {
    pub purpose: StreamPurpose,
    pub reply: oneshot::Sender<Result<ReliableStream, ErrorCode>>,
}

#[derive(Clone)]
pub struct PeerSessionHandle {
    ip: Option<mpsc::Sender<IpPacket>>,
    direct: Option<Arc<direct_quinn::Route>>,
    streams: mpsc::Sender<StreamRequest>,
    state: watch::Receiver<SessionSnapshot>,
    events: Arc<broadcast::Receiver<SessionEvent>>,
}

fn queue_error<T>(err: mpsc::error::TrySendError<T>) -> ErrorCode {
    match err {
        mpsc::error::TrySendError::Full(_) => ErrorCode::Busy,
        mpsc::error::TrySendError::Closed(_) => ErrorCode::NotFound,
    }
}

impl PeerSessionHandle {
    fn with_stream_requests(
        peer_id: PeerId,
        session_id: SessionId,
        ip: Option<mpsc::Sender<IpPacket>>,
        streams: mpsc::Sender<StreamRequest>,
        capacity: usize,
    ) -> (
        Self,
        watch::Sender<SessionSnapshot>,
        broadcast::Sender<SessionEvent>,
    ) {
        let (state, snapshot) = watch::channel(SessionSnapshot {
            peer_id,
            session_id,
            paths: Arc::default(),
        });
        let (events, receiver) = broadcast::channel(capacity);
        (
            Self {
                ip,
                direct: None,
                streams,
                state: snapshot,
                events: Arc::new(receiver),
            },
            state,
            events,
        )
    }

    pub fn try_send_ip(&self, packet: &IpPacket) -> Result<(), ErrorCode> {
        let ip = self
            .ip
            .as_ref()
            .filter(|tx| !tx.is_closed())
            .ok_or(ErrorCode::NotFound)?;
        let _trust = self
            .direct
            .as_ref()
            .map(|route| {
                let trust = route.authorized()?;
                route.validate(packet, false)?;
                Ok::<_, ErrorCode>(trust)
            })
            .transpose()?;
        ip.try_reserve().map_err(queue_error)?.send(packet.clone());
        Ok(())
    }

    /// Recheck incoming packets at local delivery, rather than trusting an earlier queue admission.
    /// The synchronous callback must deliver only this batch and must not update the verifier.
    pub fn with_authorized_ip_egress<T>(
        &self,
        packets: &[IpPacket],
        deliver: impl FnOnce() -> T,
    ) -> Result<T, ErrorCode> {
        self.ip.as_ref().ok_or(ErrorCode::NotFound)?;
        let _trust = self
            .direct
            .as_ref()
            .map(|route| {
                let trust = route.authorized()?;
                for packet in packets {
                    route.validate(packet, true)?;
                }
                Ok::<_, ErrorCode>(trust)
            })
            .transpose()?;
        Ok(deliver())
    }

    pub async fn open_stream(&self, purpose: StreamPurpose) -> Result<ReliableStream, ErrorCode> {
        let (reply, response) = oneshot::channel();
        self.streams
            .try_send(StreamRequest { purpose, reply })
            .map_err(queue_error)?;
        response.await.map_err(|_| ErrorCode::NotFound)?
    }

    pub fn snapshot(&self) -> SessionSnapshot {
        self.state.borrow().clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SessionEvent> {
        self.events.resubscribe()
    }
}

pub struct MockSession {
    pub sent_ip: mpsc::Receiver<IpPacket>,
    pub streams: mpsc::Receiver<StreamRequest>,
    state: watch::Sender<SessionSnapshot>,
    events: broadcast::Sender<SessionEvent>,
}

impl MockSession {
    pub fn pair(
        peer_id: PeerId,
        session_id: SessionId,
        capacity: usize,
    ) -> (PeerSessionHandle, Self) {
        let (ip, sent_ip) = mpsc::channel(capacity);
        let (requests, streams) = mpsc::channel(capacity);
        let (handle, state, events) = PeerSessionHandle::with_stream_requests(
            peer_id,
            session_id,
            Some(ip),
            requests,
            capacity,
        );
        (
            handle,
            Self {
                sent_ip,
                streams,
                state,
                events,
            },
        )
    }

    pub fn set_paths(&mut self, paths: Vec<PathStatsSnapshot>) {
        self.state.send_modify(|s| s.paths = paths.into());
        let _ = self.events.send(SessionEvent::PathsChanged);
    }

    pub fn close(mut self, reason: ErrorCode) {
        self.sent_ip.close();
        self.streams.close();
        let _ = self.events.send(SessionEvent::Closed(reason));
    }
}
