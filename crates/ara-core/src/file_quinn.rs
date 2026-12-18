//! Dedicated file connections use the C1 File protocol on every post-bind stream;
//! there is no purpose byte on the wire.
use super::{PeerSessionHandle, SessionEvent, StreamPurpose, StreamRequest};
use ara_identity::AuthenticatedPeer;
use ara_proto::ErrorCode;
use ara_transport::BoundQuinnSession;
use std::{num::NonZeroUsize, sync::Arc};
use tokio::sync::mpsc;

impl PeerSessionHandle {
    /// Use a dedicated, already-bound file connection inside the current Tokio runtime.
    /// The policy must use the owning network's current ACL, not its value at bind time.
    /// The receiver must independently check the bound peer and each incoming file offer.
    pub fn from_file_quinn(
        bound: Arc<BoundQuinnSession>,
        queue_capacity: NonZeroUsize,
        check_acl: impl Fn(&AuthenticatedPeer) -> Result<(), ErrorCode> + Send + Sync + 'static,
    ) -> Self {
        let (requests, mut incoming) = mpsc::channel::<StreamRequest>(queue_capacity.get());
        let (handle, _state, events) = Self::with_stream_requests(
            bound.peer().peer_id(),
            bound.peer().context().session_id,
            None,
            requests,
            queue_capacity.get(),
        );
        tokio::spawn(async move {
            loop {
                let mut request = tokio::select! {
                    biased;
                    _ = bound.closed() => {
                        let _ = events.send(SessionEvent::Closed(ErrorCode::NotFound));
                        return;
                    }
                    request = incoming.recv() => match request {
                        Some(request) => request,
                        None => return,
                    },
                };
                if request.reply.is_closed() {
                    continue;
                }
                let result = if request.purpose != StreamPurpose::File {
                    Err(ErrorCode::Forbidden)
                } else if let Err(reason) = check_acl(bound.peer()) {
                    Err(reason)
                } else {
                    tokio::select! {
                        _ = request.reply.closed() => continue,
                        opened = bound.open_stream() => opened
                            .map_err(|_| ErrorCode::NotFound)
                            .and_then(|stream| check_acl(bound.peer()).map(|()| stream)),
                    }
                };
                let _ = request.reply.send(result);
            }
        });
        handle
    }
}
