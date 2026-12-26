use std::time::{Duration, Instant};

use ara_identity::{BindContext, DeviceKey, SnapshotVerifier};
use ara_proto::{
    ErrorCode, PathId, PeerId,
    mux::{
        CandidateKey, ControlRecord, MAX_CANDIDATES_PER_ROUND, PathPurpose, StreamHeader,
        decode_record_len,
    },
};
use ara_transport::{BoundQuinnSession, QuinnSession};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_CANDIDATE_ATTEMPTS: u8 = 3;
pub const PER_CANDIDATE_TIMEOUT: Duration = Duration::from_secs(2);
pub const TOTAL_DIAL_BUDGET: Duration = Duration::from_secs(5);
pub const RETRY_BASE_MS: [u64; 2] = [100, 200];
pub const RETRY_JITTER_MAX_MS: u64 = 25;

/// Monotonic per-peer `PathId` allocator obeying Contract 3 odd/even parity rules.
/// Lexicographically smaller `PeerId` emits positive odd IDs (1, 3, ...);
/// larger `PeerId` emits positive even IDs (2, 4, ...). Never wraps or reuses.
#[derive(Debug, Clone)]
pub struct PathIdAllocator {
    next: Option<u64>,
    is_odd: bool,
}

impl PathIdAllocator {
    pub fn new(local: PeerId, remote: PeerId) -> Result<Self, ErrorCode> {
        if local.0 == remote.0 {
            return Err(ErrorCode::Forbidden);
        }
        let is_odd = local.0 < remote.0;
        Ok(Self {
            next: Some(if is_odd { 1 } else { 2 }),
            is_odd,
        })
    }

    pub fn is_odd_side(&self) -> bool {
        self.is_odd
    }

    pub fn next_id(&mut self) -> Result<PathId, ErrorCode> {
        let Some(current) = self.next else {
            return Err(ErrorCode::Expired);
        };
        self.next = current.checked_add(2);
        Ok(PathId(current))
    }

    pub fn validate_initiator(
        initiator: PeerId,
        other: PeerId,
        path_id: PathId,
    ) -> Result<(), ErrorCode> {
        if initiator.0 == other.0 {
            return Err(ErrorCode::Forbidden);
        }
        if path_id.0 == 0 {
            return Err(ErrorCode::InvalidFrame);
        }
        let expected_odd = initiator.0 < other.0;
        if (path_id.0 % 2 == 1) != expected_odd {
            return Err(ErrorCode::Forbidden);
        }
        Ok(())
    }
}

/// Non-resetting deadline shared across candidate dial attempts and retries.
#[derive(Debug, Clone, Copy)]
pub struct DialBudget {
    deadline: Instant,
}

impl DialBudget {
    pub fn new(now: Instant, caller_remaining: Duration) -> Self {
        Self {
            deadline: now + caller_remaining.min(TOTAL_DIAL_BUDGET),
        }
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn remaining(&self, now: Instant) -> Duration {
        self.deadline.saturating_duration_since(now)
    }

    pub fn attempt_timeout(&self, now: Instant) -> Option<Duration> {
        let rem = self.remaining(now);
        (!rem.is_zero()).then(|| rem.min(PER_CANDIDATE_TIMEOUT))
    }
}

/// Authorize a v2 QUIC path and fail closed if the negotiated ALPN does not match.
pub async fn authorize_v2_path(
    session: QuinnSession,
    key: &DeviceKey,
    context: BindContext,
    trust: &SnapshotVerifier,
    expected_alpn: &[u8],
    timeout: Duration,
) -> Result<BoundQuinnSession, ErrorCode> {
    let bound = session.authorize(key, context, trust, timeout).await?;
    if let Err(err) = bound.require_alpn(expected_alpn) {
        bound.close(err);
        return Err(err);
    }
    Ok(bound)
}

/// Compute retry delay for attempt 0 (after first failure) or 1 (after second failure).
pub fn retry_backoff(retry_index: u8, jitter_ms: u64) -> Option<Duration> {
    let base = *RETRY_BASE_MS.get(usize::from(retry_index))?;
    Some(Duration::from_millis(
        base + jitter_ms.min(RETRY_JITTER_MAX_MS),
    ))
}

/// Crossed-dial arbitration state for one `(generation, purpose)` round.
/// Only commits when both peers exchange immutable candidate sets for the same round,
/// agree on the sorted intersection winner, and exchange matching `Confirm` records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoundState {
    Collecting,
    AwaitingConfirm {
        winner: CandidateKey,
        local_confirmed: bool,
        remote_confirmed: bool,
    },
    Committed {
        winner: CandidateKey,
    },
    EmptyIntersection,
}

#[derive(Debug, Clone)]
pub struct DialRound {
    pub round: u64,
    pub purpose: PathPurpose,
    local_set: Vec<CandidateKey>,
    remote_set: Option<Vec<CandidateKey>>,
    state: RoundState,
}

impl DialRound {
    pub fn new(
        round: u64,
        purpose: PathPurpose,
        mut local_candidates: Vec<CandidateKey>,
    ) -> Result<Self, ErrorCode> {
        if round == 0
            || local_candidates.is_empty()
            || local_candidates.len() > MAX_CANDIDATES_PER_ROUND
        {
            return Err(ErrorCode::InvalidFrame);
        }
        local_candidates.sort();
        if !local_candidates.is_sorted_by(|a, b| a < b)
            || !local_candidates.iter().all(|c| c.path_id.0 != 0)
        {
            return Err(ErrorCode::InvalidFrame);
        }
        Ok(Self {
            round,
            purpose,
            local_set: local_candidates,
            remote_set: None,
            state: RoundState::Collecting,
        })
    }

    pub fn local_record(&self) -> ControlRecord {
        ControlRecord::Candidates {
            round: self.round,
            purpose: self.purpose,
            items: self.local_set.clone(),
        }
    }

    pub fn state(&self) -> &RoundState {
        &self.state
    }

    pub fn apply_remote_candidates(
        &mut self,
        round: u64,
        purpose: PathPurpose,
        items: Vec<CandidateKey>,
    ) -> Result<&RoundState, ErrorCode> {
        if round != self.round || purpose != self.purpose {
            return Err(ErrorCode::Replay);
        }
        if items.is_empty() || items.len() > MAX_CANDIDATES_PER_ROUND {
            return Err(ErrorCode::InvalidFrame);
        }
        if !items.is_sorted_by(|a, b| a < b) || !items.iter().all(|c| c.path_id.0 != 0) {
            return Err(ErrorCode::InvalidFrame);
        }
        if let Some(existing) = &self.remote_set {
            // Identical repeated candidate sets are idempotent; conflicting sets reject.
            return if *existing == items {
                Ok(&self.state)
            } else {
                Err(ErrorCode::Replay)
            };
        }
        let winner = items.iter().copied().find(|k| self.local_set.contains(k));
        self.remote_set = Some(items);
        self.state = match winner {
            Some(w) => RoundState::AwaitingConfirm {
                winner: w,
                local_confirmed: false,
                remote_confirmed: false,
            },
            None => RoundState::EmptyIntersection,
        };
        Ok(&self.state)
    }

    pub fn mark_local_confirmed(&mut self) -> Result<ControlRecord, ErrorCode> {
        let winner = match &mut self.state {
            RoundState::AwaitingConfirm {
                winner,
                local_confirmed,
                remote_confirmed,
            } => {
                *local_confirmed = true;
                let w = *winner;
                if *remote_confirmed {
                    self.state = RoundState::Committed { winner: w };
                }
                w
            }
            RoundState::Committed { winner } => *winner,
            _ => return Err(ErrorCode::InvalidFrame),
        };
        Ok(ControlRecord::Confirm {
            round: self.round,
            purpose: self.purpose,
            winner,
        })
    }

    pub fn apply_remote_confirm(
        &mut self,
        round: u64,
        purpose: PathPurpose,
        winner: CandidateKey,
    ) -> Result<&RoundState, ErrorCode> {
        if round != self.round || purpose != self.purpose {
            return Err(ErrorCode::Replay);
        }
        match &mut self.state {
            RoundState::AwaitingConfirm {
                winner: expected,
                local_confirmed,
                remote_confirmed,
            } => {
                if winner != *expected {
                    return Err(ErrorCode::Replay);
                }
                *remote_confirmed = true;
                let w = *expected;
                if *local_confirmed {
                    self.state = RoundState::Committed { winner: w };
                }
                Ok(&self.state)
            }
            RoundState::Committed { winner: expected } => {
                if winner == *expected {
                    Ok(&self.state)
                } else {
                    Err(ErrorCode::Replay)
                }
            }
            _ => Err(ErrorCode::InvalidFrame),
        }
    }
}

/// Write stream header `0x01` once at the opening of a v2 QUIC/TB control stream.
pub async fn write_control_stream_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
) -> Result<(), ErrorCode> {
    writer
        .write_all(&[StreamHeader::Control.encode()])
        .await
        .map_err(|_| ErrorCode::NotFound)
}

/// Read and strictly validate stream header byte on an incoming v2 bidirectional stream.
pub async fn read_stream_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<StreamHeader, ErrorCode> {
    let mut byte = [0u8; 1];
    reader
        .read_exact(&mut byte)
        .await
        .map_err(|_| ErrorCode::InvalidLength)?;
    StreamHeader::decode(byte[0])
}

pub async fn write_control_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    record: &ControlRecord,
) -> Result<(), ErrorCode> {
    let bytes = record.encode_record()?;
    writer
        .write_all(&bytes)
        .await
        .map_err(|_| ErrorCode::NotFound)
}

/// Validate the 4-byte length prefix BEFORE allocating the record buffer.
pub async fn read_control_record<R: AsyncRead + Unpin>(
    reader: &mut R,
    allow_tr_overlay: bool,
) -> Result<ControlRecord, ErrorCode> {
    let mut prefix = [0u8; 4];
    reader
        .read_exact(&mut prefix)
        .await
        .map_err(|_| ErrorCode::InvalidLength)?;
    let len = decode_record_len(prefix)?;
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|_| ErrorCode::InvalidLength)?;
    ControlRecord::decode_record_body(&body, allow_tr_overlay)
}
