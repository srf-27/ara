//! Bounded work-conserving chunk assignment for one file on dedicated streams.
use ara_proto::ErrorCode;

pub const DEFAULT_CHUNK_LANES: usize = 4;
pub const MAX_CHUNK_LANES: usize = 8;

/// A lane can hold one unique chunk until its caller validates the peer acknowledgement.
/// On stream failure abort this instance; reconstruct remaining work from durable state,
/// not from these in-memory assignments.
pub struct ChunkDispatch {
    in_flight: [Option<u64>; MAX_CHUNK_LANES],
    lanes: usize,
    next: u64,
    chunks: u64,
}

impl ChunkDispatch {
    pub fn new(chunks: u64, lanes: usize) -> Result<Self, ErrorCode> {
        if !(DEFAULT_CHUNK_LANES..=MAX_CHUNK_LANES).contains(&lanes) {
            return Err(ErrorCode::InvalidLength);
        }
        Ok(Self {
            in_flight: [None; MAX_CHUNK_LANES],
            lanes,
            next: 0,
            chunks,
        })
    }

    /// Allocate when this lane is ready; other lanes never wait for its credit.
    pub fn assign(&mut self, lane: usize) -> Result<Option<u64>, ErrorCode> {
        let slot = self.in_flight[..self.lanes]
            .get_mut(lane)
            .ok_or(ErrorCode::InvalidFrame)?;
        if slot.is_some() {
            return Err(ErrorCode::Busy);
        }
        if self.next == self.chunks {
            return Ok(None);
        }
        *slot = Some(self.next);
        self.next += 1;
        Ok(*slot)
    }

    pub fn acknowledge(&mut self, lane: usize, chunk: u64) -> Result<(), ErrorCode> {
        let slot = self.in_flight[..self.lanes]
            .get_mut(lane)
            .ok_or(ErrorCode::InvalidFrame)?;
        if *slot != Some(chunk) {
            return Err(ErrorCode::InvalidFrame);
        }
        *slot = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_overbooking_or_cross_lane_acknowledgements() {
        for invalid in [0, 3, 9, usize::MAX] {
            assert!(ChunkDispatch::new(2, invalid).is_err());
        }
        let mut work = ChunkDispatch::new(2, DEFAULT_CHUNK_LANES).unwrap();
        assert_eq!(work.assign(0), Ok(Some(0)));
        assert_eq!(work.assign(0), Err(ErrorCode::Busy));
        assert_eq!(work.assign(4), Err(ErrorCode::InvalidFrame));
        assert_eq!(work.acknowledge(1, 0), Err(ErrorCode::InvalidFrame));
        assert_eq!(work.acknowledge(0, 1), Err(ErrorCode::InvalidFrame));
        assert_eq!(work.assign(1), Ok(Some(1)));
        assert_eq!(work.acknowledge(1, 1), Ok(()));
        assert_eq!(work.assign(1), Ok(None));
        assert_eq!(work.acknowledge(1, 1), Err(ErrorCode::InvalidFrame));
        assert_eq!(work.acknowledge(0, 0), Ok(()));
        assert_eq!(work.assign(0), Ok(None));
    }
}
