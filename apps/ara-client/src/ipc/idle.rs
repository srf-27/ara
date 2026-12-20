use ara_proto::{
    ErrorCode,
    ipc::{Body, Command, Request, Snapshot},
};
use prost::Message;
use std::collections::HashMap;

enum RequestRecord {
    Snapshot(u64),
    Denied(blake3::Hash),
}

/// One read-only service instance for one authenticated launcher.
#[derive(Default)]
pub struct IdleSnapshotState {
    issued: u64,
    requests: HashMap<u64, RequestRecord>,
}

impl IdleSnapshotState {
    pub const CAPACITY: usize = 4096;

    /// Both transports validate the canonical Envelope before dispatch.
    pub fn handle(&mut self, id: u64, command: Command) -> Body {
        if id == 0 {
            return Body::Error(ErrorCode::InvalidFrame as i32);
        }
        // Never evict a previous ID, including one used for a denied command.
        if self.requests.len() >= Self::CAPACITY && !self.requests.contains_key(&id) {
            return Body::Error(ErrorCode::Busy as i32);
        }
        let entry = self.requests.entry(id);
        if matches!(command, Command::GetSnapshot(())) {
            return match entry.or_insert_with(|| {
                self.issued += 1;
                RequestRecord::Snapshot(self.issued)
            }) {
                RequestRecord::Snapshot(sequence) => Body::Snapshot(Snapshot {
                    sequence: *sequence,
                    ..Snapshot::default()
                }),
                RequestRecord::Denied(_) => Body::Error(ErrorCode::Replay as i32),
            };
        }

        // Keep the tag and arguments bound to the ID without retaining grants or room codes.
        let request = Request {
            command: Some(command),
        };
        let digest = blake3::hash(&request.encode_to_vec());
        match entry.or_insert(RequestRecord::Denied(digest)) {
            RequestRecord::Denied(prior) if *prior == digest => {
                Body::Error(ErrorCode::Forbidden as i32)
            }
            _ => Body::Error(ErrorCode::Replay as i32),
        }
    }
}

#[test]
fn a_full_window_preserves_denied_requests_and_their_arguments() {
    let mut state = IdleSnapshotState::default();
    assert_eq!(
        state.handle(0, Command::GetSnapshot(())),
        Body::Error(ErrorCode::InvalidFrame as i32)
    );
    let forbidden = Body::Error(ErrorCode::Forbidden as i32);
    let replay = Body::Error(ErrorCode::Replay as i32);
    for id in 1..=IdleSnapshotState::CAPACITY as u64 {
        assert_eq!(state.handle(id, Command::DeclineFile(id)), forbidden);
    }
    assert_eq!(
        state.handle(u64::MAX, Command::GetSnapshot(())),
        Body::Error(ErrorCode::Busy as i32)
    );
    assert_eq!(state.handle(1, Command::DeclineFile(2)), replay);
    assert_eq!(state.handle(1, Command::PauseTransfer(1)), replay);
    assert_eq!(state.handle(1, Command::GetSnapshot(())), replay);
    assert_eq!(state.handle(1, Command::DeclineFile(1)), forbidden);
    assert_eq!(state.issued, 0);
}
