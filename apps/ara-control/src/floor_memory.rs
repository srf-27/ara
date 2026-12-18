//! Serialized test row; uses the real transitions without a database or network.
use std::{
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::sync::oneshot;

use super::*;

pub(crate) enum Step {
    Pass,
    FailBefore,
    LoseReply,
    Hold(oneshot::Sender<()>, oneshot::Receiver<()>),
}

type FetchPause = (oneshot::Sender<()>, oneshot::Receiver<()>);

pub(crate) struct Memory {
    fetch_pause: Mutex<Option<FetchPause>>,
    scope: (PeerId, [u8; 16]),
    row: Mutex<Option<Stored>>,
    steps: Mutex<VecDeque<Step>>,
    inspections: AtomicUsize,
}

impl Memory {
    pub(crate) fn new(authority: PeerId, network: [u8; 16], committed: Option<u64>) -> Self {
        Self {
            fetch_pause: Mutex::new(None),
            scope: (authority, network),
            row: Mutex::new(committed.map(|committed| Stored {
                committed,
                committed_digest: None,
                committed_frame: None,
                pending: None,
            })),
            steps: Mutex::default(),
            inspections: AtomicUsize::new(0),
        }
    }

    pub(crate) fn replace_committed_frame(&self, frame: Option<SignedSnapshot>) {
        self.row.lock().unwrap().as_mut().unwrap().committed_frame = frame;
    }

    pub(crate) fn hold_next_fetch(
        &self,
        entered: oneshot::Sender<()>,
        resume: oneshot::Receiver<()>,
    ) {
        *self.fetch_pause.lock().unwrap() = Some((entered, resume));
    }

    pub(crate) fn script(&self, steps: impl IntoIterator<Item = Step>) {
        self.steps.lock().unwrap().extend(steps);
    }

    pub(crate) fn inspections(&self) -> usize {
        self.inspections.load(Ordering::Relaxed)
    }

    pub(crate) fn floor(&self) -> Option<Floor> {
        self.row.lock().unwrap().as_ref().map(Stored::floor)
    }
}

impl SignedFloor for Memory {
    fn fetch_committed<'a>(
        &'a self,
        authority: PeerId,
        network: [u8; 16],
        version: u64,
        digest: [u8; 32],
    ) -> SnapshotReply<'a> {
        Box::pin(async move {
            if self.scope != (authority, network) {
                return Err(ErrorCode::NotFound);
            }
            let frame = {
                let row = self.row.lock().unwrap();
                let row = row.as_ref().ok_or(ErrorCode::NotFound)?;
                if row.floor() != Floor::Bound(version, digest) {
                    return Err(ErrorCode::Rollback);
                }
                row.committed_frame.clone().ok_or(ErrorCode::Rollback)?
            };
            let pause = self.fetch_pause.lock().unwrap().take();
            if let Some((entered, resume)) = pause {
                entered.send(()).unwrap();
                resume.await.map_err(|_| ErrorCode::Busy)?;
            }
            Ok(frame)
        })
    }

    fn apply<'a>(&'a self, authority: PeerId, network: [u8; 16], op: Operation<'a>) -> Reply<'a> {
        if matches!(op, Operation::Inspect) {
            self.inspections.fetch_add(1, Ordering::Relaxed);
        }
        Box::pin(async move {
            if self.scope != (authority, network) {
                return Err(ErrorCode::NotFound);
            }
            let step = self.steps.lock().unwrap().pop_front().unwrap_or(Step::Pass);
            if matches!(step, Step::FailBefore) {
                return Err(ErrorCode::Busy);
            }
            let floor = {
                let mut row = self.row.lock().unwrap();
                let next =
                    Stored::transition(row.clone(), authority, network, op, system_clock()())?;
                row.insert(next).floor()
            };
            // Simulate delivery after the transaction has released the row lock.
            match step {
                Step::LoseReply => return Err(ErrorCode::Busy),
                Step::Hold(entered, resume) => {
                    entered.send(()).unwrap();
                    resume.await.map_err(|_| ErrorCode::Busy)?;
                }
                _ => {}
            }
            Ok(floor)
        })
    }
}
