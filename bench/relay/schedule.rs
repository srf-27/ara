//! Test-only scheduling. The bulk task can wait; an individual P1 decision never does.
use ara_proto::{OverlayHeader, TrafficClass};
use bytes::Bytes;
use governor::{
    DefaultDirectRateLimiter, Quota, RateLimiter, middleware::StateInformationMiddleware,
};
use quinn::Connection;
use std::{
    num::NonZeroU32,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Attempt {
    Denied,
    Primary,
    Suppressed,
    Duplicated,
}

pub struct DeviceBudget {
    shared: DefaultDirectRateLimiter<StateInformationMiddleware>,
    bulk: DefaultDirectRateLimiter,
}

fn limiter(rate: u32, burst: u32) -> DefaultDirectRateLimiter {
    let period = Duration::from_nanos(1_000_000_000_u64.div_ceil(rate.into()));
    let quota = Quota::with_period(period)
        .unwrap()
        .allow_burst(NonZeroU32::new(burst).unwrap());
    RateLimiter::direct(quota)
}

impl DeviceBudget {
    pub fn new(bytes_per_sec: u32, burst: u32) -> Self {
        assert!((8..=1_000_000_000).contains(&bytes_per_sec) && burst >= 8);
        Self {
            shared: limiter(bytes_per_sec, burst).with_middleware(),
            bulk: limiter(bytes_per_sec / 8 * 7, burst / 8 * 7),
        }
    }

    pub async fn admit_bulk(&self, bytes: NonZeroU32) {
        self.bulk
            .until_n_ready(bytes)
            .await
            .expect("chunk > bulk burst");
        self.admit_file_only(bytes).await;
    }

    pub(super) async fn admit_file_only(&self, bytes: NonZeroU32) {
        self.shared
            .until_n_ready(bytes)
            .await
            .expect("chunk > device burst");
    }

    fn ready(connection: &Connection, len: usize) -> bool {
        connection
            .max_datagram_size()
            .is_some_and(|limit| len <= limit)
            && connection.datagram_send_buffer_space() >= len
            && connection.close_reason().is_none()
    }

    pub fn send_p1(
        &self,
        primary: &Connection,
        other: Option<&Connection>,
        breaker: &JointLoss,
        packet: Bytes,
    ) -> (bool, bool) {
        let attempt = self.send_at(primary, other, breaker, packet, Instant::now());
        (attempt != Attempt::Denied, attempt == Attempt::Duplicated)
    }

    pub(super) fn send_at(
        &self,
        primary: &Connection,
        other: Option<&Connection>,
        breaker: &JointLoss,
        packet: Bytes,
        now: Instant,
    ) -> Attempt {
        let Ok((header, fragment, body)) = OverlayHeader::decode_packet(&packet) else {
            return Attempt::Denied;
        };
        if header.class != TrafficClass::Realtime || !Self::ready(primary, packet.len()) {
            return Attempt::Denied;
        }
        let n = NonZeroU32::new(packet.len() as u32).unwrap();
        let Ok(Ok(debit)) = self.shared.check_n(n) else {
            return Attempt::Denied;
        };
        if primary.send_datagram(packet.clone()).is_err() {
            return Attempt::Denied;
        }
        let Some(path) = other else {
            return Attempt::Primary;
        };
        // Check spare capacity at the primary debit without charging a suppressed copy.
        if fragment.is_some()
            || body.len() > 256
            || path.stable_id() == primary.stable_id()
            || !Self::ready(path, packet.len())
            || debit.remaining_burst_capacity() < n.get()
        {
            return Attempt::Primary;
        }
        if !breaker.allowed(now) {
            return Attempt::Suppressed;
        }
        if matches!(self.shared.check_n(n), Ok(Ok(_))) && path.send_datagram(packet).is_ok() {
            Attempt::Duplicated
        } else {
            Attempt::Primary
        }
    }
}

#[derive(Default)]
pub struct JointLoss {
    samples: u8,
    primary_lost: u8,
    joint: u8,
    retry_at: Option<Instant>,
}

impl JointLoss {
    pub fn allowed(&self, now: Instant) -> bool {
        self.retry_at.is_none_or(|instant| now >= instant)
    }

    // Caller reports only paired attempts, never unsent or single-path sequences.
    pub fn observe(&mut self, now: Instant, primary_lost: bool, other_lost: bool) {
        if !self.allowed(now) {
            return;
        }
        self.samples += 1;
        self.primary_lost += u8::from(primary_lost);
        self.joint += u8::from(primary_lost && other_lost);
        if self.samples == 32 {
            let correlated = self.primary_lost >= 4 && 4 * self.joint >= 3 * self.primary_lost;
            *self = Self {
                retry_at: correlated.then(|| now + Duration::from_secs(1)),
                ..Self::default()
            };
        }
    }
}

#[test]
fn joint_loss_requires_paired_evidence_and_recovers() {
    let now = Instant::now();
    let mut breaker = JointLoss::default();
    for i in 0..32 {
        breaker.observe(now, i % 8 == 0, false);
    }
    assert!(breaker.allowed(now));
    for i in 0..32 {
        breaker.observe(now, i < 4, i < 3);
    }
    assert!(!breaker.allowed(now + Duration::from_millis(999)));
    assert!(breaker.allowed(now + Duration::from_secs(1)));
}
