use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

use ara_proto::ErrorCode;

static NEXT_BUDGET_ID: AtomicU64 = AtomicU64::new(1);

pub const DAEMON_PARENT_BUDGET_BYTES: usize = 256 * 1024 * 1024;
pub const DAEMON_CONTROL_RESERVE_BYTES: usize = 16 * 1024 * 1024;
pub const REASSEMBLY_SUB_BUDGET_BYTES: usize = 16 * 1024 * 1024;
pub const SPLIT_SUB_BUDGET_BYTES: usize = 96 * 1024 * 1024;
pub const FILE_SUB_BUDGET_BYTES: usize = 128 * 1024 * 1024;
pub const RSS_SHED_THRESHOLD_BYTES: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryPool {
    Control,
    Reassembly,
    Split,
    File,
    General,
}

impl MemoryPool {
    const fn index(self) -> usize {
        match self {
            Self::Control => 0,
            Self::Reassembly => 1,
            Self::Split => 2,
            Self::File => 3,
            Self::General => 4,
        }
    }

    const fn non_control_cap(self) -> Option<usize> {
        match self {
            Self::Control => None,
            Self::Reassembly => Some(REASSEMBLY_SUB_BUDGET_BYTES),
            Self::Split => Some(SPLIT_SUB_BUDGET_BYTES),
            Self::File => Some(FILE_SUB_BUDGET_BYTES),
            Self::General => Some(DAEMON_PARENT_BUDGET_BYTES - DAEMON_CONTROL_RESERVE_BYTES),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct MemoryReservation {
    budget_id: u64,
    pool: MemoryPool,
    bytes: usize,
}

impl MemoryReservation {
    pub fn pool(&self) -> MemoryPool {
        self.pool
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Device-wide 256 MiB managed memory parent budget keeping 16 MiB reserved for control/reclaim.
#[derive(Debug)]
pub struct ParentMemoryBudget {
    budget_id: u64,
    used_by_pool: [usize; 5],
    total_used: usize,
    peak_bytes: usize,
    denied_by_pool: [u64; 5],
}

impl Default for ParentMemoryBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl ParentMemoryBudget {
    pub fn new() -> Self {
        Self {
            budget_id: NEXT_BUDGET_ID.fetch_add(1, Ordering::Relaxed),
            used_by_pool: [0; 5],
            total_used: 0,
            peak_bytes: 0,
            denied_by_pool: [0; 5],
        }
    }

    pub fn total_used(&self) -> usize {
        self.total_used
    }

    pub fn pool_used(&self, pool: MemoryPool) -> usize {
        self.used_by_pool[pool.index()]
    }

    pub fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    pub fn denied_count(&self, pool: MemoryPool) -> u64 {
        self.denied_by_pool[pool.index()]
    }

    pub fn rss_under_pressure(observed_rss_bytes: usize) -> bool {
        observed_rss_bytes >= RSS_SHED_THRESHOLD_BYTES
    }

    pub fn available_for_pool(&self, pool: MemoryPool) -> usize {
        let total_left = DAEMON_PARENT_BUDGET_BYTES.saturating_sub(self.total_used);
        match pool.non_control_cap() {
            None => total_left,
            Some(cap) => {
                let pool_left = cap.saturating_sub(self.used_by_pool[pool.index()]);
                let non_control_used =
                    self.total_used - self.used_by_pool[MemoryPool::Control.index()];
                let non_control_left = (DAEMON_PARENT_BUDGET_BYTES - DAEMON_CONTROL_RESERVE_BYTES)
                    .saturating_sub(non_control_used);
                pool_left.min(non_control_left).min(total_left)
            }
        }
    }

    fn check_can_add(&self, pool: MemoryPool, bytes: usize) -> Result<(usize, usize), ErrorCode> {
        let idx = pool.index();
        let next_pool = self.used_by_pool[idx]
            .checked_add(bytes)
            .ok_or(ErrorCode::Busy)?;
        let next_total = self.total_used.checked_add(bytes).ok_or(ErrorCode::Busy)?;
        let non_control_used = self.total_used - self.used_by_pool[MemoryPool::Control.index()];
        let limit_ok = match pool.non_control_cap() {
            None => next_total <= DAEMON_PARENT_BUDGET_BYTES,
            Some(cap) => {
                next_pool <= cap
                    && non_control_used.saturating_add(bytes)
                        <= DAEMON_PARENT_BUDGET_BYTES - DAEMON_CONTROL_RESERVE_BYTES
                    && next_total <= DAEMON_PARENT_BUDGET_BYTES
            }
        };
        if !limit_ok {
            return Err(ErrorCode::Busy);
        }
        Ok((next_pool, next_total))
    }

    pub fn reserve(
        &mut self,
        pool: MemoryPool,
        bytes: usize,
    ) -> Result<MemoryReservation, ErrorCode> {
        let idx = pool.index();
        let (next_pool, next_total) = match self.check_can_add(pool, bytes) {
            Ok(v) => v,
            Err(err) => {
                self.denied_by_pool[idx] = self.denied_by_pool[idx].saturating_add(1);
                return Err(err);
            }
        };
        self.used_by_pool[idx] = next_pool;
        self.total_used = next_total;
        self.peak_bytes = self.peak_bytes.max(next_total);
        Ok(MemoryReservation {
            budget_id: self.budget_id,
            pool,
            bytes,
        })
    }

    pub fn grow(&mut self, res: &mut MemoryReservation, add: usize) -> Result<(), ErrorCode> {
        if res.budget_id != self.budget_id {
            return Err(ErrorCode::Forbidden);
        }
        if add == 0 {
            return Ok(());
        }
        let idx = res.pool.index();
        let (next_pool, next_total) = match self.check_can_add(res.pool, add) {
            Ok(v) => v,
            Err(err) => {
                self.denied_by_pool[idx] = self.denied_by_pool[idx].saturating_add(1);
                return Err(err);
            }
        };
        self.used_by_pool[idx] = next_pool;
        self.total_used = next_total;
        self.peak_bytes = self.peak_bytes.max(next_total);
        res.bytes = res.bytes.saturating_add(add);
        Ok(())
    }

    pub fn shrink(&mut self, res: &mut MemoryReservation, sub: usize) -> bool {
        if res.budget_id != self.budget_id {
            return false;
        }
        let idx = res.pool.index();
        if sub > res.bytes || self.used_by_pool[idx] < sub || self.total_used < sub {
            return false;
        }
        self.used_by_pool[idx] -= sub;
        self.total_used -= sub;
        res.bytes -= sub;
        true
    }

    pub fn release(&mut self, res: MemoryReservation) -> bool {
        if res.budget_id != self.budget_id {
            return false;
        }
        let idx = res.pool.index();
        if self.used_by_pool[idx] < res.bytes || self.total_used < res.bytes {
            return false;
        }
        self.used_by_pool[idx] -= res.bytes;
        self.total_used -= res.bytes;
        true
    }
}

/// Thread-safe leaf-lock handle around a daemon-wide `ParentMemoryBudget`.
#[derive(Clone, Debug, Default)]
pub struct SharedMemoryBudget(Arc<Mutex<ParentMemoryBudget>>);

impl SharedMemoryBudget {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(ParentMemoryBudget::new())))
    }

    pub fn reserve(&self, pool: MemoryPool, bytes: usize) -> Result<MemoryReservation, ErrorCode> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reserve(pool, bytes)
    }

    pub fn release(&self, res: MemoryReservation) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release(res)
    }

    pub fn grow(&self, res: &mut MemoryReservation, add: usize) -> Result<(), ErrorCode> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .grow(res, add)
    }

    pub fn shrink(&self, res: &mut MemoryReservation, sub: usize) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shrink(res, sub)
    }

    pub fn available_for_pool(&self, pool: MemoryPool) -> usize {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .available_for_pool(pool)
    }

    pub fn total_used(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).total_used()
    }

    pub fn pool_used(&self, pool: MemoryPool) -> usize {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pool_used(pool)
    }

    pub fn peak_bytes(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).peak_bytes()
    }

    pub fn denied_count(&self, pool: MemoryPool) -> u64 {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .denied_count(pool)
    }
}

/// Reset-safe monotonic counter tracker producing real incremental byte deltas.
#[derive(Debug, Default, Clone, Copy)]
pub struct ExternalByteCounter {
    last: Option<u64>,
}

impl ExternalByteCounter {
    /// Returns `None` on initial sample or counter reset/wrap so bogus deltas are never charged.
    pub fn observe(&mut self, total: u64) -> Option<u64> {
        let prev = self.last.replace(total)?;
        if total < prev {
            return None;
        }
        Some(total - prev)
    }

    pub fn reset(&mut self) {
        self.last = None;
    }
}
