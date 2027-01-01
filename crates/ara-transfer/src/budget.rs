//! Unified device-level admission, memory, manifest-hash, disk-quota, and stream-permit budgets,
//! plus per-lane credit conservation (`0 <= W <= B <= H`) and two-level fair round-robin scheduling.

use crate::storage::TransferTaskKey;
use ara_proto::{ErrorCode, file::BLOCK_SIZE, file_v2::MAX_LANES};
use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex},
};
use tokio::sync::Notify;

pub const MAX_ACTIVE_MULTISTREAM_TASKS: usize = 4;
pub const MAX_FAIR_WAITERS: usize = 256;
pub const DEFAULT_FILE_MEMORY_BUDGET_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_MANIFEST_HASH_BUDGET_BYTES: u64 = 32 * 1024 * 1024;
pub const DEFAULT_MAX_STREAM_PERMITS: usize = 32;

#[derive(Debug, Clone, Copy)]
pub struct BudgetConfig {
    pub max_tasks: usize,
    pub memory_budget_bytes: u64,
    pub manifest_hash_budget_bytes: u64,
    pub disk_quota_bytes: u64,
    pub max_stream_permits: usize,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_tasks: MAX_ACTIVE_MULTISTREAM_TASKS,
            memory_budget_bytes: DEFAULT_FILE_MEMORY_BUDGET_BYTES,
            manifest_hash_budget_bytes: DEFAULT_MANIFEST_HASH_BUDGET_BYTES,
            disk_quota_bytes: 64 * 1024 * 1024 * 1024,
            max_stream_permits: DEFAULT_MAX_STREAM_PERMITS,
        }
    }
}

struct FairWaiter {
    id: u64,
    task_id: u64,
    lane: u8,
    remaining_bytes: u64,
    granted_bytes: u64,
    notify: Arc<Notify>,
}

struct BudgetState {
    parent: Option<(
        ara_core::scheduler::SharedMemoryBudget,
        Option<ara_core::scheduler::MemoryReservation>,
    )>,
    active_tasks: HashSet<TransferTaskKey>,
    next_scheduler_task_id: u64,
    memory_used: u64,
    manifest_hash_used: u64,
    disk_reserved: u64,
    disk_persisted: u64,
    stream_permits_used: usize,
    next_waiter_id: u64,
    scheduler: FairCreditScheduler,
    fair_waiters: VecDeque<FairWaiter>,
}

impl Drop for BudgetState {
    fn drop(&mut self) {
        if let Some((parent, Some(res))) = self.parent.take() {
            let _ = parent.release(res);
        }
    }
}

impl BudgetState {
    fn try_grow_memory(&mut self, add: u64, max_mem: u64) -> Result<(), ErrorCode> {
        let next = self.memory_used.checked_add(add).ok_or(ErrorCode::Busy)?;
        if next > max_mem {
            return Err(ErrorCode::Busy);
        }
        if add > 0
            && let Some((parent, parent_res)) = &mut self.parent
        {
            let add_usize = usize::try_from(add).map_err(|_| ErrorCode::Busy)?;
            match parent_res {
                Some(res) => parent.grow(res, add_usize)?,
                None => {
                    *parent_res =
                        Some(parent.reserve(ara_core::scheduler::MemoryPool::File, add_usize)?);
                }
            }
        }
        self.memory_used = next;
        Ok(())
    }

    fn shrink_memory(&mut self, sub: u64) {
        let actual = sub.min(self.memory_used);
        if actual == 0 {
            return;
        }
        self.memory_used -= actual;
        if let Some((parent, parent_res)) = &mut self.parent {
            if self.memory_used == 0 {
                if let Some(res) = parent_res.take() {
                    let _ = parent.release(res);
                }
            } else if let Some(res) = parent_res.as_mut() {
                let _ = parent.shrink(res, (actual as usize).min(res.bytes()));
            }
        }
    }

    /// Run `FairCreditScheduler` over registered waiters and charge granted bytes into
    /// `memory_used` (and optional parent budget) under lock. Returns wakers to notify
    /// strictly after releasing the lock.
    fn dispatch_fair_locked(&mut self, max_mem: u64) -> Vec<Arc<Notify>> {
        let parent_avail = self.parent.as_ref().map_or(u64::MAX, |(p, _)| {
            p.available_for_pool(ara_core::scheduler::MemoryPool::File) as u64
        });
        let available = max_mem.saturating_sub(self.memory_used).min(parent_avail);
        if self.fair_waiters.is_empty() || available == 0 {
            return Vec::new();
        }
        let mut task_order: Vec<u64> = Vec::new();
        let mut demands: Vec<TaskDemand> = Vec::new();
        for w in &self.fair_waiters {
            if w.remaining_bytes == 0 {
                continue;
            }
            let t_pos = if let Some(pos) = task_order.iter().position(|&id| id == w.task_id) {
                pos
            } else {
                task_order.push(w.task_id);
                demands.push(TaskDemand {
                    task_id: w.task_id,
                    lanes: Vec::new(),
                });
                demands.len() - 1
            };
            if let Some(existing) = demands[t_pos].lanes.iter_mut().find(|l| l.lane == w.lane) {
                existing.remaining_bytes =
                    existing.remaining_bytes.saturating_add(w.remaining_bytes);
            } else {
                demands[t_pos].lanes.push(LaneDemand {
                    lane: w.lane,
                    remaining_bytes: w.remaining_bytes,
                    paused: false,
                });
            }
        }
        if demands.is_empty() {
            return Vec::new();
        }
        let grants = self.scheduler.schedule_pass(&mut demands, available);
        let mut wakers = Vec::new();
        for grant in grants {
            let mut left = grant.bytes;
            for idx in 0..self.fair_waiters.len() {
                if left == 0 {
                    break;
                }
                if self.fair_waiters[idx].task_id == grant.task_id
                    && self.fair_waiters[idx].lane == grant.lane
                    && self.fair_waiters[idx].remaining_bytes > 0
                {
                    let take = left.min(self.fair_waiters[idx].remaining_bytes);
                    if self.try_grow_memory(take, max_mem).is_err() {
                        return wakers;
                    }
                    let w = &mut self.fair_waiters[idx];
                    w.remaining_bytes -= take;
                    w.granted_bytes = w.granted_bytes.saturating_add(take);
                    left -= take;
                    wakers.push(w.notify.clone());
                }
            }
        }
        wakers
    }
}

pub struct DeviceTransferBudget {
    next_send: tokio::sync::Mutex<tokio::time::Instant>,
    config: BudgetConfig,
    state: Mutex<BudgetState>,
    notify: Notify,
}

impl DeviceTransferBudget {
    pub fn new(config: BudgetConfig) -> Arc<Self> {
        Self::new_inner(config, None)
    }

    pub fn new_with_parent(
        config: BudgetConfig,
        parent: ara_core::scheduler::SharedMemoryBudget,
    ) -> Arc<Self> {
        Self::new_inner(config, Some((parent, None)))
    }

    fn new_inner(
        config: BudgetConfig,
        parent: Option<(
            ara_core::scheduler::SharedMemoryBudget,
            Option<ara_core::scheduler::MemoryReservation>,
        )>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            next_send: tokio::sync::Mutex::new(tokio::time::Instant::now()),
            state: Mutex::new(BudgetState {
                parent,
                active_tasks: HashSet::new(),
                next_scheduler_task_id: 1,
                memory_used: 0,
                manifest_hash_used: 0,
                disk_reserved: 0,
                disk_persisted: 0,
                stream_permits_used: 0,
                next_waiter_id: 1,
                scheduler: FairCreditScheduler::new(),
                fair_waiters: VecDeque::new(),
            }),
            notify: Notify::new(),
        })
    }

    pub(crate) async fn pace(&self, bytes: usize, limit: &std::sync::atomic::AtomicU64) {
        use std::sync::atomic::Ordering;
        if limit.load(Ordering::Relaxed) == 0 {
            return;
        }
        // FIFO reservation across every lane and transfer. Cancellation releases the slot.
        let mut next = self.next_send.lock().await;
        loop {
            let speed = limit.load(Ordering::Relaxed);
            if speed == 0 {
                *next = tokio::time::Instant::now();
                return;
            }
            let now = tokio::time::Instant::now();
            if now >= *next {
                *next = now + std::time::Duration::from_secs_f64(bytes as f64 / speed as f64);
                return;
            }
            tokio::time::sleep_until((*next).min(now + std::time::Duration::from_millis(100)))
                .await;
        }
    }

    pub fn memory_used(&self) -> u64 {
        self.state.lock().unwrap().memory_used
    }

    pub fn manifest_hash_used(&self) -> u64 {
        self.state.lock().unwrap().manifest_hash_used
    }

    pub fn disk_reserved(&self) -> u64 {
        self.state.lock().unwrap().disk_reserved
    }

    pub fn disk_persisted(&self) -> u64 {
        self.state.lock().unwrap().disk_persisted
    }

    pub fn disk_used(&self) -> u64 {
        let state = self.state.lock().unwrap();
        state.disk_reserved.saturating_add(state.disk_persisted)
    }

    pub fn set_persisted_disk_bytes(&self, bytes: u64) {
        self.state.lock().unwrap().disk_persisted = bytes;
    }

    pub fn stream_permits_used(&self) -> usize {
        self.state.lock().unwrap().stream_permits_used
    }

    pub fn active_task_count(&self) -> usize {
        self.state.lock().unwrap().active_tasks.len()
    }

    pub fn available_memory(&self) -> u64 {
        let state = self.state.lock().unwrap();
        self.config
            .memory_budget_bytes
            .saturating_sub(state.memory_used)
    }

    pub fn notify(&self) -> &Notify {
        &self.notify
    }

    pub fn try_admit_task(
        self: &Arc<Self>,
        task_key: TransferTaskKey,
    ) -> Result<TaskSlotGuard, ErrorCode> {
        let mut state = self.state.lock().map_err(|_| ErrorCode::Busy)?;
        if state.active_tasks.contains(&task_key)
            || state.active_tasks.len() >= self.config.max_tasks
        {
            return Err(ErrorCode::Busy);
        }
        state.active_tasks.insert(task_key);
        let scheduler_task_id = state.next_scheduler_task_id;
        state.next_scheduler_task_id = state.next_scheduler_task_id.wrapping_add(1).max(1);
        Ok(TaskSlotGuard {
            budget: self.clone(),
            task_key,
            scheduler_task_id,
        })
    }

    pub fn try_reserve_memory(
        self: &Arc<Self>,
        bytes: u64,
    ) -> Result<MemoryReservationGuard, ErrorCode> {
        let mut state = self.state.lock().map_err(|_| ErrorCode::Busy)?;
        state.try_grow_memory(bytes, self.config.memory_budget_bytes)?;
        Ok(MemoryReservationGuard {
            budget: self.clone(),
            bytes,
            is_manifest: false,
        })
    }

    /// Reserve manifest digest memory inside BOTH the 32 MiB manifest sub-budget and the unified
    /// parent memory budget without double counting.
    pub fn try_reserve_manifest(
        self: &Arc<Self>,
        bytes: u64,
    ) -> Result<MemoryReservationGuard, ErrorCode> {
        let mut state = self.state.lock().map_err(|_| ErrorCode::Busy)?;
        let next_manifest = state
            .manifest_hash_used
            .checked_add(bytes)
            .ok_or(ErrorCode::Busy)?;
        if next_manifest > self.config.manifest_hash_budget_bytes {
            return Err(ErrorCode::Busy);
        }
        state.try_grow_memory(bytes, self.config.memory_budget_bytes)?;
        state.manifest_hash_used = next_manifest;
        Ok(MemoryReservationGuard {
            budget: self.clone(),
            bytes,
            is_manifest: true,
        })
    }

    pub fn try_reserve_disk_quota(
        self: &Arc<Self>,
        bytes: u64,
    ) -> Result<DiskQuotaGuard, ErrorCode> {
        let mut state = self.state.lock().map_err(|_| ErrorCode::Busy)?;
        let next_reserved = state
            .disk_reserved
            .checked_add(bytes)
            .ok_or(ErrorCode::Busy)?;
        let total = next_reserved
            .checked_add(state.disk_persisted)
            .ok_or(ErrorCode::Busy)?;
        if total > self.config.disk_quota_bytes {
            return Err(ErrorCode::Busy);
        }
        state.disk_reserved = next_reserved;
        Ok(DiskQuotaGuard {
            budget: self.clone(),
            bytes,
        })
    }

    pub fn try_reserve_streams(
        self: &Arc<Self>,
        count: usize,
    ) -> Result<StreamPermitGuard, ErrorCode> {
        if count == 0 {
            return Ok(StreamPermitGuard {
                budget: self.clone(),
                count: 0,
            });
        }
        let mut state = self.state.lock().map_err(|_| ErrorCode::Busy)?;
        let next = state
            .stream_permits_used
            .checked_add(count)
            .ok_or(ErrorCode::Busy)?;
        if next > self.config.max_stream_permits {
            return Err(ErrorCode::Busy);
        }
        state.stream_permits_used = next;
        Ok(StreamPermitGuard {
            budget: self.clone(),
            count,
        })
    }

    /// Register a bounded fair-scheduler waiter for `(task_id, lane)` credit.
    /// Grants bytes immediately when budget is available and otherwise queues the waiter
    /// for two-level round-robin dispatch on every release. Dropping an unclaimed ticket
    /// automatically returns reserved bytes to the remaining waiters.
    pub fn register_fair_waiter(
        self: &Arc<Self>,
        task_id: u64,
        lane: u8,
        wanted_bytes: u64,
    ) -> Result<FairCreditTicket, ErrorCode> {
        if wanted_bytes == 0 {
            return Err(ErrorCode::InvalidLength);
        }
        let notify = Arc::new(Notify::new());
        let (waiter_id, wakers) = {
            let mut state = self.state.lock().map_err(|_| ErrorCode::Busy)?;
            if state.fair_waiters.len() >= MAX_FAIR_WAITERS {
                return Err(ErrorCode::Busy);
            }
            let id = state.next_waiter_id;
            state.next_waiter_id = state.next_waiter_id.wrapping_add(1).max(1);
            state.fair_waiters.push_back(FairWaiter {
                id,
                task_id,
                lane,
                remaining_bytes: wanted_bytes,
                granted_bytes: 0,
                notify: notify.clone(),
            });
            let wakers = state.dispatch_fair_locked(self.config.memory_budget_bytes);
            (id, wakers)
        };
        for w in wakers {
            w.notify_one();
        }
        Ok(FairCreditTicket {
            budget: self.clone(),
            waiter_id,
            notify,
            finished: false,
        })
    }
}

pub struct FairCreditTicket {
    budget: Arc<DeviceTransferBudget>,
    waiter_id: u64,
    notify: Arc<Notify>,
    finished: bool,
}

impl FairCreditTicket {
    pub fn notify_handle(&self) -> Arc<Notify> {
        self.notify.clone()
    }

    /// Claim bytes already reserved in `DeviceTransferBudget::memory_used` directly into `ledger`
    /// without double-charging or risking forgery/overflow leaks.
    pub fn claim_into(&mut self, ledger: &mut LaneCreditLedger) -> Result<u64, ErrorCode> {
        if !Arc::ptr_eq(&self.budget, &ledger.reservation.budget) {
            return Err(ErrorCode::InvalidFrame);
        }
        if self.finished {
            return Ok(0);
        }
        let mut state = self.budget.state.lock().map_err(|_| ErrorCode::Busy)?;
        let Some(pos) = state
            .fair_waiters
            .iter()
            .position(|w| w.id == self.waiter_id)
        else {
            self.finished = true;
            return Ok(0);
        };
        let granted = state.fair_waiters[pos].granted_bytes;
        if granted == 0 {
            return Ok(0);
        }
        ledger.adopt_fair_credit(granted)?;
        state.fair_waiters[pos].granted_bytes = 0;
        if state.fair_waiters[pos].remaining_bytes == 0 {
            state.fair_waiters.remove(pos);
            self.finished = true;
        }
        Ok(granted)
    }
}

impl Drop for FairCreditTicket {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let wakers = {
            let Ok(mut state) = self.budget.state.lock() else {
                return;
            };
            if let Some(pos) = state
                .fair_waiters
                .iter()
                .position(|w| w.id == self.waiter_id)
                && let Some(removed) = state.fair_waiters.remove(pos)
                && removed.granted_bytes > 0
            {
                state.shrink_memory(removed.granted_bytes);
                state.dispatch_fair_locked(self.budget.config.memory_budget_bytes)
            } else {
                Vec::new()
            }
        };
        for w in wakers {
            w.notify_one();
        }
        self.budget.notify.notify_waiters();
    }
}

pub struct TaskSlotGuard {
    budget: Arc<DeviceTransferBudget>,
    task_key: TransferTaskKey,
    scheduler_task_id: u64,
}

impl TaskSlotGuard {
    /// Device-unique fair-scheduler identity distinguishing identical `transfer_id`s across peers/networks.
    pub fn scheduler_task_id(&self) -> u64 {
        self.scheduler_task_id
    }
}

impl Drop for TaskSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.budget.state.lock() {
            state.active_tasks.remove(&self.task_key);
        }
        self.budget.notify.notify_waiters();
    }
}

pub struct MemoryReservationGuard {
    budget: Arc<DeviceTransferBudget>,
    bytes: u64,
    is_manifest: bool,
}

impl MemoryReservationGuard {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn shrink(&mut self, release: u64) {
        let delta = release.min(self.bytes);
        if delta == 0 {
            return;
        }
        let wakers = if let Ok(mut state) = self.budget.state.lock() {
            state.shrink_memory(delta);
            if self.is_manifest {
                state.manifest_hash_used = state.manifest_hash_used.saturating_sub(delta);
            }
            state.dispatch_fair_locked(self.budget.config.memory_budget_bytes)
        } else {
            Vec::new()
        };
        self.bytes -= delta;
        for w in wakers {
            w.notify_one();
        }
        self.budget.notify.notify_waiters();
    }

    pub fn try_grow(&mut self, add: u64) -> Result<(), ErrorCode> {
        if add == 0 {
            return Ok(());
        }
        let mut state = self.budget.state.lock().map_err(|_| ErrorCode::Busy)?;
        if self.is_manifest {
            let next_manifest = state
                .manifest_hash_used
                .checked_add(add)
                .ok_or(ErrorCode::Busy)?;
            if next_manifest > self.budget.config.manifest_hash_budget_bytes {
                return Err(ErrorCode::Busy);
            }
            state.try_grow_memory(add, self.budget.config.memory_budget_bytes)?;
            state.manifest_hash_used = next_manifest;
        } else {
            state.try_grow_memory(add, self.budget.config.memory_budget_bytes)?;
        }
        self.bytes = self.bytes.saturating_add(add);
        Ok(())
    }
}

impl Drop for MemoryReservationGuard {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let wakers = if let Ok(mut state) = self.budget.state.lock() {
            state.shrink_memory(self.bytes);
            if self.is_manifest {
                state.manifest_hash_used = state.manifest_hash_used.saturating_sub(self.bytes);
            }
            state.dispatch_fair_locked(self.budget.config.memory_budget_bytes)
        } else {
            Vec::new()
        };
        for w in wakers {
            w.notify_one();
        }
        self.budget.notify.notify_waiters();
    }
}

pub struct DiskQuotaGuard {
    budget: Arc<DeviceTransferBudget>,
    bytes: u64,
}

impl Drop for DiskQuotaGuard {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        if let Ok(mut state) = self.budget.state.lock() {
            state.disk_reserved = state.disk_reserved.saturating_sub(self.bytes);
        }
        self.budget.notify.notify_waiters();
    }
}

pub struct StreamPermitGuard {
    budget: Arc<DeviceTransferBudget>,
    count: usize,
}

impl StreamPermitGuard {
    pub fn count(&self) -> usize {
        self.count
    }

    pub fn release_excess(&mut self, release: usize) {
        let delta = release.min(self.count);
        if delta == 0 {
            return;
        }
        if let Ok(mut state) = self.budget.state.lock() {
            state.stream_permits_used = state.stream_permits_used.saturating_sub(delta);
        }
        self.count -= delta;
        self.budget.notify.notify_waiters();
    }
}

impl Drop for StreamPermitGuard {
    fn drop(&mut self) {
        if self.count == 0 {
            return;
        }
        if let Ok(mut state) = self.budget.state.lock() {
            state.stream_permits_used = state.stream_permits_used.saturating_sub(self.count);
        }
        self.budget.notify.notify_waiters();
    }
}

/// Per-lane cumulative credit accounting strictly preserving `0 <= W <= B <= H`.
/// Both unspent credit (`H - B`) and in-use buffers (`B - W`) remain reserved in the
/// parent `DeviceTransferBudget` (`H - W`).
pub struct LaneCreditLedger {
    high_water: u64,
    received: u64,
    released: u64,
    paused: bool,
    reservation: MemoryReservationGuard,
}

impl LaneCreditLedger {
    pub fn new(budget: &Arc<DeviceTransferBudget>) -> Result<Self, ErrorCode> {
        let reservation = budget.try_reserve_memory(0)?;
        Ok(Self {
            high_water: 0,
            received: 0,
            released: 0,
            paused: false,
            reservation,
        })
    }

    pub fn high_water(&self) -> u64 {
        self.high_water
    }

    pub fn received(&self) -> u64 {
        self.received
    }

    pub fn released(&self) -> u64 {
        self.released
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn reserved_bytes(&self) -> u64 {
        self.high_water - self.released
    }

    /// Sender-side validation of an incoming `FileCredit(limit)` for this lane.
    /// `0` pauses only this lane while preserving `H`. Non-zero `< H` is rejected.
    pub fn apply_peer_credit(&mut self, limit: u64) -> Result<bool, ErrorCode> {
        if limit == 0 {
            self.paused = true;
            return Ok(false);
        }
        if limit < self.high_water {
            return Err(ErrorCode::InvalidFrame);
        }
        self.high_water = limit;
        self.paused = false;
        Ok(true)
    }

    pub fn pause_lane(&mut self) {
        self.paused = true;
    }

    pub fn resume_lane(&mut self, new_high_water: u64) -> Result<u64, ErrorCode> {
        if new_high_water < self.high_water || (self.high_water == 0 && new_high_water == 0) {
            return Err(ErrorCode::InvalidFrame);
        }
        let add = new_high_water - self.high_water;
        if add > 0 {
            self.reservation.try_grow(add)?;
            self.high_water = new_high_water;
        }
        self.paused = false;
        Ok(self.high_water)
    }

    pub fn grant_segment(&mut self, bytes: u64) -> Result<u64, ErrorCode> {
        if bytes == 0 || bytes > u64::from(BLOCK_SIZE) {
            return Err(ErrorCode::InvalidLength);
        }
        if self.paused {
            return Err(ErrorCode::Busy);
        }
        let next = self.high_water.checked_add(bytes).ok_or(ErrorCode::Busy)?;
        self.reservation.try_grow(bytes)?;
        self.high_water = next;
        Ok(self.high_water)
    }

    /// Adopt bytes already reserved by `FairCreditTicket::claim_into` without double-charging.
    fn adopt_fair_credit(&mut self, bytes: u64) -> Result<u64, ErrorCode> {
        if bytes == 0 {
            return Ok(self.high_water);
        }
        let next = self
            .high_water
            .checked_add(bytes)
            .ok_or(ErrorCode::InvalidLength)?;
        let next_res = self
            .reservation
            .bytes
            .checked_add(bytes)
            .ok_or(ErrorCode::InvalidLength)?;
        self.reservation.bytes = next_res;
        self.high_water = next;
        self.paused = false;
        Ok(self.high_water)
    }

    pub fn on_block_received(&mut self, bytes: u64) -> Result<(), ErrorCode> {
        let next = self
            .received
            .checked_add(bytes)
            .ok_or(ErrorCode::InvalidLength)?;
        if next > self.high_water {
            return Err(ErrorCode::InvalidFrame);
        }
        self.received = next;
        Ok(())
    }

    pub fn on_bytes_persisted_and_freed(&mut self, bytes: u64) -> Result<(), ErrorCode> {
        let next = self
            .released
            .checked_add(bytes)
            .ok_or(ErrorCode::InvalidLength)?;
        if next > self.received {
            return Err(ErrorCode::InvalidFrame);
        }
        self.released = next;
        self.reservation.shrink(bytes);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct LaneDemand {
    pub lane: u8,
    pub remaining_bytes: u64,
    pub paused: bool,
}

#[derive(Debug, Clone)]
pub struct TaskDemand {
    pub task_id: u64,
    pub lanes: Vec<LaneDemand>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditGrant {
    pub task_id: u64,
    pub lane: u8,
    pub bytes: u64,
}

/// Two-level fair round-robin credit scheduler across ready tasks and ready lanes.
/// Grants at most one legal segment per visit so every ready `(task, lane)` receives
/// one turn before any lane receives a second segment, coalescing total grants per lane.
pub struct FairCreditScheduler {
    next_task_idx: usize,
}

impl Default for FairCreditScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl FairCreditScheduler {
    pub fn new() -> Self {
        Self { next_task_idx: 0 }
    }

    pub fn schedule_pass(
        &mut self,
        tasks: &mut [TaskDemand],
        mut available_budget: u64,
    ) -> Vec<CreditGrant> {
        if tasks.is_empty() || available_budget == 0 {
            return Vec::new();
        }
        let mut grants: Vec<CreditGrant> = Vec::new();
        let mut lane_cursors = vec![0usize; tasks.len()];
        let task_count = tasks.len();

        loop {
            let mut granted_in_round = false;
            for offset in 0..task_count {
                let t_idx = (self.next_task_idx + offset) % task_count;
                let task = &mut tasks[t_idx];
                let lane_count = task.lanes.len().min(MAX_LANES as usize);
                if lane_count == 0 {
                    continue;
                }
                let start = lane_cursors[t_idx] % lane_count;
                let mut picked = None;
                for l_off in 0..lane_count {
                    let l_idx = (start + l_off) % lane_count;
                    let lane = &task.lanes[l_idx];
                    if !lane.paused && lane.remaining_bytes > 0 {
                        let seg = lane.remaining_bytes.min(u64::from(BLOCK_SIZE));
                        if seg <= available_budget {
                            picked = Some((l_idx, seg));
                            lane_cursors[t_idx] = (l_idx + 1) % lane_count;
                            break;
                        }
                    }
                }
                if let Some((l_idx, seg)) = picked {
                    let task_id = task.task_id;
                    let lane_id = task.lanes[l_idx].lane;
                    task.lanes[l_idx].remaining_bytes -= seg;
                    available_budget -= seg;
                    if let Some(existing) = grants
                        .iter_mut()
                        .find(|g| g.task_id == task_id && g.lane == lane_id)
                    {
                        existing.bytes += seg;
                    } else {
                        grants.push(CreditGrant {
                            task_id,
                            lane: lane_id,
                            bytes: seg,
                        });
                    }
                    granted_in_round = true;
                }
            }
            if !granted_in_round {
                break;
            }
            self.next_task_idx = (self.next_task_idx + 1) % task_count;
        }
        grants
    }
}

#[tokio::test]
async fn concurrent_lanes_share_one_device_rate() {
    let budget = DeviceTransferBudget::new(BudgetConfig::default());
    let rate = std::sync::atomic::AtomicU64::new(100_000);
    let start = tokio::time::Instant::now();
    tokio::join!(
        budget.pace(4000, &rate),
        budget.pace(4000, &rate),
        budget.pace(4000, &rate)
    );
    assert!(start.elapsed() >= std::time::Duration::from_millis(80));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_disk_bytes_count_toward_quota_without_inflating_active_reserved() {
        let budget = DeviceTransferBudget::new(BudgetConfig {
            disk_quota_bytes: 1_000,
            ..BudgetConfig::default()
        });
        budget.set_persisted_disk_bytes(600);
        assert_eq!(budget.disk_persisted(), 600);
        assert_eq!(budget.disk_reserved(), 0);
        assert_eq!(budget.disk_used(), 600);

        let g1 = budget.try_reserve_disk_quota(300).unwrap();
        assert_eq!(budget.disk_reserved(), 300);
        assert_eq!(budget.disk_used(), 900);
        assert_eq!(budget.try_reserve_disk_quota(101).err(), Some(ErrorCode::Busy));

        let g2 = budget.try_reserve_disk_quota(100).unwrap();
        assert_eq!(budget.disk_used(), 1_000);
        drop(g1);
        drop(g2);
        assert_eq!(budget.disk_reserved(), 0);
        assert_eq!(budget.disk_used(), 600);
    }

    #[test]
    fn n10_transfer_budget_shares_parent_memory_budget_with_other_pools() {
        use ara_core::scheduler::{
            DAEMON_CONTROL_RESERVE_BYTES, DAEMON_PARENT_BUDGET_BYTES, MemoryPool,
            SharedMemoryBudget,
        };
        let parent = SharedMemoryBudget::new();
        let split_res = parent.reserve(MemoryPool::Split, 96 * 1024 * 1024).unwrap();
        let reasm_res = parent.reserve(MemoryPool::Reassembly, 16 * 1024 * 1024).unwrap();
        let file_headroom = (DAEMON_PARENT_BUDGET_BYTES - DAEMON_CONTROL_RESERVE_BYTES)
            - 96 * 1024 * 1024
            - 16 * 1024 * 1024;
        assert_eq!(file_headroom, 128 * 1024 * 1024);

        let transfer = DeviceTransferBudget::new_with_parent(
            BudgetConfig {
                memory_budget_bytes: 128 * 1024 * 1024,
                ..BudgetConfig::default()
            },
            parent.clone(),
        );
        let mut g = transfer.try_reserve_memory(1024).unwrap();
        assert_eq!(parent.pool_used(MemoryPool::File), 1024);
        g.try_grow(1024).unwrap();
        assert_eq!(parent.pool_used(MemoryPool::File), 2048);
        g.shrink(512);
        assert_eq!(parent.pool_used(MemoryPool::File), 1536);
        let extra = parent.reserve(MemoryPool::General, 1024).unwrap();
        assert!(
            transfer
                .try_reserve_memory(file_headroom as u64 - 1536)
                .is_err()
        );
        drop(g);
        assert_eq!(parent.pool_used(MemoryPool::File), 0);
        let _ = parent.release(extra);
        let _ = parent.release(reasm_res);
        let _ = parent.release(split_res);
        assert_eq!(parent.total_used(), 0);
    }
}
