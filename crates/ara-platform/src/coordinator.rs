//! S5-1 single-writer platform resource coordinator, persisted intent journal,
//! ownership-checked rollback, generation-gated readiness, and monotonic recovery SLA.
//! Implements docs/architecture/services.md:50-63 and docs/contracts/contract-04-platform.md.

use std::{
    collections::{BTreeSet, hash_map::RandomState},
    fs::{self, File, OpenOptions, TryLockError},
    hash::{BuildHasher, Hasher},
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::{
    DesiredNetwork, DeviceGeneration,
    recovery::{RouteOwner, RouteRecovery, RouteScope, RouteSnapshot, RouteTable},
};

pub const RECOVERY_SLA: Duration = Duration::from_secs(5);
const JOURNAL_MAGIC: &[u8; 8] = b"ARAJRN01";
const JOURNAL_VERSION: u8 = 1;
const MAX_JOURNAL_BYTES: usize = 65_536;
const MAX_JOURNAL_ROUTES: usize = 1024;
const HEADER_LEN: usize = 8 + 1 + 1 + 8 + 8 + 8; // 34 B
const TAG_LEN: usize = 8;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generate a fresh non-zero service instance identifier so restarts never collide on `1`.
pub fn new_service_instance_id() -> NonZeroU64 {
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u32(std::process::id());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    h1.write_u128(nanos);
    let r = RandomState::new().hash_one(nanos);
    let mixed = (h1.finish() ^ r.rotate_left(17)) | 1;
    NonZeroU64::new(mixed).expect("OR with 1 guarantees non-zero")
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IntentState {
    Planned = 1,
    Applying = 2,
    Applied = 3,
    RolledBack = 4,
    ResidualConflict = 5,
}

impl IntentState {
    fn from_byte(b: u8) -> io::Result<Self> {
        match b {
            1 => Ok(Self::Planned),
            2 => Ok(Self::Applying),
            3 => Ok(Self::Applied),
            4 => Ok(Self::RolledBack),
            5 => Ok(Self::ResidualConflict),
            _ => Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid journal intent state",
            )),
        }
    }

    pub fn is_unfinished(self) -> bool {
        matches!(self, Self::Planned | Self::Applying)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalRecord {
    pub owner: RouteOwner,
    pub state: IntentState,
    pub planned_add: Vec<IpNet>,
    pub planned_remove: Vec<IpNet>,
    pub applied_add: Vec<IpNet>,
    pub applied_remove: Vec<IpNet>,
}

impl JournalRecord {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut body = Vec::with_capacity(128);
        body.extend_from_slice(JOURNAL_MAGIC);
        body.push(JOURNAL_VERSION);
        body.push(self.state as u8);
        body.extend_from_slice(&self.owner.service.get().to_be_bytes());
        body.extend_from_slice(&self.owner.interface.get().to_be_bytes());
        body.extend_from_slice(&self.owner.generation.0.to_be_bytes());
        for list in [
            &self.planned_add,
            &self.planned_remove,
            &self.applied_add,
            &self.applied_remove,
        ] {
            if list.len() > MAX_JOURNAL_ROUTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "journal route list exceeds bound",
                ));
            }
            body.extend_from_slice(&(list.len() as u32).to_be_bytes());
            for net in list {
                match net {
                    IpNet::V4(v4) => {
                        body.push(4);
                        body.push(v4.prefix_len());
                        body.extend_from_slice(&v4.addr().octets());
                    }
                    IpNet::V6(v6) => {
                        body.push(6);
                        body.push(v6.prefix_len());
                        body.extend_from_slice(&v6.addr().octets());
                    }
                }
            }
        }
        if body.len() + TAG_LEN > MAX_JOURNAL_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "encoded journal exceeds 64 KiB cap",
            ));
        }
        let tag = fnv1a_64(&body);
        body.extend_from_slice(&tag.to_be_bytes());
        Ok(body)
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() < HEADER_LEN + TAG_LEN || bytes.len() > MAX_JOURNAL_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid journal length",
            ));
        }
        let (body, tag_bytes) = bytes.split_at(bytes.len() - TAG_LEN);
        let expected_tag = u64::from_be_bytes(tag_bytes.try_into().expect("8 B"));
        if fnv1a_64(body) != expected_tag {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "journal integrity checksum mismatch",
            ));
        }
        if &body[..8] != JOURNAL_MAGIC || body[8] != JOURNAL_VERSION {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid journal magic or version",
            ));
        }
        let state = IntentState::from_byte(body[9])?;
        let service = NonZeroU64::new(u64::from_be_bytes(body[10..18].try_into().expect("8 B")))
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "zero journal service id"))?;
        let interface = NonZeroU64::new(u64::from_be_bytes(body[18..26].try_into().expect("8 B")))
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "zero journal interface id"))?;
        let gen_raw = u64::from_be_bytes(body[26..34].try_into().expect("8 B"));
        if gen_raw == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "zero journal generation",
            ));
        }
        let mut cursor = &body[HEADER_LEN..];
        let planned_add = decode_net_list(&mut cursor)?;
        let planned_remove = decode_net_list(&mut cursor)?;
        let applied_add = decode_net_list(&mut cursor)?;
        let applied_remove = decode_net_list(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "trailing bytes in journal",
            ));
        }
        Ok(Self {
            owner: RouteOwner {
                service,
                interface,
                generation: DeviceGeneration(gen_raw),
            },
            state,
            planned_add,
            planned_remove,
            applied_add,
            applied_remove,
        })
    }
}

fn take_bytes<'a>(cursor: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    if cursor.len() < n {
        return Err(io::Error::new(ErrorKind::InvalidData, "truncated journal"));
    }
    let (head, rest) = cursor.split_at(n);
    *cursor = rest;
    Ok(head)
}

fn decode_net_list(cursor: &mut &[u8]) -> io::Result<Vec<IpNet>> {
    let count = u32::from_be_bytes(take_bytes(cursor, 4)?.try_into().expect("4 B")) as usize;
    if count > MAX_JOURNAL_ROUTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "journal route list exceeds bound",
        ));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let fam = take_bytes(cursor, 1)?[0];
        let prefix_len = take_bytes(cursor, 1)?[0];
        let net = match fam {
            4 => {
                let octets: [u8; 4] = take_bytes(cursor, 4)?.try_into().expect("4 B");
                let net = Ipv4Net::new(Ipv4Addr::from(octets), prefix_len)
                    .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid IPv4 prefix"))?;
                IpNet::V4(net.trunc())
            }
            6 => {
                let octets: [u8; 16] = take_bytes(cursor, 16)?.try_into().expect("16 B");
                let net = Ipv6Net::new(Ipv6Addr::from(octets), prefix_len)
                    .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid IPv6 prefix"))?;
                IpNet::V6(net.trunc())
            }
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "invalid IP family in journal",
                ));
            }
        };
        out.push(net);
    }
    Ok(out)
}

/// Atomic persisted intent journal for single-writer route reconciliation and crash recovery.
#[derive(Clone, Debug)]
pub struct IntentJournal {
    path: PathBuf,
}

impl IntentJournal {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read(&self) -> io::Result<Option<JournalRecord>> {
        let file = match File::open(&self.path) {
            Ok(f) => f,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let mut buf = Vec::new();
        file.take(MAX_JOURNAL_BYTES as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_JOURNAL_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "journal file exceeds 64 KiB cap",
            ));
        }
        JournalRecord::decode(&buf).map(Some)
    }

    pub fn write(&self, record: &JournalRecord) -> io::Result<()> {
        let encoded = record.encode()?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            "{}.tmp.{}.{seq}",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("ara-journal"),
            std::process::id()
        );
        let tmp_path = match self.path.parent() {
            Some(parent) => parent.join(tmp_name),
            None => PathBuf::from(tmp_name),
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let write_res = (|| {
            file.write_all(&encoded)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            #[cfg(unix)]
            if let Some(parent) = self.path.parent()
                && !parent.as_os_str().is_empty()
                && let Ok(dir) = File::open(parent)
            {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res
    }
}

/// OS-enforced exclusive single-writer lock held open for the coordinator's lifetime.
/// Because the kernel releases `File::try_lock` automatically on process exit or crash,
/// a crashed predecessor never permanently wedges startup recovery.
pub struct WriterLock {
    path: PathBuf,
    _file: File,
}

impl WriterLock {
    pub fn acquire(journal_path: &Path, service: NonZeroU64) -> io::Result<Self> {
        let lock_name = format!(
            "{}.lock",
            journal_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("ara-journal")
        );
        let path = match journal_path.parent() {
            Some(parent) => {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
                parent.join(lock_name)
            }
            None => PathBuf::from(lock_name),
        };
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    ErrorKind::WouldBlock,
                    "another resource coordinator writer holds the lock",
                ));
            }
            Err(TryLockError::Error(err)) => return Err(err),
        }
        let token = format!("pid={} service={}\n", std::process::id(), service.get());
        file.set_len(0)?;
        file.write_all(token.as_bytes())?;
        file.sync_all()?;
        Ok(Self { path, _file: file })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidualRoute {
    pub prefix: IpNet,
    pub observed_owner: Option<RouteOwner>,
    pub reason: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoordinatorPhase {
    Observing,
    Planning,
    Applying,
    Ready(DeviceGeneration),
    Faulted,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoordinatorOutcome {
    Ready(DeviceGeneration),
    Idle,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub reverted_owner: Option<RouteOwner>,
    pub removed_routes: Vec<IpNet>,
    pub residuals: Vec<ResidualRoute>,
    pub final_state: IntentState,
}

/// Single-writer 5-stage resource coordinator wrapping `RouteRecovery<T>` and `IntentJournal`.
pub struct ResourceCoordinator<T: RouteTable> {
    recovery: RouteRecovery<T>,
    journal: IntentJournal,
    _lock: WriterLock,
    service_instance: NonZeroU64,
    active_generation: DeviceGeneration,
    ready_generation: Option<DeviceGeneration>,
    phase: CoordinatorPhase,
    fault_started_at: Option<Instant>,
    last_recovery_duration: Option<Duration>,
    residuals: Vec<ResidualRoute>,
}

impl<T: RouteTable> ResourceCoordinator<T> {
    pub fn open(
        table: T,
        scope: RouteScope,
        desired: &DesiredNetwork,
        journal_path: impl Into<PathBuf>,
    ) -> io::Result<Self> {
        let journal = IntentJournal::new(journal_path);
        let service_instance = scope.owner.service;
        let active_generation = scope.owner.generation;
        let lock = WriterLock::acquire(journal.path(), service_instance)?;
        let recovery = RouteRecovery::new(table, scope, desired)?;
        Ok(Self {
            recovery,
            journal,
            _lock: lock,
            service_instance,
            active_generation,
            ready_generation: None,
            phase: CoordinatorPhase::Observing,
            fault_started_at: None,
            last_recovery_duration: None,
            residuals: Vec::new(),
        })
    }

    pub fn service_instance(&self) -> NonZeroU64 {
        self.service_instance
    }

    pub fn phase(&self) -> CoordinatorPhase {
        self.phase
    }

    pub fn ready_generation(&self) -> Option<DeviceGeneration> {
        self.ready_generation
    }

    pub fn residuals(&self) -> &[ResidualRoute] {
        &self.residuals
    }

    pub fn journal(&self) -> &IntentJournal {
        &self.journal
    }

    pub fn last_recovery_duration(&self) -> Option<Duration> {
        self.last_recovery_duration
    }

    pub fn recovery(&self) -> &RouteRecovery<T> {
        &self.recovery
    }

    /// Record the real fault timestamp; never resets once an active fault timer is running.
    pub fn on_fault_event(&mut self, at: Instant) {
        self.fault_started_at.get_or_insert(at);
        self.ready_generation = None;
        if self.phase != CoordinatorPhase::Stopped {
            self.phase = CoordinatorPhase::Faulted;
        }
    }

    pub fn fault_elapsed(&self, now: Instant) -> Option<Duration> {
        self.fault_started_at
            .map(|start| now.saturating_duration_since(start))
    }

    pub fn within_recovery_sla(&self, now: Instant) -> bool {
        self.fault_elapsed(now).is_none_or(|d| d <= RECOVERY_SLA)
    }

    /// Rebind to a new device generation while preserving `fault_started_at` across reopens.
    pub fn rebind(&mut self, scope: RouteScope, desired: &DesiredNetwork) -> io::Result<()> {
        if self.phase == CoordinatorPhase::Stopped {
            return Err(ErrorKind::BrokenPipe.into());
        }
        self.recovery.rebind(scope.clone(), desired)?;
        self.active_generation = scope.owner.generation;
        self.ready_generation = None;
        if self.phase != CoordinatorPhase::Faulted {
            self.phase = CoordinatorPhase::Observing;
        }
        Ok(())
    }

    /// Gate readiness callbacks strictly to the currently active generation.
    pub fn publish_ready(&mut self, generation: DeviceGeneration, now: Instant) -> bool {
        if self.phase == CoordinatorPhase::Stopped || generation != self.active_generation {
            return false;
        }
        self.ready_generation = Some(generation);
        self.phase = CoordinatorPhase::Ready(generation);
        if let Some(start) = self.fault_started_at.take() {
            self.last_recovery_duration = Some(now.saturating_duration_since(start));
        }
        true
    }

    /// Reconcile any unfinished (`Planned` / `Applying`) intent persisted before a crash.
    pub fn recover_unfinished_intent(&mut self) -> io::Result<Option<RecoveryReport>> {
        let Some(record) = self.journal.read()? else {
            return Ok(None);
        };
        if !record.state.is_unfinished() {
            return Ok(None);
        }
        let report = self.revert_owner_routes(record.owner, &record.planned_add, true)?;
        let mut updated = record;
        updated.state = report.final_state;
        self.journal.write(&updated)?;
        self.residuals.extend(report.residuals.iter().cloned());
        Ok(Some(report))
    }

    /// Run one 5-stage reconciliation (`Observe -> Plan -> Apply -> Ready` or safe rollback).
    pub fn reconcile_once(&mut self, now: Instant) -> io::Result<CoordinatorOutcome> {
        if self.phase == CoordinatorPhase::Stopped {
            return Err(ErrorKind::BrokenPipe.into());
        }
        // Refuse to overwrite a crashed predecessor's unfinished intent journal.
        if let Some(existing) = self.journal.read()?
            && existing.state.is_unfinished()
        {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "unfinished intent journal must be recovered before reconciling",
            ));
        }

        self.phase = CoordinatorPhase::Observing;
        let owner = self.recovery.scope().owner;
        let journal = self.journal.clone();
        let mut applied_record: Option<JournalRecord> = None;
        let mut apply_started = false;
        let mut phase_out = self.phase;

        let repair_res = self.recovery.try_repair_with_hook(|add, remove| {
            // Persist Planned BEFORE Applying, and Applying BEFORE mutating the OS route table.
            let mut record = JournalRecord {
                owner,
                state: IntentState::Planned,
                planned_add: add.to_vec(),
                planned_remove: remove.to_vec(),
                applied_add: Vec::new(),
                applied_remove: Vec::new(),
            };
            journal.write(&record)?;
            record.state = IntentState::Applying;
            journal.write(&record)?;
            phase_out = CoordinatorPhase::Applying;
            apply_started = true;
            applied_record = Some(record);
            Ok(())
        });
        self.phase = phase_out;

        match repair_res {
            Ok(Some(generation)) => {
                let mut record = applied_record.unwrap_or(JournalRecord {
                    owner,
                    state: IntentState::Applied,
                    planned_add: Vec::new(),
                    planned_remove: Vec::new(),
                    applied_add: Vec::new(),
                    applied_remove: Vec::new(),
                });
                record.applied_add = record.planned_add.clone();
                record.applied_remove = record.planned_remove.clone();
                record.state = IntentState::Applied;
                self.journal.write(&record)?;
                if !self.publish_ready(generation, now) {
                    self.on_fault_event(now);
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "repaired generation does not match active generation",
                    ));
                }
                Ok(CoordinatorOutcome::Ready(generation))
            }
            Ok(None) => Ok(CoordinatorOutcome::Idle),
            Err(err) => {
                if apply_started && let Some(mut record) = applied_record {
                    match self.revert_owner_routes(owner, &record.planned_add, true) {
                        Ok(report) => {
                            record.state = report.final_state;
                            let _ = self.journal.write(&record);
                            self.residuals.extend(report.residuals);
                        }
                        Err(_) => {
                            // Leave Applying in journal on rollback failure so next restart recovers.
                        }
                    }
                }
                self.on_fault_event(now);
                Err(err)
            }
        }
    }

    /// Stop new I/O, interrupt pending device operations, then remove only still-matching owned routes.
    pub fn shutdown_and_cleanup(
        &mut self,
        on_interrupt: impl FnOnce(),
    ) -> io::Result<RecoveryReport> {
        self.phase = CoordinatorPhase::Stopped;
        self.ready_generation = None;
        on_interrupt();
        let owner = self.recovery.scope().owner;
        let snapshot = self.recovery.table().snapshot()?;
        let owned: Vec<IpNet> = snapshot
            .routes
            .iter()
            .filter_map(|&(net, tag)| (tag == Some(owner)).then_some(net.trunc()))
            .collect();
        let report = self.revert_owner_routes(owner, &owned, true)?;
        let record = JournalRecord {
            owner,
            state: report.final_state,
            planned_add: Vec::new(),
            planned_remove: owned,
            applied_add: Vec::new(),
            applied_remove: report.removed_routes.clone(),
        };
        self.journal.write(&record)?;
        self.residuals.extend(report.residuals.iter().cloned());
        Ok(report)
    }

    fn revert_owner_routes(
        &mut self,
        owner: RouteOwner,
        candidates: &[IpNet],
        record_foreign: bool,
    ) -> io::Result<RecoveryReport> {
        let mut removed_routes = Vec::new();
        let mut residuals = Vec::new();
        let mut seen = BTreeSet::new();
        let ordered: Vec<IpNet> = candidates
            .iter()
            .rev()
            .map(|n| n.trunc())
            .filter(|n| seen.insert(*n))
            .collect();
        let watermark_latched = self.recovery.watermark_latched_enabled();

        for prefix in ordered {
            let snapshot: RouteSnapshot = self.recovery.table().snapshot()?;
            let matches: Vec<Option<RouteOwner>> = snapshot
                .routes
                .iter()
                .filter_map(|&(net, tag)| (net.trunc() == prefix).then_some(tag))
                .collect();
            if matches.is_empty() {
                continue;
            }
            let exact_owned = matches.len() == 1 && matches[0] == Some(owner);
            if !exact_owned {
                if record_foreign {
                    let observed_owner = matches
                        .iter()
                        .copied()
                        .find(|t| *t != Some(owner))
                        .flatten();
                    residuals.push(ResidualRoute {
                        prefix,
                        observed_owner,
                        reason: "route owner changed or ambiguous; preserved untouched",
                    });
                }
                continue;
            }
            let wm_obs = self.recovery.table().recovery_watermark();
            let apply_res = match (watermark_latched, wm_obs) {
                (Some(true), Ok(None)) => Err(io::Error::new(
                    ErrorKind::Unsupported,
                    "watermark protocol latched enabled; refusing drain-to-empty fallback",
                )),
                (Some(false), Ok(Some(_))) => Err(io::Error::new(
                    ErrorKind::Unsupported,
                    "watermark protocol latched disabled; refusing protocol switch",
                )),
                (_, Ok(Some(mark))) if mark.latest == owner => self
                    .recovery
                    .table_mut()
                    .compare_apply_at(mark, &snapshot, &[], &[prefix])
                    .map(|_| ()),
                (_, Ok(Some(_))) => Err(io::Error::new(
                    ErrorKind::WouldBlock,
                    "watermark owner moved past journaled owner",
                )),
                (_, Ok(None)) => {
                    self.recovery
                        .table_mut()
                        .compare_apply(&snapshot, owner, &[], &[prefix])
                }
                (_, Err(err)) => Err(err),
            };
            match apply_res {
                Ok(()) => removed_routes.push(prefix),
                Err(_) => residuals.push(ResidualRoute {
                    prefix,
                    observed_owner: Some(owner),
                    reason: "rollback remove failed; preserved for operator review",
                }),
            }
        }
        let final_state = if residuals.is_empty() {
            IntentState::RolledBack
        } else {
            IntentState::ResidualConflict
        };
        Ok(RecoveryReport {
            reverted_owner: Some(owner),
            removed_routes,
            residuals,
            final_state,
        })
    }
}
