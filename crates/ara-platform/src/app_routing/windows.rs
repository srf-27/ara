//! Windows Filtering Platform (WFP) dynamic per-process forced routing backend.
//!
//! Opens a `FWPM_SESSION_FLAG_DYNAMIC` session against `fwpuclnt.dll` so all sublayers and
//! filters are atomically purged by BFE both on `Drop` and on unexpected process termination.

use super::{
    AppRoutingSpec, WindowsConditionSpec, WindowsFilterAction, WindowsFilterLayer,
    WindowsFilterRule, build_windows_filter_plan,
};
use std::{
    collections::HashMap,
    ffi::c_void,
    io::{self, ErrorKind},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr::{self, NonNull},
    sync::atomic::{AtomicU64, Ordering},
};
use windows::{
    Win32::{
        Foundation::{ERROR_ACCESS_DENIED, HANDLE},
        NetworkManagement::WindowsFilteringPlatform::{
            FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
            FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_NOT_EQUAL, FWP_UINT8, FWP_UINT16,
            FWP_UINT32, FWP_UINT64, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
            FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
            FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
            FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
            FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_NONE, FWPM_FILTER0,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0,
            FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
            FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::{GUID, PCWSTR, PWSTR},
};

const SUBLAYER_WEIGHT: u16 = 0x8000;
const TXN_WAIT_TIMEOUT_MS: u32 = 5_000;
const FWP_E_ACCESS_DENIED: u32 = 0x8032_0027;

static SUBLAYER_SEQ: AtomicU64 = AtomicU64::new(1);

fn encode_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn encode_path_wide(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub(crate) fn map_wfp_status(code: u32, op: &str) -> io::Result<()> {
    if code == 0 {
        return Ok(());
    }
    if code == ERROR_ACCESS_DENIED.0 || code == FWP_E_ACCESS_DENIED {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("WFP {op} requires Administrator privileges (code {code:#010x})"),
        ));
    }
    Err(io::Error::new(
        io::Error::from_raw_os_error(code as i32).kind(),
        format!("WFP {op} failed with status {code:#010x}"),
    ))
}

/// Owned `FWP_BYTE_BLOB` returned by `FwpmGetAppIdFromFileName0`, freed via `FwpmFreeMemory0`.
pub(crate) struct WfpAppIdBlob(NonNull<FWP_BYTE_BLOB>);

impl WfpAppIdBlob {
    pub(crate) fn from_path(path: &Path) -> io::Result<Self> {
        let wide = encode_path_wide(path);
        let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `blob` is a valid out-pointer.
        let code = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut blob) };
        map_wfp_status(code, "FwpmGetAppIdFromFileName0")?;
        let ptr = NonNull::new(blob).ok_or_else(|| {
            io::Error::other("FwpmGetAppIdFromFileName0 succeeded with a null blob")
        })?;
        // SAFETY: WFP returned a valid `FWP_BYTE_BLOB` allocation.
        let size = unsafe { (*ptr.as_ptr()).size };
        if size == 0 {
            // Drop via Self so FwpmFreeMemory0 still runs.
            let _guard = Self(ptr);
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "FwpmGetAppIdFromFileName0 returned an empty AppId blob",
            ));
        }
        Ok(Self(ptr))
    }

    #[cfg(test)]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        // SAFETY: `self.0` owns a live WFP-allocated `FWP_BYTE_BLOB` whose `data` covers `size` bytes.
        unsafe {
            let blob = self.0.as_ref();
            if blob.data.is_null() || blob.size == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(blob.data, blob.size as usize)
            }
        }
    }

    fn as_ptr(&self) -> *mut FWP_BYTE_BLOB {
        self.0.as_ptr()
    }
}

impl Drop for WfpAppIdBlob {
    fn drop(&mut self) {
        let mut raw = self.0.as_ptr().cast::<c_void>();
        // SAFETY: `raw` was allocated by `FwpmGetAppIdFromFileName0` and is freed exactly once.
        unsafe { FwpmFreeMemory0(&mut raw) };
    }
}

fn make_session_sublayer_guid() -> GUID {
    let pid = std::process::id();
    let seq = SUBLAYER_SEQ.fetch_add(1, Ordering::Relaxed);
    // Deterministic Ara namespace prefix + PID + monotonic sequence avoids FWP_E_ALREADY_EXISTS.
    GUID::from_values(
        0xa4a0_f080,
        (pid & 0xffff) as u16,
        ((pid >> 16) & 0xffff) as u16,
        seq.to_be_bytes(),
    )
}

struct EngineHandle(HANDLE);

// SAFETY: WFP RPC client handles are owned exclusively by `WindowsWfpSession`, only closed on
// `Drop` (`&mut self`), and never shared concurrently without synchronization.
unsafe impl Send for EngineHandle {}
unsafe impl Sync for EngineHandle {}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: dynamic session handle opened by `FwpmEngineOpen0`, closed exactly once.
            // BFE automatically deletes all dynamic sublayers and filters on close.
            let _ = unsafe { FwpmEngineClose0(self.0) };
            self.0 = HANDLE(ptr::null_mut());
        }
    }
}

struct TransactionGuard {
    handle: HANDLE,
    active: bool,
}

impl TransactionGuard {
    fn begin(handle: HANDLE) -> io::Result<Self> {
        // SAFETY: `handle` is an open WFP engine handle.
        let code = unsafe { FwpmTransactionBegin0(handle, 0) };
        map_wfp_status(code, "FwpmTransactionBegin0")?;
        Ok(Self {
            handle,
            active: true,
        })
    }

    fn commit(mut self) -> io::Result<()> {
        // SAFETY: `self.handle` has an active transaction started by `begin`.
        let code = unsafe { FwpmTransactionCommit0(self.handle) };
        self.active = false;
        map_wfp_status(code, "FwpmTransactionCommit0")
    }
}

impl Drop for TransactionGuard {
    fn drop(&mut self) {
        if self.active {
            // SAFETY: roll back uncommitted transaction on error path.
            let _ = unsafe { FwpmTransactionAbort0(self.handle) };
        }
    }
}

pub struct WindowsWfpSession {
    _engine: EngineHandle,
    filter_count: usize,
}

impl WindowsWfpSession {
    pub fn install(spec: &AppRoutingSpec) -> io::Result<Self> {
        let plan = build_windows_filter_plan(spec)?;

        // Resolve all AppId blobs before opening/locking a WFP transaction.
        let mut app_blobs: HashMap<PathBuf, WfpAppIdBlob> = HashMap::new();
        for rule in &plan.rules {
            for cond in &rule.conditions {
                if let WindowsConditionSpec::AppIdEquals(path) = cond
                    && !app_blobs.contains_key(path)
                {
                    app_blobs.insert(path.clone(), WfpAppIdBlob::from_path(path)?);
                }
            }
        }

        let mut session_name = encode_wide("Ara App Routing Session");
        let mut session_desc = encode_wide(
            "Dynamic WFP session forcing selected apps onto Ara TUN without touching host DNS",
        );
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(session_name.as_mut_ptr()),
                description: PWSTR(session_desc.as_mut_ptr()),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: TXN_WAIT_TIMEOUT_MS,
            ..Default::default()
        };

        let mut raw_handle = HANDLE(ptr::null_mut());
        // SAFETY: `session` and its display-data UTF-16 buffers stay live for the duration of the call.
        let code = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut raw_handle,
            )
        };
        map_wfp_status(code, "FwpmEngineOpen0")?;
        let engine = EngineHandle(raw_handle);

        let txn = TransactionGuard::begin(engine.0)?;

        let sublayer_key = make_session_sublayer_guid();
        let mut sublayer_name = encode_wide("Ara App Routing Sublayer");
        let mut sublayer_desc = encode_wide("Isolated dynamic sublayer for Ara per-app routing");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: sublayer_key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(sublayer_name.as_mut_ptr()),
                description: PWSTR(sublayer_desc.as_mut_ptr()),
            },
            weight: SUBLAYER_WEIGHT,
            ..Default::default()
        };
        // SAFETY: `sublayer` and its UTF-16 display buffers are live for `FwpmSubLayerAdd0`.
        let code = unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, None) };
        map_wfp_status(code, "FwpmSubLayerAdd0")?;

        for rule in &plan.rules {
            add_filter(engine.0, sublayer_key, rule, &app_blobs)?;
        }

        txn.commit()?;
        Ok(Self {
            _engine: engine,
            filter_count: plan.rules.len(),
        })
    }

    pub fn filter_count(&self) -> usize {
        self.filter_count
    }
}

fn add_filter(
    engine: HANDLE,
    sublayer_key: GUID,
    rule: &WindowsFilterRule,
    app_blobs: &HashMap<PathBuf, WfpAppIdBlob>,
) -> io::Result<()> {
    let mut name_w = encode_wide(&rule.name);
    let mut desc_w = encode_wide("Ara dynamic per-app routing filter");

    // Back storage for pointer-referenced condition values; must stay alive through FwpmFilterAdd0.
    let mut u64_vals: Vec<Box<u64>> = Vec::new();
    let mut v4_masks: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
    let mut v6_masks: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
    let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(rule.conditions.len());

    for cond in &rule.conditions {
        let built = match cond {
            WindowsConditionSpec::AppIdEquals(path) => {
                let blob = app_blobs.get(path).ok_or_else(|| {
                    io::Error::new(ErrorKind::InvalidInput, "missing pre-resolved AppId blob")
                })?;
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            byteBlob: blob.as_ptr(),
                        },
                    },
                }
            }
            WindowsConditionSpec::LocalInterfaceEquals(luid) => {
                u64_vals.push(Box::new(*luid));
                let ptr = u64_vals.last_mut().unwrap().as_mut() as *mut u64;
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: ptr },
                    },
                }
            }
            WindowsConditionSpec::LocalInterfaceNotEquals(luid) => {
                u64_vals.push(Box::new(*luid));
                let ptr = u64_vals.last_mut().unwrap().as_mut() as *mut u64;
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_NOT_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: ptr },
                    },
                }
            }
            WindowsConditionSpec::LoopbackFlagSet => FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                },
            },
            WindowsConditionSpec::RemoteV4Prefix { addr, mask } => {
                // WFP expects IPv4 address and mask in host byte order.
                v4_masks.push(Box::new(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(*addr),
                    mask: *mask,
                }));
                let ptr = v4_masks.last_mut().unwrap().as_mut() as *mut FWP_V4_ADDR_AND_MASK;
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: ptr },
                    },
                }
            }
            WindowsConditionSpec::RemoteV6Prefix { addr, prefix_len } => {
                v6_masks.push(Box::new(FWP_V6_ADDR_AND_MASK {
                    addr: addr.octets(),
                    prefixLength: *prefix_len,
                }));
                let ptr = v6_masks.last_mut().unwrap().as_mut() as *mut FWP_V6_ADDR_AND_MASK;
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: ptr },
                    },
                }
            }
            WindowsConditionSpec::RemotePortEquals(port) => FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port },
                },
            },
            WindowsConditionSpec::IpProtocolEquals(proto) => FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: *proto },
                },
            },
        };
        conditions.push(built);
    }

    let layer_key = match rule.layer {
        WindowsFilterLayer::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WindowsFilterLayer::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    let action_type = match rule.action {
        WindowsFilterAction::Permit => FWP_ACTION_PERMIT,
        WindowsFilterAction::Block => FWP_ACTION_BLOCK,
    };

    let filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_w.as_mut_ptr()),
            description: PWSTR(desc_w.as_mut_ptr()),
        },
        flags: FWPM_FILTER_FLAG_NONE,
        layerKey: layer_key,
        subLayerKey: sublayer_key,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: rule.weight },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: action_type,
            ..Default::default()
        },
        ..Default::default()
    };

    // SAFETY: `filter`, `conditions`, UTF-16 buffers, boxed condition payloads, and `app_blobs`
    // all remain pinned/alive across the synchronous `FwpmFilterAdd0` RPC call.
    let code = unsafe { FwpmFilterAdd0(engine, &filter, None, None) };
    map_wfp_status(code, "FwpmFilterAdd0")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_routing::strip_verbatim_drive_prefix;
    use std::mem::{align_of, size_of};

    #[test]
    fn wfp_structs_and_dynamic_flag_match_windows_abi() {
        assert_eq!(FWPM_SESSION_FLAG_DYNAMIC, 1);
        assert!(size_of::<FWP_BYTE_BLOB>() >= size_of::<u32>() + size_of::<*mut u8>());
        assert!(align_of::<FWP_BYTE_BLOB>() >= align_of::<*mut u8>());
        assert!(size_of::<FWPM_SESSION0>() >= size_of::<GUID>() + size_of::<FWPM_DISPLAY_DATA0>());
        assert_ne!(FWP_ACTION_PERMIT, FWP_ACTION_BLOCK);
        assert_eq!(
            map_wfp_status(ERROR_ACCESS_DENIED.0, "FwpmEngineOpen0")
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            map_wfp_status(FWP_E_ACCESS_DENIED, "FwpmEngineOpen0")
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn wfp_get_app_id_resolves_current_executable_unprivileged() {
        let exe = std::env::current_exe().expect("current_exe");
        let clean = strip_verbatim_drive_prefix(std::fs::canonicalize(&exe).unwrap());
        let blob =
            WfpAppIdBlob::from_path(&clean).expect("FwpmGetAppIdFromFileName0 on current_exe");
        let bytes = blob.as_bytes();
        assert!(
            bytes.len() >= 4 && bytes.len().is_multiple_of(2),
            "expected UTF-16 AppId bytes"
        );
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let nt_path = String::from_utf16_lossy(&units);
        let nt_path = nt_path.trim_end_matches('\0');
        assert!(
            nt_path.starts_with(r"\device\"),
            "expected kernel NT device path from WFP, got: {nt_path}"
        );
    }
}
