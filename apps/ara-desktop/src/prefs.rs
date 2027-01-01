//! Local UI preferences persistence (`%LOCALAPPDATA%\Ara\ui_prefs.json`).
//! Persists recent servers, favorite rooms, file receive settings, close behavior,
//! and startup/reconnect preferences (intentionally excludes OS boot auto-start).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::i18n::Language;
use crate::model::{CloseBehavior, FileConflictPolicy, MAX_LOG_ENTRIES, ReceiveMode};
use crate::win_platform::default_downloads_dir;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerBookmark {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FavoriteRoom {
    pub name: String,
    pub code: String,
    // Never persist room passwords in plaintext JSON on disk.
    #[serde(default, skip_serializing)]
    pub saved_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiPrefs {
    pub username: String,
    pub server_name: String,
    pub control_url: String,
    pub recent_servers: Vec<ServerBookmark>,
    pub favorite_rooms: Vec<FavoriteRoom>,
    pub last_room_code: Option<String>,
    #[serde(default)]
    pub authority_peer_id: String,
    pub close_behavior: CloseBehavior,
    pub start_hidden_to_tray: bool,
    pub auto_reconnect_last_room: bool,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    pub default_save_dir: String,
    pub receive_mode: ReceiveMode,
    pub alert_volume: u8,
    pub file_conflict_policy: FileConflictPolicy,
    pub log_max_entries: usize,
    #[serde(default)]
    pub enable_tun: bool,
    #[serde(default)]
    pub app_route_mode: u32,
    #[serde(default)]
    pub app_route_paths: Vec<String>,
    #[serde(default)]
    pub exit_peer_hex: Option<String>,
    #[serde(default)]
    pub dns_via_exit: bool,
    #[serde(default)]
    pub allow_exit: bool,
    #[serde(default)]
    pub lan_discovery_enabled: bool,
    #[serde(default)]
    pub extra_lan_ports: String,
    #[serde(default)]
    pub allow_mdns: bool,
    #[serde(default)]
    pub language: Option<Language>,
}

fn default_true() -> bool {
    true
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            username: "本机用户".to_owned(),
            server_name: "本地控制面".to_owned(),
            control_url: String::new(),
            recent_servers: vec![ServerBookmark {
                name: "本地控制面".to_owned(),
                url: "http://127.0.0.1:8080".to_owned(),
            }],
            favorite_rooms: Vec::new(),
            last_room_code: None,
            authority_peer_id: String::new(),
            close_behavior: CloseBehavior::Ask,
            start_hidden_to_tray: false,
            auto_reconnect_last_room: false,
            auto_check_updates: true,
            default_save_dir: default_downloads_dir().to_string_lossy().into_owned(),
            receive_mode: ReceiveMode::Prompt,
            alert_volume: 50,
            file_conflict_policy: FileConflictPolicy::AutoRename,
            log_max_entries: MAX_LOG_ENTRIES,
            enable_tun: false,
            app_route_mode: 0,
            app_route_paths: Vec::new(),
            exit_peer_hex: None,
            dns_via_exit: false,
            allow_exit: false,
            lan_discovery_enabled: false,
            extra_lan_ports: String::new(),
            allow_mdns: false,
            language: None,
        }
    }
}

#[cfg(not(test))]
pub fn prefs_file_path() -> PathBuf {
    #[cfg(windows)]
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("Ara").join("ui_prefs.json");
    }
    #[cfg(not(windows))]
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("ara")
            .join("ui_prefs.json");
    }
    std::env::temp_dir().join("ara_ui_prefs.json")
}

#[cfg(any(not(test), not(windows)))]
fn sanitize_loaded_prefs(prefs: &mut UiPrefs) {
    if prefs.default_save_dir.trim().is_empty() {
        prefs.default_save_dir = default_downloads_dir().to_string_lossy().into_owned();
    }
    prefs.log_max_entries = prefs.log_max_entries.clamp(200, 5000);
    #[cfg(not(windows))]
    {
        if prefs.close_behavior == CloseBehavior::HideToTray {
            prefs.close_behavior = CloseBehavior::Ask;
        }
        if prefs.app_route_mode == 2 {
            prefs.app_route_mode = 0;
        }
        prefs.start_hidden_to_tray = false;
    }
}

impl UiPrefs {
    pub fn load() -> Self {
        #[cfg(test)]
        return Self::default();
        #[cfg(not(test))]
        {
            let path = prefs_file_path();
            if let Ok(text) = std::fs::read_to_string(&path)
                && let Ok(mut prefs) = serde_json::from_str::<UiPrefs>(&text)
            {
                sanitize_loaded_prefs(&mut prefs);
                return prefs;
            }
            Self::default()
        }
    }

    pub fn save(&self) {
        #[cfg(test)]
        return;
        #[cfg(not(test))]
        {
            let path = prefs_file_path();
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string_pretty(self)
                && let Some(parent) = path.parent()
                && let Some(fname) = path.file_name().and_then(|n| n.to_str())
            {
                let _ =
                    ara_client::ipc::service::atomic_write_verified(parent, fname, json.as_bytes());
            }
        }
    }

    pub fn record_recent_server(&mut self, name: &str, url: &str) {
        let name = name.trim();
        let url = url.trim();
        if name.is_empty() || url.is_empty() {
            return;
        }
        self.recent_servers.retain(|s| s.url != url);
        self.recent_servers.insert(
            0,
            ServerBookmark {
                name: name.to_owned(),
                url: url.to_owned(),
            },
        );
        self.recent_servers.truncate(8);
        self.save();
    }

    pub fn upsert_favorite_room(&mut self, name: &str, code: &str, password: &str) {
        let code = code.trim();
        if code.len() != 6 {
            return;
        }
        let clean_name = if name.trim().is_empty() {
            format!("房间 {code}")
        } else {
            name.trim().to_owned()
        };
        if let Some(existing) = self.favorite_rooms.iter_mut().find(|r| r.code == code) {
            existing.name = clean_name;
            if !password.is_empty() {
                existing.saved_password = password.to_owned();
            }
        } else {
            self.favorite_rooms.insert(
                0,
                FavoriteRoom {
                    name: clean_name,
                    code: code.to_owned(),
                    saved_password: password.to_owned(),
                },
            );
            self.favorite_rooms.truncate(16);
        }
        self.save();
    }

    pub fn remove_favorite_room(&mut self, code: &str) {
        self.favorite_rooms.retain(|r| r.code != code);
        self.save();
    }

    pub fn is_favorite_room(&self, code: &str) -> bool {
        self.favorite_rooms.iter().any(|r| r.code == code)
    }

    pub fn replace_favorite_code(&mut self, old_code: &str, new_code: &str, new_name: &str) {
        let new_code = new_code.trim();
        if new_code.len() != 6 {
            return;
        }
        let clean_name = if new_name.trim().is_empty() {
            format!("房间 {new_code}")
        } else {
            new_name.trim().to_owned()
        };
        if let Some(existing) = self.favorite_rooms.iter_mut().find(|r| r.code == old_code) {
            existing.code = new_code.to_owned();
            existing.name = clean_name;
            self.save();
        } else {
            self.upsert_favorite_room(&clean_name, new_code, "");
        }
    }
}

/// Resolves a destination path inside `save_dir` applying `FileConflictPolicy`.
/// Under `Rename`, returns `(original_candidate, Some(renamed))` when `original_candidate` already
/// exists so a lost-`Complete` retry can confirm its receipt on the original path before falling
/// back to `renamed` for unrelated existing files.
pub fn resolve_receive_path_with_fallback(
    save_dir: &str,
    display_name: &str,
    policy: FileConflictPolicy,
) -> (PathBuf, Option<PathBuf>) {
    let dir = if save_dir.trim().is_empty() {
        default_downloads_dir()
    } else {
        PathBuf::from(save_dir.trim())
    };
    let _ = std::fs::create_dir_all(&dir);

    let safe_name = ara_transfer::sanitize_display_name(display_name)
        .unwrap_or_else(|_| "ara_received_file".to_owned());
    let safe_name = safe_name.as_str();

    let candidate = dir.join(safe_name);
    if policy == FileConflictPolicy::Overwrite || !candidate.exists() {
        return (candidate, None);
    }

    let stem = Path::new(safe_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = Path::new(safe_name).extension().and_then(|e| e.to_str());

    for idx in 1..=999u32 {
        let renamed = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        let p = dir.join(renamed);
        if !p.exists() {
            return (candidate, Some(p));
        }
    }
    (candidate, None)
}

pub fn resolve_receive_path(
    save_dir: &str,
    display_name: &str,
    policy: FileConflictPolicy,
) -> PathBuf {
    let (primary, fallback) = resolve_receive_path_with_fallback(save_dir, display_name, policy);
    fallback.unwrap_or(primary)
}

#[cfg(test)]
mod tests {
    use super::UiPrefs;

    #[test]
    fn routing_and_lan_prefs_roundtrip_and_default_from_legacy_json() {
        let legacy: UiPrefs = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.app_route_mode, 0);
        assert!(legacy.app_route_paths.is_empty());
        assert_eq!(legacy.exit_peer_hex, None);
        assert!(!legacy.dns_via_exit);
        assert!(!legacy.allow_exit);
        assert!(!legacy.lan_discovery_enabled);
        assert!(legacy.extra_lan_ports.is_empty());
        assert!(!legacy.allow_mdns);

        let mut prefs = legacy;
        prefs.app_route_mode = 2;
        prefs.app_route_paths = vec![r"C:\Games\Game.exe".to_owned()];
        prefs.exit_peer_hex = Some("ab".repeat(32));
        prefs.dns_via_exit = true;
        prefs.allow_exit = true;
        prefs.lan_discovery_enabled = true;
        prefs.extra_lan_ports = "25565, 8211".to_owned();
        prefs.allow_mdns = true;

        let json = serde_json::to_string(&prefs).unwrap();
        let decoded: UiPrefs = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.app_route_mode, 2);
        assert_eq!(decoded.app_route_paths, prefs.app_route_paths);
        assert_eq!(decoded.exit_peer_hex, prefs.exit_peer_hex);
        assert!(decoded.dns_via_exit);
        assert!(decoded.allow_exit);
        assert!(decoded.lan_discovery_enabled);
        assert_eq!(decoded.extra_lan_ports, "25565, 8211");
        assert!(decoded.allow_mdns);
    }

    #[test]
    fn resolve_receive_path_with_fallback_keeps_original_candidate_on_rename() {
        let dir = std::env::temp_dir().join(format!("ara-prefs-fallback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let save_dir = dir.to_string_lossy().into_owned();

        let (primary, fallback) = super::resolve_receive_path_with_fallback(
            &save_dir,
            "report.bin",
            super::FileConflictPolicy::AutoRename,
        );
        assert_eq!(primary, dir.join("report.bin"));
        assert_eq!(fallback, None);

        std::fs::write(&primary, b"existing").unwrap();
        let (primary2, fallback2) = super::resolve_receive_path_with_fallback(
            &save_dir,
            "report.bin",
            super::FileConflictPolicy::AutoRename,
        );
        assert_eq!(primary2, dir.join("report.bin"));
        assert_eq!(fallback2, Some(dir.join("report (1).bin")));
        assert_eq!(
            super::resolve_receive_path(
                &save_dir,
                "report.bin",
                super::FileConflictPolicy::AutoRename
            ),
            dir.join("report (1).bin")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_sanitizes_prefer_exit_mode_to_off() {
        let mut prefs: UiPrefs = serde_json::from_str(r#"{"app_route_mode":2}"#).unwrap();
        super::sanitize_loaded_prefs(&mut prefs);
        assert_eq!(prefs.app_route_mode, 0);
    }
}
