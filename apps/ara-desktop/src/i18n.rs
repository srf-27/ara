//! Hot-switchable Simplified Chinese / English localization for Ara Desktop.
//! Automatically detects the OS UI language until the user explicitly toggles it.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Language {
    #[serde(rename = "zh-CN")]
    ZhCn,
    #[serde(rename = "en-US")]
    EnUs,
}

impl Language {
    pub const fn toggle(self) -> Self {
        match self {
            Self::ZhCn => Self::EnUs,
            Self::EnUs => Self::ZhCn,
        }
    }

    pub const fn is_en(self) -> bool {
        matches!(self, Self::EnUs)
    }

    pub const fn button_label(self) -> &'static str {
        match self {
            Self::ZhCn => "中 / EN",
            Self::EnUs => "EN / 中",
        }
    }

    pub const fn switch_tooltip(self) -> &'static str {
        match self {
            Self::ZhCn => "Switch UI language to English",
            Self::EnUs => "切换界面语言为简体中文",
        }
    }

    pub fn tr<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        if self.is_en() { en } else { zh }
    }
}

pub fn detect_system_language() -> Language {
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn GetUserDefaultUILanguage() -> u16;
        }
        // SAFETY: GetUserDefaultUILanguage takes no parameters and returns a LANGID.
        let lang_id = unsafe { GetUserDefaultUILanguage() };
        let primary = lang_id & 0x03ff;
        if primary == 0x04 {
            Language::ZhCn
        } else {
            Language::EnUs
        }
    }
    #[cfg(not(windows))]
    {
        for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var)
                && !val.trim().is_empty()
            {
                let lower = val.trim().to_ascii_lowercase();
                return if lower.starts_with("zh") {
                    Language::ZhCn
                } else {
                    Language::EnUs
                };
            }
        }
        Language::ZhCn
    }
}

pub fn format_peer_count(lang: Language, count: usize) -> String {
    if lang.is_en() {
        if count == 1 {
            "1 peer".to_owned()
        } else {
            format!("{count} peers")
        }
    } else {
        format!("{count} 节点")
    }
}
