//! Bilingual ZH/EN switcher for the Ara web showcase.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Zh,
    En,
}

impl Lang {
    pub const fn toggle(self) -> Self {
        match self {
            Self::Zh => Self::En,
            Self::En => Self::Zh,
        }
    }

    pub const fn is_en(self) -> bool {
        matches!(self, Self::En)
    }

    pub const fn button_label(self) -> &'static str {
        match self {
            Self::Zh => "中 / EN",
            Self::En => "EN / 中",
        }
    }

    pub const fn tr<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        if self.is_en() { en } else { zh }
    }
}

pub fn detect_initial_lang() -> Lang {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(win) = web_sys::window()
            && let Some(lang) = win.navigator().language()
        {
            return if lang.to_ascii_lowercase().starts_with("zh") {
                Lang::Zh
            } else {
                Lang::En
            };
        }
        Lang::En
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Lang::Zh
    }
}
