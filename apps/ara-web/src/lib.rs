//! Ara Web Showcase — `eframe + egui` project site in official `egui.rs` workbench style.

mod app;
mod docs;
mod fonts;
mod i18n;
mod logo;
mod shell;
mod sim;

pub use app::AraWebApp;
pub use fonts::install_fonts;
pub use i18n::{Lang, detect_initial_lang};
