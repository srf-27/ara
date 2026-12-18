fn main() {
    let commands: &[&str] = if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        &["get_snapshot"]
    } else {
        &[]
    };
    let attributes = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(commands));
    tauri_build::try_build(attributes).expect("failed to run tauri-build");
}
