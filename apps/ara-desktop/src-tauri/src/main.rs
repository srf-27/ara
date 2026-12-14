#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running ara-desktop");
}

#[cfg(all(test, feature = "custom-protocol"))]
mod tests {
    use tauri::utils::assets::AssetKey;

    #[test]
    fn embeds_production_frontend_assets_without_dev_server() {
        assert!(
            !tauri::is_dev(),
            "standalone build must disable devUrl mode"
        );
        let ctx: tauri::Context<tauri::Wry> = tauri::generate_context!(test = true);
        let index_bytes = ctx
            .assets()
            .get(&AssetKey::from("index.html"))
            .expect("embedded index.html missing from context");
        let index_html = String::from_utf8_lossy(&index_bytes);
        assert!(index_html.contains("<div id=\"root\"></div>"));

        let js_src = index_html
            .split("src=\"/")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("module script src missing in embedded index.html");
        let js_bytes = ctx
            .assets()
            .get(&AssetKey::from(js_src))
            .expect("embedded React bundle missing from context");
        let js_bundle = String::from_utf8_lossy(&js_bytes);
        assert!(js_bundle.contains("Ara Desktop"));
    }
}
