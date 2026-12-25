//! Font loader: synchronous system CJK font on native, async subset fetch on WASM.

use egui::{FontData, FontDefinitions, FontFamily};

#[cfg(not(target_arch = "wasm32"))]
pub fn install_fonts(ctx: &egui::Context) {
    use std::sync::OnceLock;
    static CJK_BYTES: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    let cjk = CJK_BYTES.get_or_init(|| {
        #[cfg(windows)]
        let candidates = [
            r"C:\Windows\Fonts\msyh.ttc",
            r"C:\Windows\Fonts\simhei.ttf",
            r"C:\Windows\Fonts\simsun.ttc",
        ];
        #[cfg(not(windows))]
        let candidates = [
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        ];
        for path in candidates {
            if let Ok(bytes) = std::fs::read(path)
                && !bytes.is_empty()
            {
                return Some(bytes);
            }
        }
        None
    });
    if let Some(bytes) = cjk.as_deref() {
        apply_cjk_bytes(ctx, bytes.to_vec());
    }
}

#[cfg(target_arch = "wasm32")]
pub fn install_fonts(ctx: &egui::Context) {
    let ctx_clone = ctx.clone();
    wasm_bindgen_futures::spawn_local(async move {
        if let Some(bytes) = fetch_subset_font("assets/ara-cjk-subset.ttf").await {
            apply_cjk_bytes(&ctx_clone, bytes);
            ctx_clone.request_repaint();
        }
    });
}

fn apply_cjk_bytes(ctx: &egui::Context, bytes: Vec<u8>) {
    let mut fonts = FontDefinitions::default();
    fonts
        .font_data
        .insert("ara_cjk".to_owned(), FontData::from_owned(bytes).into());
    if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
        prop.push("ara_cjk".to_owned());
    }
    if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
        mono.push("ara_cjk".to_owned());
    }
    ctx.set_fonts(fonts);
}

#[cfg(target_arch = "wasm32")]
async fn fetch_subset_font(url: &str) -> Option<Vec<u8>> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::JsFuture;

    let window = web_sys::window()?;
    let opts = web_sys::RequestInit::new();
    opts.set_method("GET");
    opts.set_mode(web_sys::RequestMode::SameOrigin);
    let request = web_sys::Request::new_with_str_and_init(url, &opts).ok()?;
    let resp_val = JsFuture::from(window.fetch_with_request(&request))
        .await
        .ok()?;
    let resp: web_sys::Response = resp_val.dyn_into().ok()?;
    if !resp.ok() {
        return None;
    }
    let buf_val = JsFuture::from(resp.array_buffer().ok()?).await.ok()?;
    let u8_arr = js_sys::Uint8Array::new(&buf_val);
    let bytes = u8_arr.to_vec();
    (!bytes.is_empty()).then_some(bytes)
}
