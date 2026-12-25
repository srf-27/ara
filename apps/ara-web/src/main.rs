//! Native & WebAssembly entry point for the Ara `eframe + egui` project page.

#[cfg(not(target_arch = "wasm32"))]
fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Ara — Pure Rust Overlay Networking")
            .with_inner_size([1240.0, 780.0])
            .with_min_inner_size([820.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Ara",
        options,
        Box::new(|cc| {
            ara_web::install_fonts(&cc.egui_ctx);
            Ok(Box::new(ara_web::AraWebApp::new(&cc.egui_ctx)))
        }),
    )
}

#[cfg(target_arch = "wasm32")]
fn main() {
    use wasm_bindgen::JsCast;

    let web_options = eframe::WebOptions::default();
    wasm_bindgen_futures::spawn_local(async {
        let Some(window) = web_sys::window() else {
            return;
        };
        let Some(document) = window.document() else {
            return;
        };
        let Some(el) = document.get_element_by_id("ara_web_canvas") else {
            return;
        };
        let Ok(canvas) = el.dyn_into::<web_sys::HtmlCanvasElement>() else {
            return;
        };

        let runner = eframe::WebRunner::new();
        let res = runner
            .start(
                canvas,
                web_options,
                Box::new(|cc| {
                    ara_web::install_fonts(&cc.egui_ctx);
                    Ok(Box::new(ara_web::AraWebApp::new(&cc.egui_ctx)))
                }),
            )
            .await;

        if res.is_ok()
            && let Ok(event) = web_sys::Event::new("ara-web-ready")
        {
            let _ = window.dispatch_event(&event);
        } else if let Err(err) = res {
            web_sys::console::error_1(&err);
        }
    });
}
