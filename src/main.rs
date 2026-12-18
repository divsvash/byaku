mod app;
mod crypto;
mod model;
mod vault;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 640.0])
            .with_min_inner_size([640.0, 480.0])
            .with_title("byaku"),
        ..Default::default()
    };

    eframe::run_native(
        "byaku",
        options,
        Box::new(|cc| {
            setup(&cc.egui_ctx);
            Ok(Box::new(app::ByakuApp::new()))
        }),
    )
}

/// Embed the Newsreader serif and round every corner in the UI.
fn setup(ctx: &egui::Context) {
    // --- Fonts -----------------------------------------------------------
    // Newsreader (SIL OFL) — an editorial serif in the spirit of the
    // commercial "Tiempos" serif used by Anthropic's brand.
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "newsreader".into(),
        egui::FontData::from_static(include_bytes!("../assets/fonts/newsreader-400.ttf")).into(),
    );
    fonts.font_data.insert(
        "newsreader-semibold".into(),
        egui::FontData::from_static(include_bytes!("../assets/fonts/newsreader-600.ttf")).into(),
    );

    // Regular serif first in the proportional chain; egui's bundled fonts
    // stay behind it as fallback for glyphs Newsreader lacks (icons, emoji).
    let prop = fonts
        .families
        .get_mut(&egui::FontFamily::Proportional)
        .expect("default proportional family");
    prop.insert(0, "newsreader".into());
    let fallbacks: Vec<String> = prop.iter().skip(1).cloned().collect();

    // A named family for headings/strong text.
    let mut bold = vec!["newsreader-semibold".to_string()];
    bold.extend(fallbacks);
    fonts
        .families
        .insert(egui::FontFamily::Name("newsreader-bold".into()), bold);

    ctx.set_fonts(fonts);

    // Headings use the semibold serif.
    ctx.all_styles_mut(|style| {
        if let Some(id) = style.text_styles.get(&egui::TextStyle::Heading) {
            let size = id.size;
            style.text_styles.insert(
                egui::TextStyle::Heading,
                egui::FontId::new(size, egui::FontFamily::Name("newsreader-bold".into())),
            );
        }
    });

    // --- Rounded corners ---------------------------------------------------
    let mut visuals = egui::Visuals::dark();
    let widget_radius = egui::CornerRadius::same(9);
    visuals.widgets.noninteractive.corner_radius = widget_radius;
    visuals.widgets.inactive.corner_radius = widget_radius;
    visuals.widgets.hovered.corner_radius = widget_radius;
    visuals.widgets.active.corner_radius = widget_radius;
    visuals.widgets.open.corner_radius = widget_radius;
    visuals.window_corner_radius = egui::CornerRadius::same(14);
    visuals.menu_corner_radius = egui::CornerRadius::same(10);
    ctx.set_visuals(visuals);
}
