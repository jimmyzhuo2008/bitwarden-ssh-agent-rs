pub mod approve_popup;
pub mod main_window;
pub mod positioning;
pub mod theme;

use egui::{Align, Button, Color32, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Ui, Vec2};

pub fn build_window_icon() -> egui::IconData {
    const SIZE: usize = 32;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    for y in 0..SIZE {
        for x in 0..SIZE {
            let fx = (x as f32 + 0.5) / SIZE as f32;
            let fy = (y as f32 + 0.5) / SIZE as f32;
            let dx = (fx - 0.5).abs();
            let in_top = (0.08..=0.55).contains(&fy) && dx <= 0.38;
            let in_bottom = fy > 0.55
                && fy <= 0.92
                && dx <= 0.38 * (1.0 - ((fy - 0.55) / 0.37).powf(1.25));
            let px = if in_top || in_bottom {
                if fx >= 0.5 && dx <= 0.27 && (0.17..=0.78).contains(&fy) {
                    let inner_ok = fy <= 0.55
                        || dx <= 0.27 * (1.0 - ((fy - 0.55) / 0.28).clamp(0.0, 1.0));
                    if inner_ok {
                        [245, 248, 255, 255]
                    } else {
                        [23, 93, 220, 255]
                    }
                } else {
                    [23, 93, 220, 255]
                }
            } else {
                [0, 0, 0, 0]
            };
            let idx = (y * SIZE + x) * 4;
            rgba[idx..idx + 4].copy_from_slice(&px);
        }
    }

    egui::IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    }
}

/// Full-width uniform section card so every panel aligns symmetrically to left & right edges.
pub fn section_card<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::NONE
        .fill(theme::card_fill(ui))
        .stroke(theme::card_stroke(ui))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Subtle inset container used for individual list rows or empty-state blocks inside a card.
pub fn inset_box<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    let fill = ui.visuals().faint_bg_color;
    let stroke = Stroke::new(
        1.0,
        if ui.visuals().dark_mode {
            Color32::from_rgb(44, 51, 64)
        } else {
            Color32::from_rgb(226, 232, 240)
        },
    );
    Frame::NONE
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Standard desktop settings row: title + muted subtitle on the left, control right-aligned.
pub fn setting_row(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    right_control: impl FnOnce(&mut Ui),
) {
    let row_w = ui.available_width();
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_max_width((row_w - 220.0).max(160.0));
            ui.label(RichText::new(title).size(13.0).strong());
            if !subtitle.is_empty() {
                ui.add(
                    egui::Label::new(
                        RichText::new(subtitle)
                            .size(11.5)
                            .color(theme::muted_text(ui)),
                    )
                    .wrap(),
                );
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), right_control);
    });
}

/// Clean pill-style toggle button for segmented controls (e.g., Whitelist/Blacklist, Theme).
pub fn segment_button(
    ui: &mut Ui,
    selected: bool,
    label: &str,
    active_color: Color32,
    min_width: f32,
) -> egui::Response {
    let (fill, text_color, stroke) = if selected {
        (
            Color32::from_rgba_unmultiplied(
                active_color.r(),
                active_color.g(),
                active_color.b(),
                if ui.visuals().dark_mode { 46 } else { 28 },
            ),
            active_color,
            Stroke::new(1.0, active_color),
        )
    } else {
        (
            ui.visuals().faint_bg_color,
            theme::muted_text(ui),
            Stroke::new(1.0, theme::card_stroke(ui).color),
        )
    };

    ui.add(
        Button::new(RichText::new(label).size(12.5).strong().color(text_color))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(min_width, 28.0)),
    )
}

pub fn pill_badge(ui: &mut Ui, label: &str, color: Color32) {
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 32);
    Frame::NONE
        .fill(fill)
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(label).size(11.5).strong().color(color));
        });
}

pub fn short_fingerprint(fp: &str) -> String {
    if fp.len() <= 28 {
        fp.to_string()
    } else {
        format!("{}...{}", &fp[..18], &fp[fp.len() - 6..])
    }
}
