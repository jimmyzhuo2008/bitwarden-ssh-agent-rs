pub mod approve_popup;
pub mod main_window;
pub mod positioning;
pub mod theme;

use egui::{Align, Button, Color32, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Ui, Vec2};

pub fn render_shield_rgba(
    shield_color: [u8; 4],
    dot_color: Option<[u8; 4]>,
    with_key_glyph: bool,
) -> Vec<u8> {
    const SIZE: usize = 32;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let inner_color: [u8; 4] = [245, 248, 255, 255];
    let right_half_max = if with_key_glyph { 0.28 } else { 0.27 };

    for y in 0..SIZE {
        for x in 0..SIZE {
            let fx = (x as f32 + 0.5) / SIZE as f32;
            let fy = (y as f32 + 0.5) / SIZE as f32;
            let dx = (fx - 0.5).abs();
            let in_top = (0.08..=0.55).contains(&fy) && dx <= 0.38;
            let in_bottom = fy > 0.55
                && fy <= 0.92
                && dx <= 0.38 * (1.0 - ((fy - 0.55) / 0.37).powf(1.25));

            let mut px = [0u8; 4];
            if in_top || in_bottom {
                px = shield_color;

                if fx >= 0.5 && dx <= right_half_max && (0.17..=0.78).contains(&fy) {
                    let inner_ok = fy <= 0.55
                        || dx <= right_half_max * (1.0 - ((fy - 0.55) / 0.28).clamp(0.0, 1.0));
                    if inner_ok {
                        px = inner_color;
                    }
                }

                if with_key_glyph {
                    let key_ring_dist = ((fx - 0.35).powi(2) + (fy - 0.42).powi(2)).sqrt();
                    let key_shaft = (0.33..=0.38).contains(&fx) && (0.48..=0.68).contains(&fy);
                    let key_tooth = (0.38..=0.44).contains(&fx)
                        && ((0.57..=0.61).contains(&fy) || (0.64..=0.68).contains(&fy));
                    if (0.04..=0.095).contains(&key_ring_dist) || key_shaft || key_tooth {
                        px = inner_color;
                    }
                }
            }

            if let Some(dc) = dot_color {
                let dot_dist = ((fx - 0.80).powi(2) + (fy - 0.80).powi(2)).sqrt();
                if dot_dist <= 0.19 {
                    px = if dot_dist <= 0.145 {
                        dc
                    } else {
                        [20, 24, 32, 255]
                    };
                }
            }

            let idx = (y * SIZE + x) * 4;
            rgba[idx..idx + 4].copy_from_slice(&px);
        }
    }

    rgba
}

pub fn build_window_icon() -> egui::IconData {
    egui::IconData {
        rgba: render_shield_rgba([23, 93, 220, 255], None, false),
        width: 32,
        height: 32,
    }
}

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

pub fn empty_state_box(ui: &mut Ui, message: &str) {
    inset_box(ui, |ui| {
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new(message)
                    .size(12.0)
                    .color(theme::muted_text(ui)),
            );
        });
    });
}

pub fn danger_remove_button(ui: &mut Ui, label: &str) -> egui::Response {
    let btn = Button::new(
        RichText::new(label)
            .size(11.5)
            .color(theme::danger(ui)),
    )
    .fill(Color32::from_rgba_unmultiplied(220, 38, 38, 16))
    .stroke(Stroke::new(
        1.0,
        Color32::from_rgba_unmultiplied(220, 38, 38, 60),
    ));
    ui.add(btn)
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_fingerprint_and_render_shield_rgba() {
        assert_eq!(short_fingerprint("SHA256:short"), "SHA256:short");
        let long = "SHA256:abcdefghijklmnopqrstuvwxyz0123456789";
        let short = short_fingerprint(long);
        assert!(short.contains("..."));
        assert_eq!(short.len(), 27);

        let no_dot = render_shield_rgba([23, 93, 220, 255], None, false);
        assert_eq!(no_dot.len(), 32 * 32 * 4);

        let with_dot = render_shield_rgba([23, 93, 220, 255], Some([34, 197, 94, 255]), true);
        assert_eq!(with_dot.len(), 32 * 32 * 4);
        assert_ne!(no_dot, with_dot);
    }
}
