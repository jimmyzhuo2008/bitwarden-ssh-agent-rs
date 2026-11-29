pub mod approve_popup;
pub mod layout;
pub mod main_window;
pub mod positioning;
pub mod theme;

use egui::{
    Align2, Button, Color32, CornerRadius, FontId, Frame, Margin, Pos2, Rect, RichText, Sense,
    Stroke, Ui, Vec2,
};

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
            let inner_w = ui.available_width().max(1.0);
            ui.set_width(inner_w);
            ui.set_max_width(inner_w);
            add_contents(ui)
        })
        .inner
}

pub fn inset_box<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::NONE
        .fill(theme::inset_fill(ui))
        .stroke(theme::card_stroke(ui))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            let inner_w = ui.available_width().max(1.0);
            ui.set_width(inner_w);
            ui.set_max_width(inner_w);
            add_contents(ui)
        })
        .inner
}

pub fn empty_state_box(ui: &mut Ui, message: &str) {
    inset_box(ui, |ui| {
        ui.vertical_centered(|ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(message)
                        .size(12.0)
                        .color(theme::muted_text(ui)),
                )
                .wrap(),
            );
        });
    });
}

pub fn primary_button(
    ui: &mut Ui,
    enabled: bool,
    label: &str,
    min_size: Vec2,
) -> egui::Response {
    let (fill, text_color, stroke) = if enabled {
        (theme::BW_BLUE, Color32::WHITE, Stroke::NONE)
    } else if ui.visuals().dark_mode {
        (
            Color32::from_rgb(42, 49, 61),
            Color32::from_rgb(130, 144, 166),
            Stroke::new(1.0, Color32::from_rgb(56, 65, 82)),
        )
    } else {
        (
            Color32::from_rgb(226, 232, 240),
            Color32::from_rgb(100, 116, 139),
            Stroke::new(1.0, Color32::from_rgb(203, 213, 225)),
        )
    };
    let btn = Button::new(RichText::new(label).size(12.5).strong().color(text_color))
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(6))
        .min_size(min_size);
    ui.add_enabled(enabled, btn)
}

pub fn outline_action_button(ui: &mut Ui, label: &str) -> egui::Response {
    outline_action_button_sized(ui, label, Vec2::ZERO)
}

pub fn outline_action_button_sized(ui: &mut Ui, label: &str, min_size: Vec2) -> egui::Response {
    let fill = if ui.visuals().dark_mode {
        Color32::from_rgb(34, 40, 52)
    } else {
        Color32::WHITE
    };
    let text_color = ui.visuals().strong_text_color();
    let btn = Button::new(RichText::new(label).size(11.5).strong().color(text_color))
        .fill(fill)
        .stroke(theme::control_border(ui))
        .corner_radius(CornerRadius::same(6))
        .min_size(min_size);
    ui.add(btn)
}

pub fn danger_remove_button(ui: &mut Ui, label: &str) -> egui::Response {
    danger_outline_button_sized(ui, label, Vec2::ZERO)
}

pub fn danger_outline_button_sized(ui: &mut Ui, label: &str, min_size: Vec2) -> egui::Response {
    let danger = theme::danger(ui);
    let fill = Color32::from_rgba_unmultiplied(
        danger.r(),
        danger.g(),
        danger.b(),
        if ui.visuals().dark_mode { 24 } else { 14 },
    );
    let stroke = Stroke::new(
        1.0,
        Color32::from_rgba_unmultiplied(danger.r(), danger.g(), danger.b(), 110),
    );
    let btn = Button::new(RichText::new(label).size(11.5).strong().color(danger))
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(6))
        .min_size(min_size);
    ui.add(btn)
}

/// Compact Bitwarden-style icon button for copying an SSH public key.
/// Paints a crisp vector copy icon (two overlapping sheets) or a checkmark when `copied` is true.
pub fn copy_icon_button(ui: &mut Ui, copied: bool, tooltip: &str) -> egui::Response {
    let size = Vec2::splat(28.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let active = resp.is_pointer_button_down_on();
        let accent = theme::accent(ui);
        let success = theme::success(ui);

        let fill = if copied {
            Color32::from_rgba_unmultiplied(success.r(), success.g(), success.b(), 24)
        } else if active {
            ui.visuals().widgets.active.bg_fill
        } else if hovered {
            ui.visuals().widgets.hovered.bg_fill
        } else if ui.visuals().dark_mode {
            Color32::from_rgb(34, 40, 52)
        } else {
            Color32::WHITE
        };

        let border = if copied {
            Stroke::new(1.0, success)
        } else if hovered || active {
            Stroke::new(1.0, accent)
        } else {
            theme::control_border(ui)
        };

        let icon_color = if copied {
            success
        } else if hovered {
            accent
        } else {
            theme::muted_text(ui)
        };

        ui.painter()
            .rect(rect, CornerRadius::same(6), fill, border, egui::StrokeKind::Inside);

        let c = rect.center();
        let icon_stroke = Stroke::new(1.4, icon_color);
        if copied {
            let p1 = Pos2::new(c.x - 4.5, c.y + 0.2);
            let p2 = Pos2::new(c.x - 1.2, c.y + 3.6);
            let p3 = Pos2::new(c.x + 4.8, c.y - 3.4);
            ui.painter().line_segment([p1, p2], Stroke::new(1.7, icon_color));
            ui.painter().line_segment([p2, p3], Stroke::new(1.7, icon_color));
        } else {
            // Back sheet
            let back = Rect::from_min_size(Pos2::new(c.x - 5.2, c.y - 5.5), Vec2::new(7.6, 8.6));
            ui.painter()
                .rect_stroke(back, CornerRadius::same(2), icon_stroke, egui::StrokeKind::Inside);
            // Front sheet
            let front = Rect::from_min_size(Pos2::new(c.x - 2.0, c.y - 2.3), Vec2::new(7.6, 8.6));
            ui.painter().rect_filled(front, CornerRadius::same(2), fill);
            ui.painter()
                .rect_stroke(front, CornerRadius::same(2), icon_stroke, egui::StrokeKind::Inside);
        }
    }
    resp.on_hover_text(tooltip)
}

/// Official Bitwarden Web Vault style underlined primary navigation tab.
pub fn nav_tab(ui: &mut Ui, selected: bool, label: &str) -> egui::Response {
    let font_id = FontId::proportional(13.0);
    let accent = theme::accent(ui);
    let text_color = if selected {
        accent
    } else {
        theme::muted_text(ui)
    };
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_id, text_color);
    let pad = Vec2::new(10.0, 6.0);
    let size = Vec2::new(galley.size().x + pad.x * 2.0, galley.size().y + pad.y * 2.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if ui.is_rect_visible(rect) {
        if resp.hovered() && !selected {
            ui.painter()
                .rect_filled(rect, CornerRadius::same(6), ui.visuals().widgets.hovered.weak_bg_fill);
        }
        let draw_color = if selected {
            accent
        } else if resp.hovered() {
            ui.visuals().strong_text_color()
        } else {
            text_color
        };
        let galley = ui.painter().layout_no_wrap(
            label.to_string(),
            FontId::proportional(13.0),
            draw_color,
        );
        ui.painter().galley(
            Pos2::new(
                rect.center().x - galley.size().x * 0.5,
                rect.center().y - galley.size().y * 0.5 - 1.0,
            ),
            galley,
            draw_color,
        );
        if selected {
            let line_y = rect.bottom() - 1.5;
            ui.painter().line_segment(
                [Pos2::new(rect.left() + 4.0, line_y), Pos2::new(rect.right() - 4.0, line_y)],
                Stroke::new(2.5, accent),
            );
        }
    }
    resp
}

pub fn setting_row(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    right_control: impl FnOnce(&mut Ui),
) {
    layout::flex_split(
        ui,
        ("setting_row", title),
        150.0,
        |ui| {
            ui.add(egui::Label::new(RichText::new(title).size(13.0).strong()).wrap());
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
        },
        right_control,
    );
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
                if ui.visuals().dark_mode { 42 } else { 24 },
            ),
            active_color,
            Stroke::new(1.25, active_color),
        )
    } else {
        (
            if ui.visuals().dark_mode {
                Color32::from_rgb(31, 36, 46)
            } else {
                Color32::WHITE
            },
            theme::muted_text(ui),
            theme::control_border(ui),
        )
    };

    ui.add(
        Button::new(RichText::new(label).size(12.0).strong().color(text_color))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(6))
            .min_size(Vec2::new(min_width, 28.0)),
    )
}

/// Single-allocation Bitwarden pill badge.
/// Allocates exact size upfront so `egui::Ui::horizontal_wrapped` wraps cleanly
/// onto the next line instead of overflowing or splitting vertically.
pub fn pill_badge(ui: &mut Ui, label: &str, color: Color32) {
    let font_id = FontId::proportional(11.5);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_id, color);
    let pad = Vec2::new(8.0, 2.5);
    let size = Vec2::new(galley.size().x + pad.x * 2.0, galley.size().y + pad.y * 2.0);
    let (rect, _resp) = ui.allocate_exact_size(size, Sense::hover());
    if ui.is_rect_visible(rect) {
        let fill = Color32::from_rgba_unmultiplied(
            color.r(),
            color.g(),
            color.b(),
            if ui.visuals().dark_mode { 34 } else { 24 },
        );
        let stroke = Stroke::new(
            1.0,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 72),
        );
        ui.painter().rect(
            rect,
            CornerRadius::same(12),
            fill,
            stroke,
            egui::StrokeKind::Inside,
        );
        ui.painter()
            .text(rect.center(), Align2::CENTER_CENTER, label, FontId::proportional(11.5), color);
    }
}

pub fn truncate_display(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars || max_chars <= 3 {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_chars - 3).collect();
        format!("{prefix}...")
    }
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

        assert_eq!(truncate_display("short", 10), "short");
        assert_eq!(truncate_display("abcdefghijkl", 8), "abcde...");
    }
}
