use egui::{Color32, CornerRadius, Margin, Stroke, Style, Visuals};

use crate::core::models::ThemePreference;

pub const BW_BLUE: Color32 = Color32::from_rgb(23, 93, 220);
pub const BW_BLUE_DARK_MODE: Color32 = Color32::from_rgb(76, 139, 245);
pub const COLOR_SUCCESS: Color32 = Color32::from_rgb(22, 163, 74);
pub const COLOR_SUCCESS_DARK: Color32 = Color32::from_rgb(74, 222, 128);
pub const COLOR_DANGER: Color32 = Color32::from_rgb(220, 38, 38);
pub const COLOR_DANGER_DARK: Color32 = Color32::from_rgb(248, 113, 113);
pub const COLOR_WARNING: Color32 = Color32::from_rgb(217, 119, 6);
pub const COLOR_WARNING_DARK: Color32 = Color32::from_rgb(251, 191, 36);

pub fn apply_theme_preference(ctx: &egui::Context, pref: ThemePreference) {
    let egui_pref = match pref {
        ThemePreference::System => egui::ThemePreference::System,
        ThemePreference::Light => egui::ThemePreference::Light,
        ThemePreference::Dark => egui::ThemePreference::Dark,
    };
    ctx.set_theme(egui_pref);
}

pub fn configure_base_style(ctx: &egui::Context) {
    let mut dark = Visuals::dark();
    dark.panel_fill = Color32::from_rgb(20, 23, 28);
    dark.window_fill = Color32::from_rgb(26, 30, 38);
    dark.extreme_bg_color = Color32::from_rgb(14, 17, 22);
    dark.faint_bg_color = Color32::from_rgb(30, 35, 44);
    dark.selection.bg_fill = Color32::from_rgba_unmultiplied(76, 139, 245, 70);
    dark.selection.stroke = Stroke::new(1.0, BW_BLUE_DARK_MODE);
    dark.widgets.inactive.bg_fill = Color32::from_rgb(35, 40, 50);
    dark.widgets.inactive.weak_bg_fill = Color32::from_rgb(32, 37, 46);
    dark.widgets.inactive.corner_radius = CornerRadius::same(6);
    dark.widgets.hovered.bg_fill = Color32::from_rgb(46, 53, 66);
    dark.widgets.hovered.corner_radius = CornerRadius::same(6);
    dark.widgets.active.bg_fill = Color32::from_rgb(56, 65, 82);
    dark.widgets.active.corner_radius = CornerRadius::same(6);
    dark.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(48, 55, 68));
    dark.window_corner_radius = CornerRadius::same(10);

    let mut light = Visuals::light();
    light.panel_fill = Color32::from_rgb(245, 247, 250);
    light.window_fill = Color32::from_rgb(255, 255, 255);
    light.extreme_bg_color = Color32::from_rgb(236, 240, 246);
    light.faint_bg_color = Color32::from_rgb(240, 243, 248);
    light.selection.bg_fill = Color32::from_rgba_unmultiplied(23, 93, 220, 45);
    light.selection.stroke = Stroke::new(1.0, BW_BLUE);
    light.widgets.inactive.bg_fill = Color32::from_rgb(234, 238, 245);
    light.widgets.inactive.weak_bg_fill = Color32::from_rgb(238, 241, 247);
    light.widgets.inactive.corner_radius = CornerRadius::same(6);
    light.widgets.hovered.bg_fill = Color32::from_rgb(222, 229, 240);
    light.widgets.hovered.corner_radius = CornerRadius::same(6);
    light.widgets.active.bg_fill = Color32::from_rgb(210, 220, 236);
    light.widgets.active.corner_radius = CornerRadius::same(6);
    light.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(218, 224, 234));
    light.window_corner_radius = CornerRadius::same(10);

    let mut scroll = egui::style::ScrollStyle::floating();
    scroll.bar_outer_margin = 3.0;
    scroll.floating_width = 5.0;
    scroll.bar_width = 7.0;

    let mut dark_style = Style {
        visuals: dark,
        ..Style::default()
    };
    dark_style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    dark_style.spacing.button_padding = egui::vec2(10.0, 6.0);
    dark_style.spacing.window_margin = Margin::same(14);
    dark_style.spacing.scroll = scroll;

    let mut light_style = Style {
        visuals: light,
        ..Style::default()
    };
    light_style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    light_style.spacing.button_padding = egui::vec2(10.0, 6.0);
    light_style.spacing.window_margin = Margin::same(14);
    light_style.spacing.scroll = scroll;

    ctx.set_style_of(egui::Theme::Dark, dark_style);
    ctx.set_style_of(egui::Theme::Light, light_style);
}

pub fn accent(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        BW_BLUE_DARK_MODE
    } else {
        BW_BLUE
    }
}

pub fn success(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        COLOR_SUCCESS_DARK
    } else {
        COLOR_SUCCESS
    }
}

pub fn danger(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        COLOR_DANGER_DARK
    } else {
        COLOR_DANGER
    }
}

pub fn warning(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        COLOR_WARNING_DARK
    } else {
        COLOR_WARNING
    }
}

pub fn card_fill(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(28, 32, 40)
    } else {
        Color32::from_rgb(255, 255, 255)
    }
}

pub fn card_stroke(ui: &egui::Ui) -> Stroke {
    if ui.visuals().dark_mode {
        Stroke::new(1.0, Color32::from_rgb(48, 56, 70))
    } else {
        Stroke::new(1.0, Color32::from_rgb(220, 226, 236))
    }
}

pub fn muted_text(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(154, 165, 184)
    } else {
        Color32::from_rgb(100, 112, 130)
    }
}
