use egui::{Color32, CornerRadius, Margin, Stroke, Style, Visuals};

use bw_ssh_agent_shared::models::ThemePreference;

pub const BW_BLUE: Color32 = Color32::from_rgb(23, 93, 220);
pub const BW_BLUE_HOVER: Color32 = Color32::from_rgb(18, 77, 185);
pub const BW_BLUE_DARK_MODE: Color32 = Color32::from_rgb(76, 139, 245);
pub const COLOR_SUCCESS: Color32 = Color32::from_rgb(14, 138, 68);
pub const COLOR_SUCCESS_DARK: Color32 = Color32::from_rgb(74, 222, 128);
pub const COLOR_DANGER: Color32 = Color32::from_rgb(207, 34, 46);
pub const COLOR_DANGER_DARK: Color32 = Color32::from_rgb(248, 113, 113);
pub const COLOR_WARNING: Color32 = Color32::from_rgb(194, 108, 7);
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
    dark.window_fill = Color32::from_rgb(27, 31, 39);
    dark.extreme_bg_color = Color32::from_rgb(21, 25, 33);
    dark.faint_bg_color = Color32::from_rgb(34, 40, 50);
    dark.selection.bg_fill = Color32::from_rgba_unmultiplied(76, 139, 245, 65);
    dark.selection.stroke = Stroke::new(1.5, BW_BLUE_DARK_MODE);
    dark.widgets.noninteractive.bg_fill = Color32::from_rgb(31, 36, 46);
    dark.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(51, 59, 75));
    dark.widgets.noninteractive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(236, 241, 248));
    dark.widgets.inactive.bg_fill = Color32::from_rgb(31, 36, 46);
    dark.widgets.inactive.weak_bg_fill = Color32::from_rgb(28, 33, 42);
    dark.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(58, 68, 87));
    dark.widgets.inactive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(226, 232, 240));
    dark.widgets.inactive.corner_radius = CornerRadius::same(6);
    dark.widgets.hovered.bg_fill = Color32::from_rgb(41, 48, 61);
    dark.widgets.hovered.weak_bg_fill = Color32::from_rgb(37, 44, 56);
    dark.widgets.hovered.bg_stroke = Stroke::new(1.0, BW_BLUE_DARK_MODE);
    dark.widgets.hovered.fg_stroke = Stroke::new(1.5, Color32::WHITE);
    dark.widgets.hovered.corner_radius = CornerRadius::same(6);
    dark.widgets.active.bg_fill = Color32::from_rgb(49, 59, 76);
    dark.widgets.active.bg_stroke = Stroke::new(1.5, BW_BLUE_DARK_MODE);
    dark.widgets.active.fg_stroke = Stroke::new(1.5, Color32::WHITE);
    dark.widgets.active.corner_radius = CornerRadius::same(6);
    dark.window_corner_radius = CornerRadius::same(10);

    let mut light = Visuals::light();
    light.panel_fill = Color32::from_rgb(243, 246, 249);
    light.window_fill = Color32::from_rgb(255, 255, 255);
    light.extreme_bg_color = Color32::from_rgb(255, 255, 255);
    light.faint_bg_color = Color32::from_rgb(248, 250, 252);
    light.selection.bg_fill = Color32::from_rgba_unmultiplied(23, 93, 220, 40);
    light.selection.stroke = Stroke::new(1.5, BW_BLUE);
    light.widgets.noninteractive.bg_fill = Color32::from_rgb(255, 255, 255);
    light.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(216, 226, 235));
    light.widgets.noninteractive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(29, 50, 72));
    light.widgets.inactive.bg_fill = Color32::from_rgb(255, 255, 255);
    light.widgets.inactive.weak_bg_fill = Color32::from_rgb(248, 250, 252);
    light.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(203, 213, 225));
    light.widgets.inactive.fg_stroke = Stroke::new(1.0, Color32::from_rgb(29, 50, 72));
    light.widgets.inactive.corner_radius = CornerRadius::same(6);
    light.widgets.hovered.bg_fill = Color32::from_rgb(241, 245, 249);
    light.widgets.hovered.weak_bg_fill = Color32::from_rgb(236, 242, 250);
    light.widgets.hovered.bg_stroke = Stroke::new(1.0, BW_BLUE);
    light.widgets.hovered.fg_stroke = Stroke::new(1.5, Color32::from_rgb(29, 50, 72));
    light.widgets.hovered.corner_radius = CornerRadius::same(6);
    light.widgets.active.bg_fill = Color32::from_rgb(224, 234, 252);
    light.widgets.active.bg_stroke = Stroke::new(1.5, BW_BLUE);
    // Note: egui reads `widgets.active.fg_stroke.color` for `strong_text_color()`.
    light.widgets.active.fg_stroke = Stroke::new(1.5, Color32::from_rgb(20, 36, 54));
    light.widgets.active.corner_radius = CornerRadius::same(6);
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
    dark_style.spacing.button_padding = egui::vec2(10.0, 5.0);
    dark_style.spacing.window_margin = Margin::same(14);
    dark_style.spacing.scroll = scroll;

    let mut light_style = Style {
        visuals: light,
        ..Style::default()
    };
    light_style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    light_style.spacing.button_padding = egui::vec2(10.0, 5.0);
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
        Color32::from_rgb(31, 36, 46)
    } else {
        Color32::from_rgb(255, 255, 255)
    }
}

pub fn card_stroke(ui: &egui::Ui) -> Stroke {
    if ui.visuals().dark_mode {
        Stroke::new(1.0, Color32::from_rgb(51, 59, 75))
    } else {
        Stroke::new(1.0, Color32::from_rgb(216, 226, 235))
    }
}

pub fn inset_fill(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(36, 42, 54)
    } else {
        Color32::from_rgb(248, 250, 252)
    }
}

pub fn control_border(ui: &egui::Ui) -> Stroke {
    if ui.visuals().dark_mode {
        Stroke::new(1.0, Color32::from_rgb(66, 77, 98))
    } else {
        Stroke::new(1.0, Color32::from_rgb(203, 213, 225))
    }
}

pub fn muted_text(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(148, 163, 184)
    } else {
        Color32::from_rgb(90, 109, 130)
    }
}
