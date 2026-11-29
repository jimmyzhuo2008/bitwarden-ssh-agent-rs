use egui::{Align, Layout, Pos2, Rect, TextWrapMode, Ui, UiBuilder};

fn child_ui(ui: &mut Ui, max_rect: Rect, layout: Layout) -> Ui {
    ui.new_child(UiBuilder::new().max_rect(max_rect).layout(layout))
}

/// Flexible two-column row that stays side-by-side when space permits and
/// stacks cleanly when the container becomes narrow.
///
/// Uses a persistent per-frame `(width, height)` measurement cached in `egui`
/// temp memory (with `request_discard` on initial/changed pass) so `add_left`
/// gets the exact remaining width and `add_right` renders in natural
/// left-to-right order without overlapping or pushing the parent container wider.
pub fn flex_split<L, R>(
    ui: &mut Ui,
    id_salt: impl egui::AsIdSalt,
    min_left_width: f32,
    add_left: impl FnOnce(&mut Ui) -> L,
    add_right: impl FnOnce(&mut Ui) -> R,
) -> (L, R) {
    let total_w = ui.available_width().max(1.0);
    let gap_x = ui.spacing().item_spacing.x;
    let gap_y = (ui.spacing().item_spacing.y * 0.75).max(4.0);
    let mem_id = ui.make_persistent_id(id_salt).with("flex_split_right_size");
    let cached_right: Option<(f32, f32)> = ui.data(|d| d.get_temp(mem_id));

    let avail_rect = ui.available_rect_before_wrap();

    let Some((rw, rh)) = cached_right else {
        let mut measure_ui = child_ui(
            ui,
            avail_rect,
            Layout::left_to_right(Align::TOP).with_main_wrap(false),
        );
        let right_ret = add_right(&mut measure_ui);
        let measured = measure_ui.min_rect().size();

        let can_fit_side = total_w >= measured.x + min_left_width + gap_x;
        let left_rect = if !can_fit_side {
            Rect::from_min_max(
                Pos2::new(avail_rect.min.x, measure_ui.min_rect().max.y + gap_y),
                avail_rect.max,
            )
        } else {
            let left_max_x = (avail_rect.max.x - measured.x - gap_x).max(avail_rect.min.x + 1.0);
            Rect::from_min_max(avail_rect.min, Pos2::new(left_max_x, avail_rect.max.y))
        };
        let mut left_ui = child_ui(ui, left_rect, Layout::top_down(Align::Min));
        let left_ret = add_left(&mut left_ui);
        ui.advance_cursor_after_rect(measure_ui.min_rect() | left_ui.min_rect());

        ui.data_mut(|d| d.insert_temp(mem_id, (measured.x, measured.y)));
        ui.ctx().request_discard("flex_split initial measure");
        return (left_ret, right_ret);
    };

    if total_w >= rw + min_left_width + gap_x {
        let right_x = (avail_rect.max.x - rw).max(avail_rect.min.x);
        let left_max_x = (right_x - gap_x).max(avail_rect.min.x + 1.0);

        let left_bounds = Rect::from_min_max(
            avail_rect.min,
            Pos2::new(left_max_x, avail_rect.max.y),
        );
        let mut left_ui = child_ui(ui, left_bounds, Layout::top_down(Align::Min));
        left_ui.set_max_width(left_bounds.width());
        let left_ret = add_left(&mut left_ui);
        let left_rect = left_ui.min_rect();

        let row_h = left_rect.height().max(rh).max(ui.spacing().interact_size.y);
        let right_y = if left_rect.height() > rh * 1.6 {
            avail_rect.min.y
        } else {
            avail_rect.min.y + ((row_h - rh) * 0.5).max(0.0)
        };
        let right_bounds = Rect::from_min_max(
            Pos2::new(right_x, right_y),
            Pos2::new(avail_rect.max.x, (right_y + rh).min(avail_rect.max.y)),
        );
        let mut right_ui = child_ui(ui, right_bounds, Layout::left_to_right(Align::Center));
        let right_ret = add_right(&mut right_ui);
        let right_rect = right_ui.min_rect();
        let actual_size = right_rect.size();

        ui.advance_cursor_after_rect(left_rect | right_rect);

        if (actual_size.x - rw).abs() > 0.75 || (actual_size.y - rh).abs() > 0.75 {
            ui.data_mut(|d| d.insert_temp(mem_id, (actual_size.x, actual_size.y)));
            ui.ctx().request_discard("flex_split size changed");
        }
        (left_ret, right_ret)
    } else {
        let mut left_ui = child_ui(ui, avail_rect, Layout::top_down(Align::Min));
        left_ui.set_max_width(avail_rect.width());
        let left_ret = add_left(&mut left_ui);
        let left_rect = left_ui.min_rect();

        let right_top = left_rect.max.y + gap_y;
        let right_bounds = Rect::from_min_max(
            Pos2::new(avail_rect.min.x, right_top),
            Pos2::new(avail_rect.max.x, avail_rect.max.y.max(right_top + rh.max(40.0))),
        );
        let mut right_ui = child_ui(
            ui,
            right_bounds,
            Layout::left_to_right(Align::TOP).with_main_wrap(true),
        );
        let right_ret = add_right(&mut right_ui);
        let right_rect = right_ui.min_rect();

        if right_rect.height() <= rh.max(ui.spacing().interact_size.y) * 1.35 {
            let actual_w = right_rect.width();
            if (actual_w - rw).abs() > 0.75 && actual_w < total_w - 4.0 {
                ui.data_mut(|d| d.insert_temp(mem_id, (actual_w, right_rect.height())));
                ui.ctx().request_discard("flex_split stacked single-line width changed");
            }
        }

        ui.advance_cursor_after_rect(left_rect | right_rect);
        (left_ret, right_ret)
    }
}

/// Flexible input + action button(s) row.
/// Keeps the text input on the left and buttons on the right when `input_w >= min_input_width`,
/// otherwise stacks the input full-width above the buttons.
pub fn flex_input_row<L, R>(
    ui: &mut Ui,
    id_salt: impl egui::AsIdSalt,
    min_input_width: f32,
    add_input: impl FnOnce(&mut Ui, f32) -> L,
    add_actions: impl FnOnce(&mut Ui) -> R,
) -> (L, R) {
    let total_w = ui.available_width().max(1.0);
    let gap_x = ui.spacing().item_spacing.x;
    let gap_y = (ui.spacing().item_spacing.y * 0.75).max(4.0);
    let mem_id = ui.make_persistent_id(id_salt).with("flex_input_actions_size");
    let cached_actions: Option<(f32, f32)> = ui.data(|d| d.get_temp(mem_id));
    let avail_rect = ui.available_rect_before_wrap();

    let Some((aw, ah)) = cached_actions else {
        let mut measure_ui = child_ui(
            ui,
            avail_rect,
            Layout::left_to_right(Align::TOP).with_main_wrap(false),
        );
        let actions_ret = add_actions(&mut measure_ui);
        let measured = measure_ui.min_rect().size();

        let input_w = (total_w - measured.x - gap_x).max(min_input_width).min(total_w);
        let below_rect = Rect::from_min_max(
            Pos2::new(avail_rect.min.x, measure_ui.min_rect().max.y + gap_y),
            avail_rect.max,
        );
        let mut input_ui = child_ui(ui, below_rect, Layout::top_down(Align::Min));
        let input_ret = add_input(&mut input_ui, input_w);
        ui.advance_cursor_after_rect(measure_ui.min_rect() | input_ui.min_rect());

        ui.data_mut(|d| d.insert_temp(mem_id, (measured.x, measured.y)));
        ui.ctx().request_discard("flex_input_row initial measure");
        return (input_ret, actions_ret);
    };

    if total_w >= aw + min_input_width + gap_x {
        let input_w = (total_w - aw - gap_x).max(1.0);
        let actions_x = avail_rect.min.x + input_w + gap_x;
        let row_h = ah.max(ui.spacing().interact_size.y);

        let input_bounds = Rect::from_min_max(
            avail_rect.min,
            Pos2::new(avail_rect.min.x + input_w, avail_rect.min.y + row_h),
        );
        let mut input_ui = child_ui(ui, input_bounds, Layout::left_to_right(Align::Center));
        let input_ret = add_input(&mut input_ui, input_w);
        let input_rect = input_ui.min_rect();

        let actions_bounds = Rect::from_min_max(
            Pos2::new(actions_x, avail_rect.min.y),
            Pos2::new(avail_rect.max.x, avail_rect.min.y + row_h.max(input_rect.height())),
        );
        let mut actions_ui = child_ui(ui, actions_bounds, Layout::left_to_right(Align::Center));
        let actions_ret = add_actions(&mut actions_ui);
        let actions_rect = actions_ui.min_rect();
        let actual_size = actions_rect.size();

        ui.advance_cursor_after_rect(input_rect | actions_rect);

        if (actual_size.x - aw).abs() > 0.75 || (actual_size.y - ah).abs() > 0.75 {
            ui.data_mut(|d| d.insert_temp(mem_id, (actual_size.x, actual_size.y)));
            ui.ctx().request_discard("flex_input_row size changed");
        }
        (input_ret, actions_ret)
    } else {
        let mut input_ui = child_ui(ui, avail_rect, Layout::top_down(Align::Min));
        let input_ret = add_input(&mut input_ui, total_w);
        let input_rect = input_ui.min_rect();

        let actions_top = input_rect.max.y + gap_y;
        let actions_start_x = if aw <= total_w {
            (avail_rect.max.x - aw).max(avail_rect.min.x)
        } else {
            avail_rect.min.x
        };
        let actions_bounds = Rect::from_min_max(
            Pos2::new(actions_start_x, actions_top),
            Pos2::new(avail_rect.max.x, avail_rect.max.y.max(actions_top + ah.max(40.0))),
        );
        let mut actions_ui = child_ui(
            ui,
            actions_bounds,
            Layout::left_to_right(Align::TOP).with_main_wrap(true),
        );
        let actions_ret = add_actions(&mut actions_ui);
        let actions_rect = actions_ui.min_rect();

        ui.advance_cursor_after_rect(input_rect | actions_rect);
        (input_ret, actions_ret)
    }
}

/// Flexible label + right-hand filling control (e.g. a full-width ComboBox)
/// that keeps both on one row when `control_w >= min_control_width`, or stacks
/// the label above a full-width control when narrow.
pub fn flex_labeled_control(
    ui: &mut Ui,
    id_salt: impl egui::AsIdSalt,
    min_control_width: f32,
    add_label: impl FnOnce(&mut Ui),
    add_control: impl FnOnce(&mut Ui, f32),
) {
    let total_w = ui.available_width().max(1.0);
    let gap_x = ui.spacing().item_spacing.x;
    let gap_y = 4.0;
    let mem_id = ui.make_persistent_id(id_salt).with("flex_labeled_size");
    let cached_label: Option<(f32, f32)> = ui.data(|d| d.get_temp(mem_id));
    let avail_rect = ui.available_rect_before_wrap();

    let Some((lw, lh)) = cached_label else {
        let mut label_ui = child_ui(ui, avail_rect, Layout::left_to_right(Align::TOP));
        label_ui.style_mut().wrap_mode = Some(TextWrapMode::Extend);
        add_label(&mut label_ui);
        let measured = label_ui.min_rect().size();

        let ctrl_w = (total_w - measured.x - gap_x).max(80.0);
        let below_rect = Rect::from_min_max(
            Pos2::new(avail_rect.min.x, label_ui.min_rect().max.y + gap_y),
            avail_rect.max,
        );
        let mut ctrl_ui = child_ui(ui, below_rect, Layout::top_down(Align::Min));
        add_control(&mut ctrl_ui, ctrl_w.min(total_w));
        ui.advance_cursor_after_rect(label_ui.min_rect() | ctrl_ui.min_rect());

        ui.data_mut(|d| d.insert_temp(mem_id, (measured.x, measured.y)));
        ui.ctx().request_discard("flex_labeled_control initial measure");
        return;
    };

    if total_w >= lw + min_control_width + gap_x {
        let row_h = lh.max(ui.spacing().interact_size.y);
        let label_bounds = Rect::from_min_max(
            avail_rect.min,
            Pos2::new(
                (avail_rect.min.x + lw + 2.0).min(avail_rect.max.x),
                avail_rect.min.y + row_h,
            ),
        );
        let mut label_ui = child_ui(ui, label_bounds, Layout::left_to_right(Align::Center));
        label_ui.style_mut().wrap_mode = Some(TextWrapMode::Extend);
        add_label(&mut label_ui);
        let label_rect = label_ui.min_rect();
        let actual_lw = label_rect.width();
        let actual_lh = label_rect.height();

        let ctrl_x = label_rect.max.x + gap_x;
        let actual_ctrl_w = (avail_rect.max.x - ctrl_x).max(1.0);
        let ctrl_bounds = Rect::from_min_max(
            Pos2::new(ctrl_x, avail_rect.min.y),
            Pos2::new(avail_rect.max.x, avail_rect.min.y + row_h.max(actual_lh)),
        );
        let mut ctrl_ui = child_ui(ui, ctrl_bounds, Layout::left_to_right(Align::Center));
        add_control(&mut ctrl_ui, actual_ctrl_w);
        let ctrl_rect = ctrl_ui.min_rect();

        ui.advance_cursor_after_rect(label_rect | ctrl_rect);

        if (actual_lw - lw).abs() > 0.75 || (actual_lh - lh).abs() > 0.75 {
            ui.data_mut(|d| d.insert_temp(mem_id, (actual_lw, actual_lh)));
            ui.ctx().request_discard("flex_labeled_control size changed");
        }
    } else {
        let mut label_ui = child_ui(ui, avail_rect, Layout::top_down(Align::Min));
        add_label(&mut label_ui);
        let label_rect = label_ui.min_rect();

        let ctrl_top = label_rect.max.y + gap_y;
        let ctrl_bounds = Rect::from_min_max(
            Pos2::new(avail_rect.min.x, ctrl_top),
            Pos2::new(
                avail_rect.max.x,
                avail_rect.max.y.max(ctrl_top + ui.spacing().interact_size.y + 8.0),
            ),
        );
        let mut ctrl_ui = child_ui(ui, ctrl_bounds, Layout::left_to_right(Align::TOP));
        add_control(&mut ctrl_ui, total_w);
        let ctrl_rect = ctrl_ui.min_rect();

        ui.advance_cursor_after_rect(label_rect | ctrl_rect);
    }
}

#[cfg(test)]
mod tests {
    use egui::{ComboBox, Context, RawInput, Rect, TextEdit, Vec2, pos2};

    use super::*;
    use crate::ui::pill_badge;

    fn run_frames(width: f32, mut f: impl FnMut(&mut Ui)) -> Rect {
        let ctx = Context::default();
        let mut last_used = Rect::NOTHING;
        for _ in 0..3 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), Vec2::new(width, 600.0))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    f(ui);
                    last_used = ui.min_rect();
                });
            });
            out.textures_delta.clear();
        }
        last_used
    }

    #[test]
    fn flex_split_respects_narrow_and_wide_bounds() {
        let mut right_top_narrow = 0.0;
        let mut left_bottom_narrow = 0.0;
        let used_narrow = run_frames(320.0, |ui| {
            flex_split(
                ui,
                "test_split",
                160.0,
                |ui| {
                    let r = ui.add(egui::Label::new("node-alpha user@example.com").wrap());
                    left_bottom_narrow = r.rect.bottom();
                },
                |ui| {
                    let b1 = ui.small_button("Bind Host");
                    let b2 = ui.small_button("Copy PubKey");
                    right_top_narrow = b1.rect.top().min(b2.rect.top());
                },
            );
        });
        assert!(used_narrow.width() <= 321.0, "narrow width overflowed: {}", used_narrow.width());
        assert!(
            right_top_narrow >= left_bottom_narrow,
            "narrow mode should stack right controls below left content"
        );

        let mut right_top_wide = 0.0;
        let mut left_top_wide = 0.0;
        let used_wide = run_frames(620.0, |ui| {
            flex_split(
                ui,
                "test_split_wide",
                160.0,
                |ui| {
                    let r = ui.add(egui::Label::new("node-alpha key").wrap());
                    left_top_wide = r.rect.top();
                },
                |ui| {
                    let b1 = ui.small_button("Bind Host");
                    right_top_wide = b1.rect.top();
                },
            );
        });
        assert!(used_wide.width() <= 621.0, "wide width overflowed: {}", used_wide.width());
        assert!(
            (right_top_wide - left_top_wide).abs() < 20.0,
            "wide mode should align left and right side-by-side"
        );
    }

    #[test]
    fn flex_input_row_and_labeled_combo_never_overflow_narrow_width() {
        let mut draft = String::new();
        let mut selected = "k1".to_string();
        let used = run_frames(340.0, |ui| {
            flex_labeled_control(
                ui,
                "test_combo_row",
                180.0,
                |ui| {
                    ui.label("SSH Key");
                },
                |ui, ctrl_w| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(ctrl_w, ui.spacing().interact_size.y),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.set_max_width(ctrl_w);
                            ComboBox::from_id_salt("test_combo")
                                .width(ctrl_w)
                                .truncate()
                                .selected_text(
                                    "server-west extremely_long_email_address_here@example.com (SHA256:TestKeyAlpha00...Sample)",
                                )
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut selected, "k1".to_string(), "k1");
                                });
                        },
                    );
                },
            );

            flex_input_row(
                ui,
                "test_input_row",
                160.0,
                |ui, input_w| {
                    ui.add(TextEdit::singleline(&mut draft).desired_width(input_w));
                },
                |ui| {
                    let _ = ui.button("Add Route");
                },
            );

            ui.horizontal_wrapped(|ui| {
                ui.label("node-alpha long key name here");
                pill_badge(ui, "ssh-ed25519", egui::Color32::BLUE);
                pill_badge(ui, "1 条路由", egui::Color32::BLUE);
                pill_badge(ui, "白名单", egui::Color32::GREEN);
            });
        });

        assert!(used.width() <= 341.0, "narrow container overflowed: {}", used.width());
    }

    #[test]
    fn overview_key_cards_never_overflow_or_inflate_siblings_at_narrow_widths() {
        use bw_ssh_agent_shared::config::AppConfig;
        use bw_ssh_agent_shared::models::{
            AccessRule, HostKeyRule, LanguagePreference, RuleTarget, SshKeyInfo,
        };
        use chrono::Utc;

        use crate::i18n::Text;
        use crate::ui::main_window::overview::render_ssh_key_row;
        use crate::ui::section_card;

        let now = Utc::now();
        let keys = [
            SshKeyInfo {
                id: "k1".into(),
                name: "node-1 alice@example.com".into(),
                key_type: "ssh-ed25519".into(),
                fingerprint: "SHA256:TestAlpha00000000000000000000000001".into(),
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA1".into(),
                updated_at: now,
            },
            SshKeyInfo {
                id: "k2".into(),
                name: "node-2 bob@example.org".into(),
                key_type: "ssh-ed25519".into(),
                fingerprint: "SHA256:TestBravo00000000000000000000000002".into(),
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA2".into(),
                updated_at: now,
            },
            SshKeyInfo {
                id: "k3".into(),
                name: "node-3 carol@example.net".into(),
                key_type: "ssh-ed25519".into(),
                fingerprint: "SHA256:TestCharlie00000000000000000000003".into(),
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA3".into(),
                updated_at: now,
            },
            SshKeyInfo {
                id: "k4".into(),
                name: "node-4 dave@example.com".into(),
                key_type: "ssh-ed25519".into(),
                fingerprint: "SHA256:TestDelta00000000000000000000000004".into(),
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA4".into(),
                updated_at: now,
            },
        ];

        let cfg = AppConfig {
            host_routes: vec![HostKeyRule {
                id: "r1".into(),
                host_pattern: "1.2.3.4".into(),
                key_fingerprint: keys[1].fingerprint.clone(),
                key_name: keys[1].name.clone(),
                note: String::new(),
                enabled: true,
                created_at: now,
            }],
            whitelist: vec![AccessRule {
                id: "w1".into(),
                target: RuleTarget::KeyFingerprint,
                pattern: keys[1].fingerprint.clone(),
                note: String::new(),
                enabled: true,
                created_at: now,
            }],
            ..Default::default()
        };
        let text = Text::new(LanguagePreference::ZhCn);

        for width in [340.0, 380.0, 420.0, 620.0] {
            let mut card_widths = Vec::new();
            let used = run_frames(width, |ui| {
                card_widths.clear();
                egui::Frame::NONE
                    .inner_margin(egui::Margin {
                        left: 16,
                        right: 18,
                        top: 12,
                        bottom: 12,
                    })
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        section_card(ui, |ui| {
                            for (i, k) in keys.iter().enumerate() {
                                if i > 0 {
                                    ui.add_space(6.0);
                                }
                                let resp = ui.scope(|ui| {
                                    let _ = render_ssh_key_row(ui, text, &cfg, k, i == 0);
                                });
                                card_widths.push(resp.response.rect.width());
                            }
                        });
                    });
            });

            assert!(
                used.width() <= width + 1.0,
                "at width {width}, panel overflowed to {}",
                used.width()
            );
            let min_w = card_widths.iter().copied().fold(f32::INFINITY, f32::min);
            let max_w = card_widths.iter().copied().fold(0.0_f32, f32::max);
            assert!(
                (max_w - min_w).abs() <= 1.5,
                "at width {width}, sibling key cards had inconsistent widths: {card_widths:?}"
            );
        }
    }
}
