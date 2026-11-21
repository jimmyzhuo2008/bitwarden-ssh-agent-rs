use chrono::Utc;
use egui::{Align, Button, Color32, ComboBox, Layout, RichText, TextEdit, Ui, Vec2};

use crate::core::models::{HostKeyRule, SshKeyInfo};
use crate::core::routing::{PeerTargetContext, RouteResolutionKind, select_keys_for_target};
use crate::i18n::Text;
use crate::ui::{
    danger_remove_button, empty_state_box, inset_box, pill_badge, section_card, segment_button,
    setting_row, short_fingerprint, theme,
};

use super::MainWindowApp;

fn render_key_combo(
    ui: &mut Ui,
    id_salt: impl egui::AsIdSalt,
    width: f32,
    selected_fp: &mut String,
    keys: &[SshKeyInfo],
    fallback_label: String,
) {
    let selected_label = keys
        .iter()
        .find(|k| k.fingerprint == *selected_fp)
        .map(|k| format!("{}  ({})", k.name, short_fingerprint(&k.fingerprint)))
        .unwrap_or(fallback_label);

    ComboBox::from_id_salt(id_salt)
        .width(width)
        .selected_text(selected_label)
        .show_ui(ui, |ui| {
            for key in keys {
                let label = format!(
                    "{}  [{}]  {}",
                    key.name,
                    key.key_type,
                    short_fingerprint(&key.fingerprint)
                );
                ui.selectable_value(selected_fp, key.fingerprint.clone(), label);
            }
        });
}

impl MainWindowApp {
    pub(super) fn render_routing_section(&mut self, ui: &mut Ui, ctx: &egui::Context, text: Text) {
        let mut cfg = self.snapshot.config.clone();
        let mut cfg_changed = false;

        if !self.snapshot.keys.is_empty()
            && !self
                .snapshot
                .keys
                .iter()
                .any(|k| k.fingerprint == self.new_route_key_fp)
        {
            self.new_route_key_fp = self.snapshot.keys[0].fingerprint.clone();
        }

        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(text.t("目标 IP / 主机密钥路由", "Target IP / Host Key Routing"))
                        .size(14.5)
                        .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if cfg.host_routing_enabled {
                        pill_badge(ui, text.t("已启用", "Enabled"), theme::success(ui));
                    } else {
                        pill_badge(ui, text.t("已禁用", "Disabled"), theme::muted_text(ui));
                    }
                });
            });
            ui.add_space(2.0);
            ui.label(
                RichText::new(text.t(
                    "当原生 ssh / scp / sftp 向 Agent 请求公钥列表时，自动探测该进程的活跃 TCP 目标 IP/端口 与命令行主机名，仅返回匹配的密钥，无需在 ~/.ssh/config 中手动指定公钥即可避免多台 VPS 轮询。",
                    "Automatically detects the active TCP target IP/port and CLI hostname of ssh / scp / sftp processes and returns only the bound key(s), eliminating key polling across multiple VPSes without editing ~/.ssh/config.",
                ))
                .size(11.5)
                .color(theme::muted_text(ui)),
            );

            ui.add_space(8.0);

            setting_row(
                ui,
                text.t("启用主机路由", "Enable Host Routing"),
                text.t(
                    "关闭后将始终向 SSH 客户端返回全部已同步密钥",
                    "When disabled, all synced keys are returned to SSH clients",
                ),
                |ui| {
                    if ui.checkbox(&mut cfg.host_routing_enabled, "").changed() {
                        cfg_changed = true;
                    }
                },
            );

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);

            setting_row(
                ui,
                text.t("未匹配主机的回退策略", "Unmatched Host Behavior"),
                text.t(
                    "连接未配置路由的新主机（如 GitHub）时的密钥返回方式（ssh-add -L 始终返回全部）",
                    "Which keys to offer for hosts not matching any rule (ssh-add -L always lists all)",
                ),
                |ui| {
                    if segment_button(
                        ui,
                        !cfg.route_exclude_bound_keys_on_fallback,
                        text.t("返回全部密钥", "All Keys"),
                        theme::accent(ui),
                        96.0,
                    )
                    .clicked()
                        && cfg.route_exclude_bound_keys_on_fallback
                    {
                        cfg.route_exclude_bound_keys_on_fallback = false;
                        cfg_changed = true;
                    }
                    if segment_button(
                        ui,
                        cfg.route_exclude_bound_keys_on_fallback,
                        text.t("排除已绑定密钥", "Unbound Only"),
                        theme::accent(ui),
                        104.0,
                    )
                    .clicked()
                        && !cfg.route_exclude_bound_keys_on_fallback
                    {
                        cfg.route_exclude_bound_keys_on_fallback = true;
                        cfg_changed = true;
                    }
                },
            );
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(text.t("添加主机绑定规则", "Add Host Key Binding"))
                        .size(14.5)
                        .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill_badge(
                        ui,
                        text.t("IP:端口 > IP > CIDR > 主机 > 通配符", "IP:Port > IP > CIDR > Host > *"),
                        theme::muted_text(ui),
                    );
                });
            });
            ui.label(
                RichText::new(text.t(
                    "支持 IPv4/IPv6、IP:端口、CIDR 网段（10.0.1.0/24）、域名/SSH 别名及通配符 *；多个目标可用逗号或空格分隔。",
                    "Supports IPv4/IPv6, IP:port, CIDR subnets (10.0.1.0/24), hostnames/aliases, and `*` wildcards; separate multiple targets with commas or spaces.",
                ))
                .size(11.5)
                .color(theme::muted_text(ui)),
            );

            ui.add_space(8.0);

            let host_resp = ui.add(
                TextEdit::singleline(&mut self.new_route_host)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .hint_text(text.t(
                        "例如: 45.76.12.34、45.76.12.34:2222、10.0.1.0/24、*.prod.example.com",
                        "e.g. 45.76.12.34, 45.76.12.34:2222, 10.0.1.0/24, *.prod.example.com",
                    )),
            );

            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(text.t("指定密钥", "SSH Key"))
                        .size(12.0)
                        .color(theme::muted_text(ui)),
                );
                if self.snapshot.keys.is_empty() {
                    ui.label(
                        RichText::new(text.t(
                            "暂无已同步密钥，请先同步 Bitwarden 保险库",
                            "No synced SSH keys yet; sync your Bitwarden vault first",
                        ))
                        .size(12.0)
                        .color(theme::warning(ui)),
                    );
                } else {
                    render_key_combo(
                        ui,
                        "route_key_selector",
                        ui.available_width().min(420.0),
                        &mut self.new_route_key_fp,
                        &self.snapshot.keys,
                        text.t("选择密钥", "Select key").to_string(),
                    );
                }
            });

            ui.add_space(6.0);

            let mut submit_route =
                host_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let row_w = ui.available_width();
            ui.allocate_ui_with_layout(
                Vec2::new(row_w, 30.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    let can_add = !self.new_route_host.trim().is_empty()
                        && self
                            .snapshot
                            .keys
                            .iter()
                            .any(|k| k.fingerprint == self.new_route_key_fp);
                    let add_btn = Button::new(
                        RichText::new(text.t("添加路由", "Add Route"))
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(theme::BW_BLUE)
                    .min_size(Vec2::new(112.0, 28.0));
                    if ui.add_enabled(can_add, add_btn).clicked() {
                        submit_route = true;
                    }

                    let note_resp = ui.add(
                        TextEdit::singleline(&mut self.new_route_note)
                            .desired_width(ui.available_width())
                            .hint_text(text.t(
                                "备注说明（可选，例如：东京 VPS）",
                                "Note (optional, e.g. Tokyo VPS)",
                            )),
                    );
                    if note_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_route = true;
                    }
                },
            );

            if submit_route
                && !self.new_route_host.trim().is_empty()
                && let Some(selected_key) = self
                    .snapshot
                    .keys
                    .iter()
                    .find(|k| k.fingerprint == self.new_route_key_fp)
            {
                let rule = HostKeyRule {
                    id: format!("route-{}", Utc::now().timestamp_millis()),
                    host_pattern: self.new_route_host.trim().to_string(),
                    key_fingerprint: selected_key.fingerprint.clone(),
                    key_name: selected_key.name.clone(),
                    note: self.new_route_note.trim().to_string(),
                    enabled: true,
                    created_at: Utc::now(),
                };
                cfg.host_routes.push(rule);
                self.new_route_host.clear();
                self.new_route_note.clear();
                cfg_changed = true;
            }
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        text.t("已配置的主机路由", "Configured Host Routes"),
                        cfg.host_routes.len()
                    ))
                    .size(14.5)
                    .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill_badge(ui, "ROUTE", theme::accent(ui));
                });
            });
            ui.add_space(6.0);

            if cfg.host_routes.is_empty() {
                empty_state_box(
                    ui,
                    text.t(
                        "暂无主机路由规则。在上方为 VPS IP 或网段绑定对应密钥，即可免 ssh config 避免轮询。",
                        "No host routes yet. Bind a VPS IP or subnet to an SSH key above to stop key polling.",
                    ),
                );
            } else {
                let keys = self.snapshot.keys.clone();
                let mut remove_idx: Option<usize> = None;
                for (idx, rule) in cfg.host_routes.iter_mut().enumerate() {
                    if idx > 0 {
                        ui.add_space(6.0);
                    }
                    let is_editing = self.editing_route_id.as_deref() == Some(rule.id.as_str());

                    inset_box(ui, |ui| {
                        if is_editing {
                            ui.horizontal(|ui| {
                                if ui.checkbox(&mut rule.enabled, "").changed() {
                                    cfg_changed = true;
                                }
                                ui.label(
                                    RichText::new(text.t("编辑路由规则", "Edit Host Route"))
                                        .size(12.5)
                                        .strong()
                                        .color(theme::accent(ui)),
                                );
                            });
                            ui.add_space(6.0);

                            let host_resp = ui.add(
                                TextEdit::singleline(&mut self.edit_route_host)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY)
                                    .hint_text(text.t(
                                        "例如: 45.76.12.34、45.76.12.34:2222、10.0.1.0/24、*.prod.example.com",
                                        "e.g. 45.76.12.34, 45.76.12.34:2222, 10.0.1.0/24, *.prod.example.com",
                                    )),
                            );

                            ui.add_space(6.0);

                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(text.t("指定密钥", "SSH Key"))
                                        .size(12.0)
                                        .color(theme::muted_text(ui)),
                                );
                                render_key_combo(
                                    ui,
                                    ("edit_route_key_selector", &rule.id),
                                    ui.available_width().min(390.0),
                                    &mut self.edit_route_key_fp,
                                    &keys,
                                    format!(
                                        "{} ({})",
                                        rule.key_name,
                                        text.t("密钥缺失", "Key Missing")
                                    ),
                                );
                            });

                            ui.add_space(6.0);

                            let can_save = !self.edit_route_host.trim().is_empty()
                                && !self.edit_route_key_fp.trim().is_empty();
                            let mut save_edit = host_resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                && can_save;
                            let mut cancel_edit = ui.input(|i| i.key_pressed(egui::Key::Escape));

                            let row_w = ui.available_width();
                            ui.allocate_ui_with_layout(
                                Vec2::new(row_w, 30.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    let save_btn = Button::new(
                                        RichText::new(text.t("保存", "Save"))
                                            .size(12.0)
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(theme::BW_BLUE)
                                    .min_size(Vec2::new(72.0, 26.0));
                                    if ui.add_enabled(can_save, save_btn).clicked() {
                                        save_edit = true;
                                    }

                                    let cancel_btn =
                                        Button::new(RichText::new(text.t("取消", "Cancel")).size(12.0))
                                            .min_size(Vec2::new(64.0, 26.0));
                                    if ui.add(cancel_btn).clicked() {
                                        cancel_edit = true;
                                    }

                                    let note_resp = ui.add(
                                        TextEdit::singleline(&mut self.edit_route_note)
                                            .desired_width(ui.available_width())
                                            .hint_text(text.t(
                                                "备注说明（可选，例如：东京 VPS）",
                                                "Note (optional, e.g. Tokyo VPS)",
                                            )),
                                    );
                                    if note_resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                        && can_save
                                    {
                                        save_edit = true;
                                    }
                                },
                            );

                            if cancel_edit {
                                self.editing_route_id = None;
                            } else if save_edit && can_save {
                                rule.host_pattern = self.edit_route_host.trim().to_string();
                                rule.key_fingerprint = self.edit_route_key_fp.clone();
                                if let Some(k) =
                                    keys.iter().find(|k| k.fingerprint == self.edit_route_key_fp)
                                {
                                    rule.key_name = k.name.clone();
                                }
                                rule.note = self.edit_route_note.trim().to_string();
                                self.editing_route_id = None;
                                cfg_changed = true;
                            }
                        } else {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            let row_w = ui.available_width();
                            let live_key =
                                keys.iter().find(|k| k.fingerprint == rule.key_fingerprint);
                            let pat_color = if rule.enabled {
                                ui.visuals().strong_text_color()
                            } else {
                                theme::muted_text(ui)
                            };

                            ui.horizontal(|ui| {
                                if ui.checkbox(&mut rule.enabled, "").changed() {
                                    cfg_changed = true;
                                }

                                ui.vertical(|ui| {
                                    ui.set_max_width((row_w - 150.0).max(140.0));
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&rule.host_pattern)
                                                .monospace()
                                                .strong()
                                                .size(12.5)
                                                .color(pat_color),
                                        )
                                        .wrap(),
                                    );
                                });

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if danger_remove_button(ui, text.t("删除", "Remove")).clicked() {
                                        remove_idx = Some(idx);
                                    }
                                    if ui.small_button(text.t("编辑", "Edit")).clicked() {
                                        self.editing_route_id = Some(rule.id.clone());
                                        self.edit_route_host = rule.host_pattern.clone();
                                        self.edit_route_key_fp = rule.key_fingerprint.clone();
                                        self.edit_route_note = rule.note.clone();
                                    }
                                });
                            });

                            ui.horizontal(|ui| {
                                ui.add_space(22.0);
                                ui.vertical(|ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new("->")
                                                .size(12.0)
                                                .color(theme::muted_text(ui)),
                                        );
                                        if let Some(k) = live_key {
                                            pill_badge(ui, &k.name, theme::success(ui));
                                            ui.label(
                                                RichText::new(short_fingerprint(&k.fingerprint))
                                                    .monospace()
                                                    .size(11.0)
                                                    .color(theme::muted_text(ui)),
                                            )
                                            .on_hover_text(&k.fingerprint);
                                        } else {
                                            pill_badge(
                                                ui,
                                                &format!(
                                                    "{} ({})",
                                                    rule.key_name,
                                                    text.t("密钥缺失", "Key Missing")
                                                ),
                                                theme::danger(ui),
                                            );
                                        }
                                    });
                                    let note = rule.note.trim();
                                    if !note.is_empty() {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(note)
                                                    .size(11.5)
                                                    .color(theme::muted_text(ui)),
                                            )
                                            .wrap(),
                                        );
                                    }
                                });
                            });
                        }
                    });
                }
                if let Some(idx) = remove_idx {
                    let removed = cfg.host_routes.remove(idx);
                    if self.editing_route_id.as_deref() == Some(removed.id.as_str()) {
                        self.editing_route_id = None;
                    }
                    cfg_changed = true;
                }
            }
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            ui.label(
                RichText::new(text.t("路由匹配测试", "Test Route Matching"))
                    .size(14.0)
                    .strong(),
            );
            ui.add_space(4.0);
            ui.add(
                TextEdit::singleline(&mut self.route_test_query)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .hint_text(text.t(
                        "输入目标 IP / IP:端口 / 主机名实时预览将返回的密钥（如 45.76.12.34:2222）",
                        "Enter an IP, IP:port, or hostname to preview returned keys (e.g. 45.76.12.34:2222)",
                    )),
            );

            if !self.route_test_query.trim().is_empty() {
                ui.add_space(6.0);
                let query_ctx = PeerTargetContext::from_manual_query(&self.route_test_query);
                let res = select_keys_for_target(
                    &cfg,
                    &self.snapshot.keys,
                    |k| k.fingerprint.as_str(),
                    &query_ctx,
                );
                let (status_label, status_color) = match res.kind {
                    RouteResolutionKind::Matched => (
                        text.t("命中路由规则", "Route Matched"),
                        theme::success(ui),
                    ),
                    RouteResolutionKind::FallbackAll => (
                        text.t("未命中 · 返回全部密钥", "Unmatched · All Keys"),
                        theme::muted_text(ui),
                    ),
                    RouteResolutionKind::FallbackUnboundOnly => (
                        text.t("未命中 · 仅未绑定密钥", "Unmatched · Unbound Only"),
                        theme::warning(ui),
                    ),
                    RouteResolutionKind::DisabledAll => (
                        text.t("路由已禁用 · 返回全部", "Disabled · All Keys"),
                        theme::muted_text(ui),
                    ),
                    RouteResolutionKind::NoTargetAll => (
                        text.t("无目标 · 返回全部", "No Target · All Keys"),
                        theme::muted_text(ui),
                    ),
                };

                inset_box(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        pill_badge(ui, status_label, status_color);
                        if res.keys.is_empty() {
                            ui.label(
                                RichText::new(text.t(
                                    "将返回 0 把密钥（请检查绑定的密钥是否已同步或是否存在未绑定密钥）",
                                    "0 keys will be returned (check whether the bound key is synced)",
                                ))
                                .size(12.0)
                                .color(theme::danger(ui)),
                            );
                        } else {
                            let names = res
                                .keys
                                .iter()
                                .map(|k| k.name.as_str())
                                .collect::<Vec<_>>()
                                .join(" · ");
                            ui.label(
                                RichText::new(format!(
                                    "{} ({}): {names}",
                                    text.t("返回密钥", "Returned"),
                                    res.keys.len()
                                ))
                                .size(12.0),
                            );
                        }
                    });
                    if !res.matched_rules.is_empty() {
                        let pats = res
                            .matched_rules
                            .iter()
                            .map(|r| r.host_pattern.as_str())
                            .collect::<Vec<_>>()
                            .join(" , ");
                        ui.label(
                            RichText::new(format!(
                                "{}: {pats}",
                                text.t("命中规则", "Matched rules")
                            ))
                            .monospace()
                            .size(11.0)
                            .color(theme::muted_text(ui)),
                        );
                    }
                });
            }
        });

        if cfg_changed {
            self.send_quick_config(ctx, cfg);
        }
    }
}
