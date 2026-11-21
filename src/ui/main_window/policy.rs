use chrono::Utc;
use egui::{Align, Button, Color32, ComboBox, Layout, RichText, TextEdit, Ui, Vec2};

use crate::core::models::{AccessRule, ApprovalMode, RuleTarget};
use crate::i18n::Text;
use crate::ipc::protocol::IpcRequest;
use crate::ui::{
    danger_remove_button, empty_state_box, inset_box, pill_badge, section_card, segment_button,
    setting_row, short_fingerprint, theme,
};

use super::{MainWindowApp, PolicySubTab, RuleListKind};

impl MainWindowApp {
    pub(super) fn render_policy_tab(&mut self, ui: &mut Ui, ctx: &egui::Context, text: Text) {
        ui.horizontal(|ui| {
            let rules_selected = self.policy_sub_tab == PolicySubTab::Rules;
            if segment_button(
                ui,
                rules_selected,
                text.t("审批与黑白名单", "Approval & Access"),
                theme::accent(ui),
                140.0,
            )
            .clicked()
            {
                self.policy_sub_tab = PolicySubTab::Rules;
            }

            let route_count = self.snapshot.config.host_routes.len();
            let routing_label = if route_count > 0 {
                format!("{} ({route_count})", text.t("主机路由", "Host Routing"))
            } else {
                text.t("主机路由", "Host Routing").to_string()
            };
            if segment_button(
                ui,
                !rules_selected,
                &routing_label,
                theme::accent(ui),
                130.0,
            )
            .clicked()
            {
                self.policy_sub_tab = PolicySubTab::HostRouting;
            }
        });
        ui.add_space(10.0);

        match self.policy_sub_tab {
            PolicySubTab::Rules => self.render_policy_rules_section(ui, ctx, text),
            PolicySubTab::HostRouting => self.render_routing_section(ui, ctx, text),
        }
    }

    fn render_policy_rules_section(&mut self, ui: &mut Ui, ctx: &egui::Context, text: Text) {
        let mut cfg = self.snapshot.config.clone();
        let mut cfg_changed = false;

        section_card(ui, |ui| {
            ui.label(
                RichText::new(text.t("批准模式", "Approval Mode"))
                    .size(14.5)
                    .strong(),
            );
            ui.add_space(6.0);

            for mode in [
                ApprovalMode::AlwaysAsk,
                ApprovalMode::AskOncePerSession,
                ApprovalMode::AutoApprove,
                ApprovalMode::DenyAll,
            ] {
                let selected = cfg.approval_mode == mode;
                let row_fill = if selected {
                    let c = theme::accent(ui);
                    Color32::from_rgba_unmultiplied(
                        c.r(),
                        c.g(),
                        c.b(),
                        if ui.visuals().dark_mode { 28 } else { 18 },
                    )
                } else {
                    Color32::TRANSPARENT
                };
                let row_stroke = if selected {
                    egui::Stroke::new(1.0, theme::accent(ui))
                } else {
                    egui::Stroke::new(1.0, Color32::TRANSPARENT)
                };

                let resp = egui::Frame::NONE
                    .fill(row_fill)
                    .stroke(row_stroke)
                    .corner_radius(egui::CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let radio_clicked = ui
                                .radio(
                                    selected,
                                    RichText::new(text.approval_mode_label(mode))
                                        .size(13.0)
                                        .strong(),
                                )
                                .clicked();
                            if radio_clicked {
                                cfg.approval_mode = mode;
                                cfg_changed = true;
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.add_space(22.0);
                            ui.label(
                                RichText::new(text.approval_mode_desc(mode))
                                    .size(11.5)
                                    .color(theme::muted_text(ui)),
                            );
                        });
                    })
                    .response;
                if resp.interact(egui::Sense::click()).clicked() && !selected {
                    cfg.approval_mode = mode;
                    cfg_changed = true;
                }
            }

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(6.0);

            setting_row(
                ui,
                text.t("弹窗确认超时", "Approval Popup Timeout"),
                text.t("超时未操作时自动拒绝本次签名", "Automatically deny if not confirmed in time"),
                |ui| {
                    ComboBox::from_id_salt("timeout_combo")
                        .width(120.0)
                        .selected_text(format!(
                            "{} {}",
                            cfg.approval_timeout_secs,
                            text.t("秒", "sec")
                        ))
                        .show_ui(ui, |ui| {
                            for secs in [15u64, 30, 60, 120] {
                                if ui
                                    .selectable_value(
                                        &mut cfg.approval_timeout_secs,
                                        secs,
                                        format!("{secs} {}", text.t("秒", "sec")),
                                    )
                                    .changed()
                                {
                                    cfg_changed = true;
                                }
                            }
                        });
                },
            );

            ui.add_space(6.0);

            setting_row(
                ui,
                text.t("会话记住时长", "Session Approval TTL"),
                text.t(
                    "选择「本次会话记住」后的自动放行有效期",
                    "Duration for 'For Session' cached approvals",
                ),
                |ui| {
                    ComboBox::from_id_salt("ttl_combo")
                        .width(120.0)
                        .selected_text(format!(
                            "{} {}",
                            cfg.session_cache_ttl_secs / 60,
                            text.t("分钟", "min")
                        ))
                        .show_ui(ui, |ui| {
                            for mins in [5u64, 15, 30, 60, 240] {
                                if ui
                                    .selectable_value(
                                        &mut cfg.session_cache_ttl_secs,
                                        mins * 60,
                                        format!("{mins} {}", text.t("分钟", "min")),
                                    )
                                    .changed()
                                {
                                    cfg_changed = true;
                                }
                            }
                        });
                },
            );
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(text.t(
                        "添加白名单 / 黑名单规则",
                        "Add Whitelist / Blacklist Rule",
                    ))
                    .size(14.5)
                    .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill_badge(
                        ui,
                        text.t("黑名单 > 白名单 > 模式", "Blacklist > Whitelist > Mode"),
                        theme::muted_text(ui),
                    );
                });
            });
            ui.label(
                RichText::new(text.t(
                    "支持通配符 * 模糊匹配（大小写不敏感），例如 git.exe、*github.com 或密钥名称/指纹",
                    "Supports case-insensitive `*` wildcards, e.g. git.exe, *github.com, or key name/fingerprint",
                ))
                .size(11.5)
                .color(theme::muted_text(ui)),
            );

            ui.add_space(8.0);

            ui.horizontal(|ui| {
                let wl_selected = self.new_rule_list == RuleListKind::Whitelist;
                if segment_button(
                    ui,
                    wl_selected,
                    text.t("白名单 (自动放行)", "Whitelist (Allow)"),
                    theme::success(ui),
                    126.0,
                )
                .clicked()
                {
                    self.new_rule_list = RuleListKind::Whitelist;
                }
                if segment_button(
                    ui,
                    !wl_selected,
                    text.t("黑名单 (始终拦截)", "Blacklist (Deny)"),
                    theme::danger(ui),
                    126.0,
                )
                .clicked()
                {
                    self.new_rule_list = RuleListKind::Blacklist;
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ComboBox::from_id_salt("rule_target_combo")
                        .width(150.0)
                        .selected_text(text.rule_target_label(self.new_rule_target))
                        .show_ui(ui, |ui| {
                            for t in [
                                RuleTarget::KeyFingerprint,
                                RuleTarget::ProcessName,
                                RuleTarget::HostPattern,
                            ] {
                                ui.selectable_value(
                                    &mut self.new_rule_target,
                                    t,
                                    text.rule_target_label(t),
                                );
                            }
                        });
                    ui.label(
                        RichText::new(text.t("匹配维度", "Match by"))
                            .size(12.0)
                            .color(theme::muted_text(ui)),
                    );
                });
            });

            ui.add_space(8.0);

            let pattern_hint = match self.new_rule_target {
                RuleTarget::KeyFingerprint => text.t(
                    "输入密钥名称或 SHA256 指纹（支持 *）",
                    "Key name or SHA256 fingerprint (* supported)",
                ),
                RuleTarget::ProcessName => text.t(
                    "输入客户端进程名（如 git.exe、ssh.exe）",
                    "Client process name (e.g. git.exe, ssh.exe)",
                ),
                RuleTarget::HostPattern => text.t(
                    "输入目标主机或用户名模式（如 *github*、git*）",
                    "Target host/user pattern (e.g. *github*, git*)",
                ),
            };
            ui.add(
                TextEdit::singleline(&mut self.new_rule_pattern)
                    .desired_width(f32::INFINITY)
                    .hint_text(pattern_hint),
            );

            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(text.t("快速填入:", "Quick fill:"))
                        .size(11.0)
                        .color(theme::muted_text(ui)),
                );
                match self.new_rule_target {
                    RuleTarget::KeyFingerprint => {
                        for key in self.snapshot.keys.iter().take(4) {
                            if ui.small_button(&key.name).clicked() {
                                self.new_rule_pattern = key.fingerprint.clone();
                                if self.new_rule_note.is_empty() {
                                    self.new_rule_note = key.name.clone();
                                }
                            }
                        }
                    }
                    RuleTarget::ProcessName => {
                        for preset in ["git.exe", "ssh.exe", "ssh-keygen.exe", "code.exe"] {
                            if ui.small_button(preset).clicked() {
                                self.new_rule_pattern = preset.to_string();
                            }
                        }
                    }
                    RuleTarget::HostPattern => {
                        for preset in ["*github.com", "*gitlab*", "git*", "root*"] {
                            if ui.small_button(preset).clicked() {
                                self.new_rule_pattern = preset.to_string();
                            }
                        }
                    }
                }
            });

            ui.add_space(6.0);

            let mut submit_rule = false;
            let row_w = ui.available_width();
            ui.allocate_ui_with_layout(
                Vec2::new(row_w, 30.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    let (btn_text, btn_fill) = match self.new_rule_list {
                        RuleListKind::Whitelist => {
                            (text.t("添加白名单", "Add Allow"), theme::COLOR_SUCCESS)
                        }
                        RuleListKind::Blacklist => {
                            (text.t("添加黑名单", "Add Block"), theme::COLOR_DANGER)
                        }
                    };
                    let can_add = !self.new_rule_pattern.trim().is_empty();
                    let add_btn = Button::new(RichText::new(btn_text).strong().color(Color32::WHITE))
                        .fill(btn_fill)
                        .min_size(Vec2::new(112.0, 28.0));
                    if ui.add_enabled(can_add, add_btn).clicked() {
                        submit_rule = true;
                    }

                    let note_resp = ui.add(
                        TextEdit::singleline(&mut self.new_rule_note)
                            .desired_width(ui.available_width())
                            .hint_text(text.t("备注说明（可选）", "Note (optional)")),
                    );
                    if note_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_rule = true;
                    }
                },
            );

            if submit_rule && !self.new_rule_pattern.trim().is_empty() {
                let rule = AccessRule {
                    id: format!("rule-{}", Utc::now().timestamp_millis()),
                    target: self.new_rule_target,
                    pattern: self.new_rule_pattern.trim().to_string(),
                    note: self.new_rule_note.trim().to_string(),
                    enabled: true,
                    created_at: Utc::now(),
                };
                match self.new_rule_list {
                    RuleListKind::Whitelist => cfg.whitelist.push(rule),
                    RuleListKind::Blacklist => cfg.blacklist.push(rule),
                }
                self.new_rule_pattern.clear();
                self.new_rule_note.clear();
                cfg_changed = true;
            }
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        text.t("白名单", "Whitelist"),
                        cfg.whitelist.len()
                    ))
                    .size(14.0)
                    .strong(),
                );
                ui.label(
                    RichText::new(text.t("命中后免弹窗直接签名", "Auto-approve without prompt"))
                        .size(11.5)
                        .color(theme::muted_text(ui)),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill_badge(ui, "ALLOW", theme::success(ui));
                });
            });
            ui.add_space(6.0);
            if render_rule_list(
                ui,
                text,
                &mut cfg.whitelist,
                text.t(
                    "暂无白名单规则，可在上方添加常用密钥或进程",
                    "No whitelist rules yet. Add trusted keys or processes above.",
                ),
            ) {
                cfg_changed = true;
            }
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        text.t("黑名单", "Blacklist"),
                        cfg.blacklist.len()
                    ))
                    .size(14.0)
                    .strong(),
                );
                ui.label(
                    RichText::new(text.t("最高优先级，命中后直接拒绝", "Highest priority; always deny"))
                        .size(11.5)
                        .color(theme::muted_text(ui)),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill_badge(ui, "BLOCK", theme::danger(ui));
                });
            });
            ui.add_space(6.0);
            if render_rule_list(
                ui,
                text,
                &mut cfg.blacklist,
                text.t("暂无黑名单规则", "No blacklist rules configured."),
            ) {
                cfg_changed = true;
            }
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        text.t("当前会话已记住的批准", "Active Session Approvals"),
                        self.snapshot.session_approvals.len()
                    ))
                    .size(14.0)
                    .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            !self.snapshot.session_approvals.is_empty(),
                            Button::new(text.t("清空缓存", "Clear Cache")).small(),
                        )
                        .clicked()
                    {
                        self.send_async(IpcRequest::ClearSessionCache, None);
                    }
                });
            });
            ui.add_space(6.0);

            if self.snapshot.session_approvals.is_empty() {
                empty_state_box(
                    ui,
                    text.t("当前无活跃会话缓存", "No active session cache entries"),
                );
            } else {
                let now = Utc::now();
                for item in &self.snapshot.session_approvals {
                    inset_box(ui, |ui| {
                        let secs_left = (item.expires_at - now).num_seconds().max(0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&item.key_name).strong());
                            pill_badge(ui, &item.client_process, theme::accent(ui));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{} {}m {}s",
                                        text.t("剩余", "Expires in"),
                                        secs_left / 60,
                                        secs_left % 60
                                    ))
                                    .size(11.5)
                                    .color(theme::muted_text(ui)),
                                );
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
            }
        });

        if cfg_changed {
            self.send_quick_config(ctx, cfg);
        }
    }
}

fn render_rule_list(
    ui: &mut Ui,
    text: Text,
    rules: &mut Vec<AccessRule>,
    empty_hint: &str,
) -> bool {
    let mut changed = false;
    if rules.is_empty() {
        empty_state_box(ui, empty_hint);
        return false;
    }

    let mut remove_idx: Option<usize> = None;
    for (idx, rule) in rules.iter_mut().enumerate() {
        if idx > 0 {
            ui.add_space(6.0);
        }
        inset_box(ui, |ui| {
            ui.horizontal(|ui| {
                if ui.checkbox(&mut rule.enabled, "").changed() {
                    changed = true;
                }

                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        pill_badge(ui, text.rule_target_label(rule.target), theme::accent(ui));
                        let display_pat = if rule.pattern.len() > 32 {
                            short_fingerprint(&rule.pattern)
                        } else {
                            rule.pattern.clone()
                        };
                        let pat_color = if rule.enabled {
                            ui.visuals().strong_text_color()
                        } else {
                            theme::muted_text(ui)
                        };
                        let pat_resp = ui.label(
                            RichText::new(display_pat)
                                .monospace()
                                .strong()
                                .size(12.5)
                                .color(pat_color),
                        );
                        if rule.pattern.len() > 32 {
                            pat_resp.on_hover_text(&rule.pattern);
                        }
                    });
                    let note = rule.note.trim();
                    if !note.is_empty() {
                        ui.label(
                            RichText::new(note)
                                .size(11.5)
                                .color(theme::muted_text(ui)),
                        );
                    }
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if danger_remove_button(ui, text.t("删除", "Remove")).clicked() {
                        remove_idx = Some(idx);
                    }
                });
            });
        });
    }

    if let Some(idx) = remove_idx {
        rules.remove(idx);
        changed = true;
    }
    changed
}
