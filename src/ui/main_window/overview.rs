use chrono::Local;
use egui::{Align, Button, Color32, Layout, RichText, Ui};

use crate::agent::AgentServerStatus;
use crate::core::models::SyncStatus;
use crate::core::policy::key_rule_status;
use crate::core::routing::route_count_for_key;
use crate::i18n::Text;
use crate::ipc::protocol::IpcRequest;
use crate::ui::{empty_state_box, inset_box, pill_badge, section_card, short_fingerprint, theme};

use super::{MainWindowApp, PolicySubTab, Tab};

impl MainWindowApp {
    pub(super) fn render_overview_tab(
        &mut self,
        ui: &mut Ui,
        ctx: &egui::Context,
        text: Text,
        email: &str,
        server_url: &str,
    ) {
        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(email).size(14.0).strong());
                    ui.label(
                        RichText::new(server_url)
                            .size(11.5)
                            .color(theme::muted_text(ui)),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            !self.busy,
                            Button::new(
                                RichText::new(text.t("登出", "Sign Out"))
                                    .color(theme::danger(ui)),
                            )
                            .small(),
                        )
                        .clicked()
                    {
                        self.send_async(IpcRequest::Logout, None);
                    }
                    if ui
                        .add_enabled(!self.busy, Button::new(text.t("锁定", "Lock")).small())
                        .clicked()
                    {
                        self.send_async(IpcRequest::Lock, None);
                    }
                    let pause_label = if self.snapshot.agent_paused {
                        text.t("恢复代理", "Resume")
                    } else {
                        text.t("暂停代理", "Pause")
                    };
                    if ui
                        .add_enabled(!self.busy, Button::new(pause_label).small())
                        .clicked()
                    {
                        self.send_async(
                            IpcRequest::SetPaused(!self.snapshot.agent_paused),
                            None,
                        );
                    }
                });
            });

            ui.separator();

            match self.snapshot.agent_status.clone() {
                AgentServerStatus::Listening { endpoint } => {
                    ui.horizontal(|ui| {
                        pill_badge(ui, text.t("SSH 监听中", "Listening"), theme::success(ui));
                        ui.label(RichText::new(&endpoint).monospace().size(12.0));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .small_button(text.t("复制环境变量", "Copy Env"))
                                .clicked()
                            {
                                #[cfg(target_os = "windows")]
                                let cmd = format!("$env:SSH_AUTH_SOCK = \"{endpoint}\"");
                                #[cfg(not(target_os = "windows"))]
                                let cmd = format!("export SSH_AUTH_SOCK=\"{endpoint}\"");
                                ui.ctx().copy_text(cmd);
                                self.set_info(text.t(
                                    "已复制 SSH_AUTH_SOCK 命令（默认管道无需设置即可被 Windows OpenSSH 自动识别）",
                                    "Copied SSH_AUTH_SOCK command",
                                ));
                            }
                        });
                    });
                }
                AgentServerStatus::Error { endpoint, message } => {
                    ui.horizontal(|ui| {
                        pill_badge(ui, text.t("管道冲突/异常", "Bind Error"), theme::danger(ui));
                        ui.label(RichText::new(&endpoint).monospace().size(12.0));
                    });
                    ui.label(RichText::new(&message).size(11.5).color(theme::danger(ui)));
                    #[cfg(target_os = "windows")]
                    if ui
                        .small_button(text.t(
                            "一键切换至独立管道 \\\\.\\pipe\\bw-ssh-agent",
                            "Switch to custom pipe \\\\.\\pipe\\bw-ssh-agent",
                        ))
                        .clicked()
                    {
                        let mut cfg = self.snapshot.config.clone();
                        cfg.agent_pipe_name = "bw-ssh-agent".to_string();
                        self.send_quick_config(ctx, cfg);
                    }
                    #[cfg(not(target_os = "windows"))]
                    let _ = ctx;
                }
                AgentServerStatus::Starting => {
                    ui.label(
                        RichText::new(text.t(
                            "正在启动 SSH Agent 监听...",
                            "Starting SSH Agent listener...",
                        ))
                        .size(12.0)
                        .color(theme::muted_text(ui)),
                    );
                }
            }

            ui.add_space(4.0);

            ui.horizontal(|ui| {
                let sync_text = match &self.snapshot.sync_status {
                    SyncStatus::Idle => text.t("尚未同步", "Not synced yet").to_string(),
                    SyncStatus::Syncing => {
                        text.t("正在从 Bitwarden 同步...", "Syncing from Bitwarden...").to_string()
                    }
                    SyncStatus::Success { last_sync } => {
                        let local = last_sync.with_timezone(&Local);
                        format!(
                            "{}: {}",
                            text.t("上次同步", "Last synced"),
                            local.format("%H:%M:%S")
                        )
                    }
                    SyncStatus::Error { message } => {
                        format!("{}: {message}", text.t("同步失败", "Sync error"))
                    }
                };
                ui.label(
                    RichText::new(sync_text)
                        .size(12.0)
                        .color(theme::muted_text(ui)),
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let sync_btn = Button::new(
                        RichText::new(text.t("立即同步", "Sync Now")).color(Color32::WHITE),
                    )
                    .fill(theme::BW_BLUE);
                    if ui.add_enabled(!self.busy, sync_btn).clicked() {
                        self.send_async(
                            IpcRequest::TriggerSync,
                            Some(
                                text.t(
                                    "Bitwarden SSH 密钥同步完成",
                                    "Bitwarden SSH keys synced",
                                )
                                .to_string(),
                            ),
                        );
                    }
                });
            });
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            ui.label(
                RichText::new(format!(
                    "{} ({})",
                    text.t("已同步的 SSH 密钥", "Synced SSH Keys"),
                    self.snapshot.keys.len()
                ))
                .size(14.5)
                .strong(),
            );
            ui.add_space(6.0);

            if self.snapshot.keys.is_empty() {
                empty_state_box(
                    ui,
                    text.t(
                        "未在 Bitwarden 保险库中发现 SSH 密钥条目。请在 Bitwarden Web 端添加 SSH Key 后点击「立即同步」。",
                        "No SSH Key items found in your Bitwarden vault. Add SSH keys in Bitwarden Web Vault and click 'Sync Now'.",
                    ),
                );
            } else {
                let keys = self.snapshot.keys.clone();
                let cfg = self.snapshot.config.clone();
                for (idx, key) in keys.iter().enumerate() {
                    if idx > 0 {
                        ui.add_space(6.0);
                    }
                    let (in_white, in_black) = key_rule_status(&cfg, &key.fingerprint, &key.name);
                    let route_count = route_count_for_key(&cfg, &key.fingerprint);
                    inset_box(ui, |ui| {
                        let row_w = ui.available_width();
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.set_max_width((row_w - 160.0).max(160.0));
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(&key.name).size(13.5).strong());
                                    pill_badge(ui, &key.key_type, theme::accent(ui));
                                    if route_count > 0 {
                                        let label = if text.lang == crate::i18n::Lang::Zh {
                                            format!("{route_count} 条路由")
                                        } else if route_count == 1 {
                                            "1 route".to_string()
                                        } else {
                                            format!("{route_count} routes")
                                        };
                                        pill_badge(ui, &label, theme::accent(ui));
                                    }
                                    if in_black {
                                        pill_badge(
                                            ui,
                                            text.t("黑名单", "Blacklisted"),
                                            theme::danger(ui),
                                        );
                                    } else if in_white {
                                        pill_badge(
                                            ui,
                                            text.t("白名单", "Whitelisted"),
                                            theme::success(ui),
                                        );
                                    }
                                });
                                ui.label(
                                    RichText::new(short_fingerprint(&key.fingerprint))
                                        .monospace()
                                        .size(11.5)
                                        .color(theme::muted_text(ui)),
                                )
                                .on_hover_text(&key.fingerprint);
                            });

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .small_button(text.t("复制公钥", "Copy PubKey"))
                                    .clicked()
                                {
                                    ui.ctx().copy_text(key.public_key.clone());
                                    self.set_info(format!(
                                        "{}: {}",
                                        text.t("已复制公钥", "Copied public key"),
                                        key.name
                                    ));
                                }
                                if ui
                                    .small_button(text.t("绑定主机", "Bind Host"))
                                    .clicked()
                                {
                                    self.new_route_key_fp = key.fingerprint.clone();
                                    self.policy_sub_tab = PolicySubTab::HostRouting;
                                    self.active_tab = Tab::Policy;
                                }
                            });
                        });
                    });
                }
            }
        });
    }
}
