use std::time::Instant;

use chrono::Local;
use egui::{RichText, Ui, Vec2};

use bw_ssh_agent_shared::config::AppConfig;
use bw_ssh_agent_shared::ipc::protocol::IpcRequest;
use bw_ssh_agent_shared::models::{AgentServerStatus, SshKeyInfo, SyncStatus};
use bw_ssh_agent_shared::policy::key_rule_status;
use bw_ssh_agent_shared::routing::route_count_for_key;

use crate::i18n::Text;
use crate::ui::layout::flex_split;
use crate::ui::{
    copy_icon_button, danger_remove_button, empty_state_box, inset_box, outline_action_button,
    pill_badge, primary_button, section_card, short_fingerprint, theme,
};

use super::MainWindowApp;

pub(crate) fn render_ssh_key_row(
    ui: &mut Ui,
    text: Text,
    cfg: &AppConfig,
    key: &SshKeyInfo,
    is_copied: bool,
) -> bool {
    let (in_white, in_black) = key_rule_status(cfg, &key.fingerprint, &key.name);
    let route_count = route_count_for_key(cfg, &key.fingerprint);
    let mut copy_clicked = false;

    inset_box(ui, |ui| {
        flex_split(
            ui,
            ("overview_key_row", &key.id),
            140.0,
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.add(egui::Label::new(RichText::new(&key.name).size(13.5).strong()).wrap());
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
                        pill_badge(ui, text.t("黑名单", "Blacklisted"), theme::danger(ui));
                    } else if in_white {
                        pill_badge(ui, text.t("白名单", "Whitelisted"), theme::success(ui));
                    }
                });
                ui.add(
                    egui::Label::new(
                        RichText::new(short_fingerprint(&key.fingerprint))
                            .monospace()
                            .size(11.5)
                            .color(theme::muted_text(ui)),
                    )
                    .wrap(),
                )
                .on_hover_text(&key.fingerprint);
            },
            |ui| {
                if copy_icon_button(ui, is_copied, text.t("复制公钥", "Copy Public Key")).clicked()
                {
                    copy_clicked = true;
                }
            },
        );
    });

    copy_clicked
}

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
            let mut toggle_pause = false;
            let mut lock_clicked = false;
            let mut logout_clicked = false;
            flex_split(
                ui,
                "overview_account_row",
                140.0,
                |ui| {
                    ui.add(egui::Label::new(RichText::new(email).size(14.0).strong()).wrap());
                    ui.add(
                        egui::Label::new(
                            RichText::new(server_url)
                                .size(11.5)
                                .color(theme::muted_text(ui)),
                        )
                        .wrap(),
                    );
                },
                |ui| {
                    let pause_label = if self.snapshot.agent_paused {
                        text.t("恢复代理", "Resume")
                    } else {
                        text.t("暂停代理", "Pause")
                    };
                    ui.add_enabled_ui(!self.busy, |ui| {
                        if outline_action_button(ui, pause_label).clicked() {
                            toggle_pause = true;
                        }
                        if outline_action_button(ui, text.t("锁定", "Lock")).clicked() {
                            lock_clicked = true;
                        }
                        if danger_remove_button(ui, text.t("登出", "Sign Out")).clicked() {
                            logout_clicked = true;
                        }
                    });
                },
            );
            if toggle_pause {
                self.send_async(IpcRequest::SetPaused(!self.snapshot.agent_paused), None);
            } else if lock_clicked {
                self.send_async(IpcRequest::Lock, None);
            } else if logout_clicked {
                self.send_async(IpcRequest::Logout, None);
            }

            ui.separator();

            match self.snapshot.agent_status.clone() {
                AgentServerStatus::Listening { endpoint } => {
                    let mut copy_env_clicked = false;
                    flex_split(
                        ui,
                        "overview_endpoint_row",
                        150.0,
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                pill_badge(
                                    ui,
                                    text.t("SSH 监听中", "Listening"),
                                    theme::success(ui),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&endpoint).monospace().size(12.0),
                                    )
                                    .wrap(),
                                );
                            });
                        },
                        |ui| {
                            if outline_action_button(ui, text.t("复制环境变量", "Copy Env"))
                                .clicked()
                            {
                                copy_env_clicked = true;
                            }
                        },
                    );
                    if copy_env_clicked {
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
                }
                AgentServerStatus::Error { endpoint, message } => {
                    ui.horizontal_wrapped(|ui| {
                        pill_badge(ui, text.t("管道冲突/异常", "Bind Error"), theme::danger(ui));
                        ui.add(
                            egui::Label::new(RichText::new(&endpoint).monospace().size(12.0))
                                .wrap(),
                        );
                    });
                    ui.add(
                        egui::Label::new(
                            RichText::new(&message).size(11.5).color(theme::danger(ui)),
                        )
                        .wrap(),
                    );
                    #[cfg(target_os = "windows")]
                    if outline_action_button(
                        ui,
                        text.t(
                            "一键切换至独立管道 \\\\.\\pipe\\bw-ssh-agent",
                            "Switch to custom pipe \\\\.\\pipe\\bw-ssh-agent",
                        ),
                    )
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
                    ui.add(
                        egui::Label::new(
                            RichText::new(text.t(
                                "正在启动 SSH Agent 监听...",
                                "Starting SSH Agent listener...",
                            ))
                            .size(12.0)
                            .color(theme::muted_text(ui)),
                        )
                        .wrap(),
                    );
                }
            }

            ui.add_space(4.0);

            let sync_text = match &self.snapshot.sync_status {
                SyncStatus::Idle => text.t("尚未同步", "Not synced yet").to_string(),
                SyncStatus::Syncing => text
                    .t("正在从 Bitwarden 同步...", "Syncing from Bitwarden...")
                    .to_string(),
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
            let (_, sync_clicked) = flex_split(
                ui,
                "overview_sync_row",
                140.0,
                |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&sync_text)
                                .size(12.0)
                                .color(theme::muted_text(ui)),
                        )
                        .wrap(),
                    );
                },
                |ui| {
                    primary_button(
                        ui,
                        !self.busy,
                        text.t("立即同步", "Sync Now"),
                        Vec2::new(84.0, 28.0),
                    )
                    .clicked()
                },
            );
            if sync_clicked {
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
                    let is_copied = self
                        .copied_key_id
                        .as_ref()
                        .is_some_and(|(id, _)| id == &key.id);
                    if render_ssh_key_row(ui, text, &cfg, key, is_copied) {
                        ui.ctx().copy_text(key.public_key.clone());
                        self.copied_key_id = Some((key.id.clone(), Instant::now()));
                        self.set_info(format!(
                            "{}: {}",
                            text.t("已复制公钥", "Copied public key"),
                            key.name
                        ));
                    }
                }
            }
        });
    }
}
