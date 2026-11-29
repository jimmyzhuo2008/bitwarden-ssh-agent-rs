use egui::{ComboBox, RichText, ScrollArea, TextEdit, TextWrapMode, Ui, Vec2};

use bw_ssh_agent_shared::config::AppConfig;
use bw_ssh_agent_shared::ipc::client;
use bw_ssh_agent_shared::ipc::protocol::IpcRequest;
use bw_ssh_agent_shared::mcp_config::{build_mcp_client_config_json, build_mcp_command_line};
use bw_ssh_agent_shared::models::{AgentServerStatus, LanguagePreference, ThemePreference};

use crate::i18n::Text;
use crate::ui::layout::{flex_input_row, flex_split};
use crate::ui::{
    danger_outline_button_sized, inset_box, outline_action_button, pill_badge, primary_button,
    section_card, segment_button, setting_row, theme,
};

use super::MainWindowApp;

impl MainWindowApp {
    pub(super) fn render_settings_tab(&mut self, ui: &mut Ui, ctx: &egui::Context, text: Text) {
        let mut cfg = self.snapshot.config.clone();
        let mut cfg_changed = false;

        section_card(ui, |ui| {
            ui.label(
                RichText::new(text.t("外观与语言", "Appearance & Language"))
                    .size(14.5)
                    .strong(),
            );
            ui.add_space(8.0);

            setting_row(
                ui,
                text.t("界面语言", "Interface Language"),
                text.t(
                    "同步应用于主控制面板、批准弹窗与系统托盘菜单",
                    "Applies to main panel, popup, and tray menu",
                ),
                |ui| {
                    ComboBox::from_id_salt("lang_pref_combo")
                        .width(140.0)
                        .truncate()
                        .selected_text(text.language_pref_label(cfg.language))
                        .show_ui(ui, |ui| {
                            for pref in [
                                LanguagePreference::System,
                                LanguagePreference::ZhCn,
                                LanguagePreference::EnUs,
                            ] {
                                if ui
                                    .selectable_value(
                                        &mut cfg.language,
                                        pref,
                                        text.language_pref_label(pref),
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
            ui.separator();
            ui.add_space(6.0);

            setting_row(
                ui,
                text.t("颜色主题", "Color Theme"),
                text.t("默认跟随操作系统浅色 / 深色模式", "Defaults to following your OS appearance"),
                |ui| {
                    for pref in [
                        ThemePreference::Dark,
                        ThemePreference::Light,
                        ThemePreference::System,
                    ] {
                        if segment_button(
                            ui,
                            cfg.theme == pref,
                            text.theme_pref_label(pref),
                            theme::accent(ui),
                            68.0,
                        )
                        .clicked()
                        {
                            cfg.theme = pref;
                            cfg_changed = true;
                        }
                    }
                },
            );
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            flex_split(
                ui,
                "settings_endpoint_header",
                150.0,
                |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(text.t("SSH Agent 监听端点", "SSH Agent Endpoint"))
                                .size(14.5)
                                .strong(),
                        )
                        .wrap(),
                    );
                },
                |ui| match &self.snapshot.agent_status {
                    AgentServerStatus::Listening { .. } => {
                        pill_badge(ui, text.t("监听正常", "Listening"), theme::success(ui));
                    }
                    AgentServerStatus::Error { .. } => {
                        pill_badge(ui, text.t("绑定失败", "Bind Error"), theme::danger(ui));
                    }
                    AgentServerStatus::Starting => {
                        pill_badge(ui, text.t("启动中", "Starting"), theme::muted_text(ui));
                    }
                },
            );
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new(text.t(
                        "Windows 默认使用 openssh-ssh-agent（\\\\.\\pipe\\openssh-ssh-agent）；如已被系统自带服务占用，可切换至 bw-ssh-agent。",
                        "Windows defaults to openssh-ssh-agent (\\\\.\\pipe\\openssh-ssh-agent). Use bw-ssh-agent if Windows' built-in service is active.",
                    ))
                    .size(11.5)
                    .color(theme::muted_text(ui)),
                )
                .wrap(),
            );

            ui.add_space(8.0);

            let can_apply_pipe = !self.agent_pipe_draft.trim().is_empty();
            let pipe_draft = &mut self.agent_pipe_draft;
            let (pipe_enter, apply_clicked) = flex_input_row(
                ui,
                "settings_pipe_input_row",
                160.0,
                |ui, input_w| {
                    let resp = ui.add(
                        TextEdit::singleline(pipe_draft)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(input_w),
                    );
                    resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
                },
                |ui| {
                    primary_button(
                        ui,
                        can_apply_pipe,
                        text.t("应用并重启监听", "Apply & Rebind"),
                        Vec2::new(118.0, 28.0),
                    )
                    .clicked()
                },
            );
            let apply_pipe = pipe_enter || apply_clicked;
            if apply_pipe && !self.agent_pipe_draft.trim().is_empty() {
                cfg.agent_pipe_name = self.agent_pipe_draft.trim().to_string();
                cfg_changed = true;
            }

            #[cfg(target_os = "windows")]
            {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(text.t("快捷预设:", "Presets:"))
                            .size(11.5)
                            .color(theme::muted_text(ui)),
                    );
                    if outline_action_button(
                        ui,
                        text.t("openssh-ssh-agent (默认)", "openssh-ssh-agent (default)"),
                    )
                    .clicked()
                    {
                        self.agent_pipe_draft = "openssh-ssh-agent".to_string();
                        cfg.agent_pipe_name = self.agent_pipe_draft.clone();
                        cfg_changed = true;
                    }
                    if outline_action_button(
                        ui,
                        text.t("bw-ssh-agent (独立管道)", "bw-ssh-agent (isolated)"),
                    )
                    .clicked()
                    {
                        self.agent_pipe_draft = "bw-ssh-agent".to_string();
                        cfg.agent_pipe_name = self.agent_pipe_draft.clone();
                        cfg_changed = true;
                    }
                });
            }
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            flex_split(
                ui,
                "settings_mcp_header",
                150.0,
                |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(text.t("MCP 服务 (AI Agent)", "MCP Server (AI Agent)"))
                                .size(14.5)
                                .strong(),
                        )
                        .wrap(),
                    );
                },
                |ui| {
                    if cfg.mcp_enabled {
                        pill_badge(ui, text.t("已启用", "Enabled"), theme::success(ui));
                    } else {
                        pill_badge(ui, text.t("已禁用", "Disabled"), theme::muted_text(ui));
                    }
                },
            );
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new(text.t(
                        "通过 stdio MCP 协议向 AI Agent 提供只读 SSH 密钥列表与对应公钥；私钥永不暴露，实际 SSH 签名仍受本地审批策略控制。",
                        "Expose read-only SSH key list and public keys to AI Agents over stdio MCP. Private keys are never exposed and signing remains protected by approval policies.",
                    ))
                    .size(11.5)
                    .color(theme::muted_text(ui)),
                )
                .wrap(),
            );

            ui.add_space(8.0);

            setting_row(
                ui,
                text.t("启用 MCP 访问", "Enable MCP Access"),
                text.t(
                    "关闭后，所有 MCP 工具调用将被拒绝且不返回任何公钥",
                    "When disabled, MCP tool calls are rejected and return no public keys",
                ),
                |ui| {
                    if ui.checkbox(&mut cfg.mcp_enabled, "").changed() {
                        cfg_changed = true;
                    }
                },
            );

            ui.add_space(8.0);

            let exe_path = std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "bw-ssh-agent".to_string());
            let mcp_json = build_mcp_client_config_json(&exe_path);
            let mcp_cmd = build_mcp_command_line(&exe_path);

            inset_box(ui, |ui| {
                let mut copied_cmd = false;
                let mut copied_json = false;
                flex_split(
                    ui,
                    "settings_mcp_box_header",
                    130.0,
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    text.t("MCP 客户端配置 (stdio)", "MCP Client Config (stdio)"),
                                )
                                .size(11.5)
                                .strong()
                                .color(theme::muted_text(ui)),
                            )
                            .wrap(),
                        );
                    },
                    |ui| {
                        if outline_action_button(ui, text.t("复制命令", "Copy Command")).clicked() {
                            copied_cmd = true;
                        }
                        if primary_button(
                            ui,
                            true,
                            text.t("复制配置 JSON", "Copy Config JSON"),
                            Vec2::new(104.0, 26.0),
                        )
                        .clicked()
                        {
                            copied_json = true;
                        }
                    },
                );
                if copied_cmd {
                    ui.ctx().copy_text(mcp_cmd.clone());
                    self.set_info(text.t("已复制 MCP 启动命令", "Copied MCP launch command"));
                }
                if copied_json {
                    ui.ctx().copy_text(mcp_json.clone());
                    self.set_info(text.t(
                        "已复制 MCP 客户端配置 JSON",
                        "Copied MCP client config JSON",
                    ));
                }

                ui.add_space(6.0);
                ScrollArea::horizontal()
                    .id_salt("mcp_json_preview_scroll")
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(RichText::new(&mcp_json).monospace().size(11.0))
                                .wrap_mode(TextWrapMode::Extend),
                        );
                    });
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(text.t(
                            "只读工具: get_agent_status · list_ssh_keys · get_ssh_public_key",
                            "Read-only tools: get_agent_status · list_ssh_keys · get_ssh_public_key",
                        ))
                        .size(10.5)
                        .color(theme::muted_text(ui)),
                    )
                    .wrap(),
                );
            });
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            ui.label(
                RichText::new(text.t("后台同步与系统", "Background Sync & System"))
                    .size(14.5)
                    .strong(),
            );
            ui.add_space(8.0);

            setting_row(
                ui,
                text.t("自动同步间隔", "Auto Sync Interval"),
                text.t(
                    "后台守护进程定时从 Bitwarden 拉取最新 SSH 密钥",
                    "Periodically sync read-only SSH keys from Bitwarden",
                ),
                |ui| {
                    let label_for = |secs: u64| -> String {
                        if secs == 0 {
                            text.t("仅手动同步", "Manual only").to_string()
                        } else {
                            format!("{} {}", secs / 60, text.t("分钟", "min"))
                        }
                    };
                    ComboBox::from_id_salt("sync_interval_combo")
                        .width(140.0)
                        .truncate()
                        .selected_text(label_for(cfg.sync_interval_secs))
                        .show_ui(ui, |ui| {
                            for secs in [0u64, 300, 900, 1800, 3600] {
                                if ui
                                    .selectable_value(
                                        &mut cfg.sync_interval_secs,
                                        secs,
                                        label_for(secs),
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
            ui.separator();
            ui.add_space(6.0);

            setting_row(
                ui,
                text.t("开机自动启动", "Launch on Login"),
                text.t(
                    "系统登录后静默常驻托盘（配置项预留）",
                    "Start background tray daemon on OS login (placeholder)",
                ),
                |ui| {
                    if ui.checkbox(&mut cfg.start_on_login, "").changed() {
                        cfg_changed = true;
                    }
                },
            );

            if let Some(path) = AppConfig::config_path() {
                ui.add_space(8.0);
                let path_str = path.display().to_string();
                let mut copied_path = false;
                inset_box(ui, |ui| {
                    flex_split(
                        ui,
                        "settings_config_path_row",
                        140.0,
                        |ui| {
                            ui.label(
                                RichText::new(text.t("本地配置文件", "Config File"))
                                    .size(11.0)
                                    .color(theme::muted_text(ui)),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&path_str).monospace().size(11.0),
                                )
                                .wrap(),
                            );
                        },
                        |ui| {
                            if outline_action_button(ui, text.t("复制路径", "Copy Path")).clicked()
                            {
                                copied_path = true;
                            }
                        },
                    );
                });
                if copied_path {
                    ui.ctx().copy_text(path_str);
                    self.set_info(text.t("已复制配置文件路径", "Copied config file path"));
                }
            }
        });

        ui.add_space(10.0);

        section_card(ui, |ui| {
            setting_row(
                ui,
                text.t("退出后台守护进程", "Quit Background Daemon"),
                text.t(
                    "彻底停止系统托盘、SSH Agent 监听与后台定时同步",
                    "Stop the system tray, SSH Agent listener, and background sync",
                ),
                |ui| {
                    if danger_outline_button_sized(
                        ui,
                        text.t("退出守护进程", "Quit Daemon"),
                        Vec2::new(118.0, 30.0),
                    )
                    .clicked()
                    {
                        let _ = client::send(&IpcRequest::ShutdownDaemon);
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                },
            );
        });

        if cfg_changed {
            self.send_quick_config(ctx, cfg);
        }
    }
}
