use chrono::Local;
use egui::{RichText, Ui};

use bw_ssh_agent_shared::ipc::protocol::IpcRequest;

use crate::i18n::Text;
use crate::ui::layout::flex_split;
use crate::ui::{empty_state_box, inset_box, outline_action_button, pill_badge, section_card, theme};

use super::MainWindowApp;

impl MainWindowApp {
    pub(super) fn render_logs_tab(&mut self, ui: &mut Ui, text: Text) {
        section_card(ui, |ui| {
            let log_count = self.snapshot.audit_logs.len();
            let (_, clear_clicked) = flex_split(
                ui,
                "logs_header_row",
                150.0,
                |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "{} ({})",
                                text.t("近期 SSH 签名记录", "Recent SSH Signing Activity"),
                                log_count
                            ))
                            .size(14.5)
                            .strong(),
                        )
                        .wrap(),
                    );
                },
                |ui| {
                    ui.add_enabled_ui(log_count > 0, |ui| {
                        outline_action_button(ui, text.t("清空记录", "Clear")).clicked()
                    })
                    .inner
                },
            );
            if clear_clicked {
                self.send_async(IpcRequest::ClearAuditLogs, None);
            }
            ui.add_space(6.0);

            if self.snapshot.audit_logs.is_empty() {
                empty_state_box(
                    ui,
                    text.t(
                        "暂无签名记录。使用 ssh / git 认证后会在此记录。",
                        "No activity yet. SSH/Git signing requests will be logged here.",
                    ),
                );
            } else {
                for (idx, entry) in self.snapshot.audit_logs.iter().enumerate() {
                    if idx > 0 {
                        ui.add_space(6.0);
                    }
                    let color = if entry.outcome.is_allowed() {
                        theme::success(ui)
                    } else {
                        theme::danger(ui)
                    };
                    let ts = entry.timestamp.with_timezone(&Local).format("%H:%M:%S");

                    inset_box(ui, |ui| {
                        flex_split(
                            ui,
                            ("log_entry_row", &entry.id),
                            140.0,
                            |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    pill_badge(ui, text.outcome_label(entry.outcome), color);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&entry.key_name).strong(),
                                        )
                                        .wrap(),
                                    );
                                });
                            },
                            |ui| {
                                ui.label(
                                    RichText::new(ts.to_string())
                                        .monospace()
                                        .size(11.5)
                                        .color(theme::muted_text(ui)),
                                );
                            },
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "{} -> {}  |  {}",
                                    entry.client_process, entry.target_host, entry.detail
                                ))
                                .size(11.5)
                                .color(theme::muted_text(ui)),
                            )
                            .wrap(),
                        );
                    });
                }
            }
        });
    }
}
