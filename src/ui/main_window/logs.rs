use chrono::Local;
use egui::{Align, Button, Layout, RichText, Ui};

use crate::i18n::Text;
use crate::ipc::protocol::IpcRequest;
use crate::ui::{empty_state_box, inset_box, pill_badge, section_card, theme};

use super::MainWindowApp;

impl MainWindowApp {
    pub(super) fn render_logs_tab(&mut self, ui: &mut Ui, text: Text) {
        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        text.t("近期 SSH 签名记录", "Recent SSH Signing Activity"),
                        self.snapshot.audit_logs.len()
                    ))
                    .size(14.5)
                    .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            !self.snapshot.audit_logs.is_empty(),
                            Button::new(text.t("清空记录", "Clear")).small(),
                        )
                        .clicked()
                    {
                        self.send_async(IpcRequest::ClearAuditLogs, None);
                    }
                });
            });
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
                        ui.horizontal(|ui| {
                            pill_badge(ui, text.outcome_label(entry.outcome), color);
                            ui.label(RichText::new(&entry.key_name).strong());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(ts.to_string())
                                        .monospace()
                                        .size(11.5)
                                        .color(theme::muted_text(ui)),
                                );
                            });
                        });
                        ui.label(
                            RichText::new(format!(
                                "{} -> {}  |  {}",
                                entry.client_process, entry.target_host, entry.detail
                            ))
                            .size(11.5)
                            .color(theme::muted_text(ui)),
                        );
                    });
                }
            }
        });
    }
}
