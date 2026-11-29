use std::time::{Duration, Instant};

use eframe::egui;
use egui::{Align, Button, Color32, CornerRadius, Frame, Key, Layout, Margin, RichText, Stroke, Vec2};

use bw_ssh_agent_shared::config::AppConfig;
use bw_ssh_agent_shared::ipc::client;
use bw_ssh_agent_shared::ipc::protocol::{IpcRequest, IpcResponse};
use bw_ssh_agent_shared::models::{ApprovalAction, SignRequest};

use crate::i18n::Text;
use crate::ui::positioning::{fallback_bottom_right_position, initial_bottom_right_position};
use crate::ui::{
    build_window_icon, danger_outline_button_sized, outline_action_button_sized, pill_badge,
    primary_button, short_fingerprint, theme, truncate_display,
};

const POPUP_WIDTH: f32 = 396.0;
const POPUP_HEIGHT: f32 = 296.0;

pub fn run(request_id: String) -> Result<(), String> {
    let config = AppConfig::load();
    let request = match client::send(&IpcRequest::GetPendingApproval {
        request_id: request_id.clone(),
    })? {
        IpcResponse::PendingApproval(Some(req)) => req,
        IpcResponse::PendingApproval(None) => {
            return Err("No pending approval request found for given ID".to_string());
        }
        IpcResponse::Error(e) => return Err(e),
        _ => return Err("Unexpected IPC response".to_string()),
    };

    let size = Vec2::new(POPUP_WIDTH, POPUP_HEIGHT);
    let initial_pos = initial_bottom_right_position(size);

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size(size)
        .with_min_inner_size(size)
        .with_max_inner_size(size)
        .with_decorations(false)
        .with_transparent(false)
        .with_resizable(false)
        .with_always_on_top()
        .with_taskbar(false)
        .with_icon(build_window_icon());

    if let Some(pos) = initial_pos {
        viewport = viewport.with_position(pos);
    }

    let options = eframe::NativeOptions {
        viewport,
        centered: false,
        ..Default::default()
    };

    let positioned = initial_pos.is_some();

    eframe::run_native(
        "Bitwarden SSH Agent — Approval",
        options,
        Box::new(move |cc| {
            theme::configure_base_style(&cc.egui_ctx);
            theme::apply_theme_preference(&cc.egui_ctx, config.theme);
            Ok(Box::new(ApprovePopupApp::new(request, config, positioned)))
        }),
    )
    .map_err(|e| format!("Failed to launch approval popup: {e}"))
}

struct ApprovePopupApp {
    request: SignRequest,
    config: AppConfig,
    opened_at: Instant,
    positioned: bool,
    submitted: bool,
}

impl ApprovePopupApp {
    fn new(request: SignRequest, config: AppConfig, positioned: bool) -> Self {
        Self {
            request,
            config,
            opened_at: Instant::now(),
            positioned,
            submitted: false,
        }
    }

    fn submit_and_close(&mut self, ctx: &egui::Context, action: ApprovalAction) {
        if self.submitted {
            return;
        }
        self.submitted = true;
        let _ = client::send(&IpcRequest::SubmitApproval {
            request_id: self.request.request_id.clone(),
            action,
        });
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

impl Drop for ApprovePopupApp {
    fn drop(&mut self) {
        if !self.submitted {
            self.submitted = true;
            let _ = client::send(&IpcRequest::SubmitApproval {
                request_id: self.request.request_id.clone(),
                action: ApprovalAction::Deny,
            });
        }
    }
}

impl eframe::App for ApprovePopupApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if !self.positioned
            && let Some(pos) =
                fallback_bottom_right_position(&ctx, Vec2::new(POPUP_WIDTH, POPUP_HEIGHT))
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(pos));
            self.positioned = true;
        }

        let total = self.request.timeout_secs.max(5) as f32;
        let elapsed = self.opened_at.elapsed().as_secs_f32();
        let remaining = (total - elapsed).max(0.0);
        let progress = (remaining / total).clamp(0.0, 1.0);

        if remaining <= 0.0 && !self.submitted {
            self.submit_and_close(&ctx, ApprovalAction::Timeout);
            return;
        }

        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.submit_and_close(&ctx, ApprovalAction::Deny);
            return;
        }
        if ctx.input(|i| i.key_pressed(Key::Enter)) {
            self.submit_and_close(&ctx, ApprovalAction::ApproveOnce);
            return;
        }

        let text = Text::new(self.config.language);

        let outer_frame = Frame::NONE
            .fill(ui.visuals().panel_fill)
            .stroke(Stroke::new(1.5, theme::BW_BLUE_DARK_MODE))
            .inner_margin(Margin::same(0));

        egui::CentralPanel::default()
            .frame(outer_frame)
            .show(ui, |ui| {
                let bar_rect = ui.available_rect_before_wrap();
                let strip = egui::Rect::from_min_size(
                    bar_rect.min,
                    Vec2::new(bar_rect.width(), 4.0),
                );
                let fill_w = strip.width() * progress;
                let fill_color = if remaining <= 7.0 {
                    theme::warning(ui)
                } else {
                    theme::accent(ui)
                };
                ui.painter().rect_filled(
                    strip,
                    0.0,
                    Color32::from_rgba_unmultiplied(128, 128, 128, 40),
                );
                ui.painter().rect_filled(
                    egui::Rect::from_min_size(strip.min, Vec2::new(fill_w, 4.0)),
                    0.0,
                    fill_color,
                );
                ui.add_space(4.0);

                Frame::NONE.inner_margin(Margin::same(14)).show(ui, |ui| {
                    let header_resp = ui
                        .horizontal(|ui| {
                            pill_badge(ui, "SSH", theme::accent(ui));
                            ui.label(
                                RichText::new(text.t("SSH 签名确认请求", "SSH Signing Request"))
                                    .size(15.0)
                                    .strong(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(
                                        Button::new(RichText::new("×").size(15.0))
                                            .frame(false),
                                    )
                                    .clicked()
                                {
                                    self.submit_and_close(&ctx, ApprovalAction::Deny);
                                }
                                let sec_text = format!("{}s", remaining.ceil() as u64);
                                let sec_color = if remaining <= 7.0 {
                                    theme::warning(ui)
                                } else {
                                    theme::muted_text(ui)
                                };
                                pill_badge(ui, &sec_text, sec_color);
                            });
                        })
                        .response;

                    if header_resp.interact(egui::Sense::drag()).drag_started() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                    }

                    ui.add_space(6.0);

                    Frame::NONE
                        .fill(theme::card_fill(ui))
                        .stroke(theme::card_stroke(ui))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            egui::Grid::new("approval_meta_grid")
                                .num_columns(2)
                                .spacing([10.0, 6.0])
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(text.t("密钥", "SSH Key"))
                                            .size(12.0)
                                            .color(theme::muted_text(ui)),
                                    );
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(truncate_display(
                                                &self.request.key_name,
                                                22,
                                            ))
                                            .size(13.0)
                                            .strong(),
                                        )
                                        .on_hover_text(&self.request.key_name);
                                        pill_badge(ui, &self.request.key_type, theme::accent(ui));
                                    });
                                    ui.end_row();

                                    ui.label(
                                        RichText::new(text.t("指纹", "Fingerprint"))
                                            .size(12.0)
                                            .color(theme::muted_text(ui)),
                                    );
                                    ui.label(
                                        RichText::new(short_fingerprint(
                                            &self.request.key_fingerprint,
                                        ))
                                        .monospace()
                                        .size(11.5)
                                        .color(theme::muted_text(ui)),
                                    );
                                    ui.end_row();

                                    ui.label(
                                        RichText::new(text.t("请求进程", "Client"))
                                            .size(12.0)
                                            .color(theme::muted_text(ui)),
                                    );
                                    ui.label(
                                        RichText::new(truncate_display(
                                            &format!(
                                                "{} (PID {})",
                                                self.request.client_process, self.request.client_pid
                                            ),
                                            34,
                                        ))
                                        .size(12.5)
                                        .strong(),
                                    );
                                    ui.end_row();

                                    ui.label(
                                        RichText::new(text.t("目标主机", "Target"))
                                            .size(12.0)
                                            .color(theme::muted_text(ui)),
                                    );
                                    ui.label(
                                        RichText::new(truncate_display(
                                            &self.request.target_host,
                                            34,
                                        ))
                                        .monospace()
                                        .size(12.5),
                                    )
                                    .on_hover_text(&self.request.target_host);
                                    ui.end_row();
                                });
                        });

                    ui.add_space(10.0);

                    let btn_w = (ui.available_width() - 16.0) / 3.0;
                    ui.horizontal(|ui| {
                        if primary_button(
                            ui,
                            true,
                            text.t("批准 (Enter)", "Approve"),
                            Vec2::new(btn_w, 32.0),
                        )
                        .clicked()
                        {
                            self.submit_and_close(&ctx, ApprovalAction::ApproveOnce);
                        }

                        if outline_action_button_sized(
                            ui,
                            text.t("本次会话记住", "For Session"),
                            Vec2::new(btn_w, 32.0),
                        )
                        .clicked()
                        {
                            self.submit_and_close(&ctx, ApprovalAction::ApproveSession);
                        }

                        if danger_outline_button_sized(
                            ui,
                            text.t("拒绝 (Esc)", "Deny"),
                            Vec2::new(btn_w, 32.0),
                        )
                        .clicked()
                        {
                            self.submit_and_close(&ctx, ApprovalAction::Deny);
                        }
                    });

                    ui.add_space(6.0);

                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                Button::new(
                                    RichText::new(text.t(
                                        "+ 批准并加入白名单",
                                        "+ Approve & Whitelist Key",
                                    ))
                                    .size(11.5)
                                    .color(theme::success(ui)),
                                )
                                .frame(false),
                            )
                            .clicked()
                        {
                            self.submit_and_close(&ctx, ApprovalAction::ApproveAndWhitelist);
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(text.t(
                                            "+ 拒绝并拉黑主机",
                                            "+ Deny & Blacklist Host",
                                        ))
                                        .size(11.5)
                                        .color(theme::danger(ui)),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                self.submit_and_close(&ctx, ApprovalAction::DenyAndBlacklist);
                            }
                        });
                    });
                });
            });

        ctx.request_repaint_after(Duration::from_millis(100));
    }
}
