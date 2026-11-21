mod auth;
mod logs;
mod overview;
mod policy;
mod routing;
mod settings;

use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::{Align, Button, Color32, Layout, RichText, ScrollArea};
use zeroize::Zeroize;

use crate::config::AppConfig;
use crate::core::models::{
    AuthStatus, DaemonSnapshot, LanguagePreference, RuleTarget, TwoFactorChallenge,
    TwoFactorProvider,
};
use crate::i18n::Text;
use crate::ipc::client;
use crate::ipc::protocol::{IpcRequest, IpcResponse};
use crate::ui::{build_window_icon, pill_badge, theme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tab {
    Overview,
    Policy,
    Logs,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PolicySubTab {
    Rules,
    HostRouting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LoginMethod {
    MasterPassword,
    ApiKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RuleListKind {
    Whitelist,
    Blacklist,
}

struct AsyncResult {
    response: Result<IpcResponse, String>,
    notice: Option<String>,
}

pub fn run() -> Result<(), String> {
    let initial_snapshot = match client::send(&IpcRequest::GetSnapshot)? {
        IpcResponse::Snapshot(snap) => *snap,
        IpcResponse::Error(e) => return Err(e),
        _ => return Err("Unexpected response from daemon".to_string()),
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([620.0, 680.0])
            .with_min_inner_size([520.0, 560.0])
            .with_icon(build_window_icon()),
        ..Default::default()
    };

    eframe::run_native(
        "Bitwarden SSH Agent",
        options,
        Box::new(move |cc| {
            theme::configure_base_style(&cc.egui_ctx);
            theme::apply_theme_preference(&cc.egui_ctx, initial_snapshot.config.theme);
            Ok(Box::new(MainWindowApp::new(initial_snapshot)))
        }),
    )
    .map_err(|e| format!("Failed to start main window: {e}"))
}

pub(super) struct MainWindowApp {
    pub(super) snapshot: DaemonSnapshot,
    pub(super) active_tab: Tab,
    pub(super) policy_sub_tab: PolicySubTab,
    pub(super) busy: bool,
    pending_rx: Option<Receiver<AsyncResult>>,
    last_poll: Instant,
    pub(super) login_method: LoginMethod,
    pub(super) server_url: String,
    pub(super) email: String,
    pub(super) password: String,
    pub(super) api_client_id: String,
    pub(super) api_client_secret: String,
    pub(super) two_factor_challenge: Option<TwoFactorChallenge>,
    pub(super) two_factor_provider: TwoFactorProvider,
    pub(super) two_factor_token: String,
    pub(super) two_factor_remember: bool,
    pub(super) new_device_verification: bool,
    pub(super) new_device_otp: String,
    pub(super) error_banner: Option<String>,
    info_banner: Option<(String, Instant)>,
    pub(super) new_rule_list: RuleListKind,
    pub(super) new_rule_target: RuleTarget,
    pub(super) new_rule_pattern: String,
    pub(super) new_rule_note: String,
    pub(super) new_route_host: String,
    pub(super) new_route_key_fp: String,
    pub(super) new_route_note: String,
    pub(super) editing_route_id: Option<String>,
    pub(super) edit_route_host: String,
    pub(super) edit_route_key_fp: String,
    pub(super) edit_route_note: String,
    pub(super) route_test_query: String,
    pub(super) agent_pipe_draft: String,
}

impl Drop for MainWindowApp {
    fn drop(&mut self) {
        self.clear_auth_secrets();
    }
}

impl MainWindowApp {
    fn new(snapshot: DaemonSnapshot) -> Self {
        let server_url = snapshot.config.server_url.clone();
        let email = snapshot.config.last_email.clone();
        let agent_pipe_draft = snapshot.config.agent_pipe_name.clone();
        let default_key_fp = snapshot
            .keys
            .first()
            .map(|k| k.fingerprint.clone())
            .unwrap_or_default();

        Self {
            snapshot,
            active_tab: Tab::Overview,
            policy_sub_tab: PolicySubTab::Rules,
            busy: false,
            pending_rx: None,
            last_poll: Instant::now(),
            login_method: LoginMethod::MasterPassword,
            server_url,
            email,
            password: String::new(),
            api_client_id: String::new(),
            api_client_secret: String::new(),
            two_factor_challenge: None,
            two_factor_provider: TwoFactorProvider::Authenticator,
            two_factor_token: String::new(),
            two_factor_remember: true,
            new_device_verification: false,
            new_device_otp: String::new(),
            error_banner: None,
            info_banner: None,
            new_rule_list: RuleListKind::Whitelist,
            new_rule_target: RuleTarget::ProcessName,
            new_rule_pattern: String::new(),
            new_rule_note: String::new(),
            new_route_host: String::new(),
            new_route_key_fp: default_key_fp,
            new_route_note: String::new(),
            editing_route_id: None,
            edit_route_host: String::new(),
            edit_route_key_fp: String::new(),
            edit_route_note: String::new(),
            route_test_query: String::new(),
            agent_pipe_draft,
        }
    }

    pub(super) fn clear_auth_secrets(&mut self) {
        self.password.zeroize();
        self.api_client_secret.zeroize();
        self.two_factor_token.zeroize();
        self.new_device_otp.zeroize();
    }

    pub(super) fn set_info(&mut self, msg: impl Into<String>) {
        self.error_banner = None;
        self.info_banner = Some((msg.into(), Instant::now()));
    }

    pub(super) fn send_async(&mut self, req: IpcRequest, notice: Option<String>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.error_banner = None;
        let (tx, rx) = mpsc::channel();
        self.pending_rx = Some(rx);
        thread::spawn(move || {
            let response = client::send(&req);
            let _ = tx.send(AsyncResult { response, notice });
        });
    }

    pub(super) fn send_quick_config(&mut self, ctx: &egui::Context, cfg: AppConfig) {
        theme::apply_theme_preference(ctx, cfg.theme);
        match client::send(&IpcRequest::UpdateConfig(cfg)) {
            Ok(IpcResponse::Snapshot(snap)) => {
                self.agent_pipe_draft = snap.config.agent_pipe_name.clone();
                self.snapshot = *snap;
                self.error_banner = None;
            }
            Ok(IpcResponse::Error(e)) | Err(e) => {
                self.error_banner = Some(e);
            }
            _ => {}
        }
    }

    fn refresh_snapshot_now(&mut self, ctx: &egui::Context) {
        match client::send(&IpcRequest::GetSnapshot) {
            Ok(IpcResponse::Snapshot(snap)) => {
                if snap.config.theme != self.snapshot.config.theme {
                    theme::apply_theme_preference(ctx, snap.config.theme);
                }
                self.snapshot = *snap;
            }
            Err(_) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            _ => {}
        }
    }

    fn poll_async(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.pending_rx
            && let Ok(res) = rx.try_recv()
        {
            self.busy = false;
            self.pending_rx = None;
            let text = Text::new(self.snapshot.config.language);

            match res.response {
                Ok(IpcResponse::Snapshot(snap)) => {
                    theme::apply_theme_preference(ctx, snap.config.theme);
                    self.agent_pipe_draft = snap.config.agent_pipe_name.clone();
                    self.snapshot = *snap;
                    self.clear_auth_secrets();
                    self.two_factor_challenge = None;
                    self.new_device_verification = false;
                    if let Some(n) = res.notice {
                        self.set_info(n);
                    }
                }
                Ok(IpcResponse::TwoFactorRequired(challenge)) => {
                    self.new_device_verification = false;
                    if let Some(first) = challenge.providers.first().copied() {
                        self.two_factor_provider = first;
                    }
                    self.set_info(text.t(
                        "账号已开启两步验证，请输入验证码后重新点击登录（如使用邮箱 2FA 可点击下方发送邮件）",
                        "Two-step login required. Enter your code below and submit again.",
                    ));
                    self.two_factor_challenge = Some(challenge);
                }
                Ok(IpcResponse::NewDeviceVerificationRequired { .. }) => {
                    self.two_factor_challenge = None;
                    self.new_device_verification = true;
                    self.set_info(text.t(
                        "Bitwarden 已向您的邮箱发送新设备验证码，请查收邮件并在下方输入",
                        "Bitwarden sent a New Device verification code to your email. Enter it below.",
                    ));
                }
                Ok(IpcResponse::Ok) => {
                    if let Some(n) = res.notice {
                        self.set_info(n);
                    }
                    self.refresh_snapshot_now(ctx);
                }
                Ok(IpcResponse::Error(e)) | Err(e) => {
                    self.error_banner = Some(e);
                }
                _ => {}
            }
        }

        if let Some((_, ts)) = &self.info_banner
            && ts.elapsed() > Duration::from_secs(6)
        {
            self.info_banner = None;
        }

        if !self.busy && self.last_poll.elapsed() >= Duration::from_secs(1) {
            self.last_poll = Instant::now();
            self.refresh_snapshot_now(ctx);
        }
    }
}

impl eframe::App for MainWindowApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_async(&ctx);

        let text = Text::new(self.snapshot.config.language);

        egui::Panel::top("top_header")
            .frame(
                egui::Frame::NONE
                    .fill(ui.visuals().window_fill)
                    .stroke(egui::Stroke::new(
                        1.0,
                        ui.visuals().widgets.noninteractive.bg_stroke.color,
                    ))
                    .inner_margin(egui::Margin::symmetric(16, 10)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    pill_badge(ui, "BW", theme::accent(ui));
                    ui.label(RichText::new(text.app_title()).size(16.0).strong());

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let next_lang = match text.lang {
                            crate::i18n::Lang::Zh => LanguagePreference::EnUs,
                            crate::i18n::Lang::En => LanguagePreference::ZhCn,
                        };
                        let lang_btn_label = match text.lang {
                            crate::i18n::Lang::Zh => "EN",
                            crate::i18n::Lang::En => "中文",
                        };
                        if ui
                            .add(Button::new(RichText::new(lang_btn_label).size(11.5)).small())
                            .clicked()
                        {
                            let mut cfg = self.snapshot.config.clone();
                            cfg.language = next_lang;
                            self.send_quick_config(&ctx, cfg);
                        }

                        match &self.snapshot.auth_status {
                            AuthStatus::LoggedOut => {
                                pill_badge(
                                    ui,
                                    text.t("未登录", "Signed Out"),
                                    theme::muted_text(ui),
                                );
                            }
                            AuthStatus::Locked { .. } => {
                                pill_badge(ui, text.t("已锁定", "Locked"), theme::warning(ui));
                            }
                            AuthStatus::Unlocked { .. } => {
                                if self.snapshot.agent_paused {
                                    pill_badge(ui, text.t("已暂停", "Paused"), theme::warning(ui));
                                } else {
                                    pill_badge(
                                        ui,
                                        text.t("代理运行中", "Active"),
                                        theme::success(ui),
                                    );
                                }
                            }
                        }

                        if self.busy {
                            ui.spinner();
                        }
                    });
                });

                if self.snapshot.auth_status.is_unlocked() {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        let tabs = [
                            (Tab::Overview, text.t("概览与密钥", "Overview & Keys")),
                            (Tab::Policy, text.t("策略与路由", "Policy & Routing")),
                            (Tab::Logs, text.t("签名记录", "Activity Log")),
                            (Tab::Settings, text.t("设置", "Settings")),
                        ];
                        for (tab, label) in tabs {
                            let selected = self.active_tab == tab;
                            if ui
                                .selectable_label(selected, RichText::new(label).size(13.0))
                                .clicked()
                            {
                                self.active_tab = tab;
                            }
                        }
                    });
                }
            });

        let central_frame = egui::Frame::NONE
            .fill(ui.visuals().panel_fill)
            .inner_margin(egui::Margin::same(0));

        egui::CentralPanel::default()
            .frame(central_frame)
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Frame::NONE
                            .inner_margin(egui::Margin::symmetric(16, 12))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());

                                if let Some(err) = self.error_banner.clone() {
                                    egui::Frame::NONE
                                        .fill(Color32::from_rgba_unmultiplied(220, 38, 38, 28))
                                        .corner_radius(egui::CornerRadius::same(8))
                                        .inner_margin(egui::Margin::same(10))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new(&err)
                                                        .color(theme::danger(ui))
                                                        .size(12.5),
                                                );
                                                ui.with_layout(
                                                    Layout::right_to_left(Align::Center),
                                                    |ui| {
                                                        if ui.small_button("×").clicked() {
                                                            self.error_banner = None;
                                                        }
                                                    },
                                                );
                                            });
                                        });
                                    ui.add_space(8.0);
                                } else if let Some((info, _)) = self.info_banner.clone() {
                                    egui::Frame::NONE
                                        .fill(Color32::from_rgba_unmultiplied(23, 93, 220, 26))
                                        .corner_radius(egui::CornerRadius::same(8))
                                        .inner_margin(egui::Margin::same(10))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.label(
                                                RichText::new(&info)
                                                    .color(theme::accent(ui))
                                                    .size(12.5),
                                            );
                                        });
                                    ui.add_space(8.0);
                                }

                                match self.snapshot.auth_status.clone() {
                                    AuthStatus::LoggedOut => self.render_login_view(ui, text),
                                    AuthStatus::Locked { email, server_url } => {
                                        self.render_locked_view(ui, text, &email, &server_url);
                                    }
                                    AuthStatus::Unlocked { email, server_url } => {
                                        match self.active_tab {
                                            Tab::Overview => self.render_overview_tab(
                                                ui,
                                                &ctx,
                                                text,
                                                &email,
                                                &server_url,
                                            ),
                                            Tab::Policy => {
                                                self.render_policy_tab(ui, &ctx, text)
                                            }
                                            Tab::Logs => self.render_logs_tab(ui, text),
                                            Tab::Settings => {
                                                self.render_settings_tab(ui, &ctx, text)
                                            }
                                        }
                                    }
                                }
                                ui.add_space(8.0);
                            });
                    });
            });

        ctx.output_mut(|o| {
            if o.ime
                .as_ref()
                .is_some_and(|ime| ime.purpose == egui::IMEPurpose::Password)
            {
                o.ime = None;
            }
        });

        ctx.request_repaint_after(Duration::from_millis(if self.busy { 60 } else { 500 }));
    }
}
