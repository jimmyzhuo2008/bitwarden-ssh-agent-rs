use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{Local, Utc};
use eframe::egui;
use egui::{Align, Button, Color32, ComboBox, Layout, RichText, ScrollArea, TextEdit, Ui, Vec2};

use crate::agent::AgentServerStatus;
use crate::config::AppConfig;
use crate::core::models::{
    AccessRule, ApprovalMode, AuthStatus, DaemonSnapshot, LanguagePreference, RuleTarget,
    SyncStatus, ThemePreference, TwoFactorChallenge, TwoFactorProvider,
};
use crate::core::policy::key_rule_status;
use crate::i18n::Text;
use crate::ipc::client;
use crate::ipc::protocol::{IpcRequest, IpcResponse};
use crate::ui::{
    build_window_icon, inset_box, pill_badge, section_card, segment_button, setting_row,
    short_fingerprint, theme,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Policy,
    Logs,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginMethod {
    MasterPassword,
    ApiKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleListKind {
    Whitelist,
    Blacklist,
}

struct AsyncResult {
    response: Result<IpcResponse, String>,
    notice: Option<String>,
}

pub fn run() -> Result<(), String> {
    let initial_snapshot = match client::send(&IpcRequest::GetSnapshot)? {
        IpcResponse::Snapshot(snap) => snap,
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

struct MainWindowApp {
    snapshot: DaemonSnapshot,
    active_tab: Tab,
    busy: bool,
    pending_rx: Option<Receiver<AsyncResult>>,
    last_poll: Instant,

    // Auth inputs
    login_method: LoginMethod,
    server_url: String,
    email: String,
    password: String,
    api_client_id: String,
    api_client_secret: String,
    two_factor_challenge: Option<TwoFactorChallenge>,
    two_factor_provider: TwoFactorProvider,
    two_factor_token: String,
    two_factor_remember: bool,
    new_device_verification: bool,
    new_device_otp: String,

    error_banner: Option<String>,
    info_banner: Option<(String, Instant)>,

    // Rule editor inputs
    new_rule_list: RuleListKind,
    new_rule_target: RuleTarget,
    new_rule_pattern: String,
    new_rule_note: String,

    // Agent pipe/socket draft in Settings
    agent_pipe_draft: String,
}

impl MainWindowApp {
    fn new(snapshot: DaemonSnapshot) -> Self {
        let server_url = snapshot.config.server_url.clone();
        let email = snapshot.config.last_email.clone();
        let agent_pipe_draft = snapshot.config.agent_pipe_name.clone();

        Self {
            snapshot,
            active_tab: Tab::Overview,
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
            agent_pipe_draft,
        }
    }

    fn set_info(&mut self, msg: impl Into<String>) {
        self.error_banner = None;
        self.info_banner = Some((msg.into(), Instant::now()));
    }

    fn send_async(&mut self, req: IpcRequest, notice: Option<String>) {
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

    fn send_quick_config(&mut self, ctx: &egui::Context, cfg: AppConfig) {
        theme::apply_theme_preference(ctx, cfg.theme);
        match client::send(&IpcRequest::UpdateConfig(cfg)) {
            Ok(IpcResponse::Snapshot(snap)) => {
                self.agent_pipe_draft = snap.config.agent_pipe_name.clone();
                self.snapshot = snap;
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
                self.snapshot = snap;
            }
            Err(_) => {
                // Background daemon exited — close foreground window automatically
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
                    self.snapshot = snap;
                    self.password.clear();
                    self.api_client_secret.clear();
                    self.two_factor_challenge = None;
                    self.two_factor_token.clear();
                    self.new_device_verification = false;
                    self.new_device_otp.clear();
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

        // Top Header Bar (symmetric 16px horizontal margin matching CentralPanel)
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
                            (Tab::Policy, text.t("策略与黑白名单", "Policy & Rules")),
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

        // Zero outer margin on CentralPanel so ScrollArea spans the full window width
        // and the scrollbar hugs the right window edge (3px gap), while content uses symmetric 16px margins.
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

        // Disable OS IME when any password input is focused so passwords default to English ASCII input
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

impl MainWindowApp {
    fn render_login_view(&mut self, ui: &mut Ui, text: Text) {
        ui.add_space(10.0);
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new(text.t("连接 Bitwarden Vault", "Connect to Bitwarden Vault"))
                    .size(20.0)
                    .strong(),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(text.t(
                    "零知识本地解密 SSH 密钥（支持 PBKDF2 / Argon2id / 2FA / 组织密钥 / 自建服务）",
                    "Zero-knowledge local SSH key decryption (PBKDF2 / Argon2id / 2FA / Org Keys / Self-Hosted)",
                ))
                .size(12.0)
                .color(theme::muted_text(ui)),
            );
        });

        ui.add_space(14.0);

        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                if ui
                    .selectable_label(
                        self.login_method == LoginMethod::MasterPassword,
                        RichText::new(text.t(
                            "邮箱 + 主密码 (支持 2FA)",
                            "Email + Master Password (2FA)",
                        ))
                        .strong(),
                    )
                    .clicked()
                {
                    self.login_method = LoginMethod::MasterPassword;
                    self.error_banner = None;
                }
                if ui
                    .selectable_label(
                        self.login_method == LoginMethod::ApiKey,
                        RichText::new("Personal API Key").strong(),
                    )
                    .clicked()
                {
                    self.login_method = LoginMethod::ApiKey;
                    self.two_factor_challenge = None;
                    self.new_device_verification = false;
                    self.error_banner = None;
                }
            });

            ui.separator();

            ui.label(RichText::new(text.t("服务器地址", "Server Region / URL")).strong());
            ui.horizontal(|ui| {
                for (label, url) in [
                    ("bitwarden.com", "https://vault.bitwarden.com"),
                    ("bitwarden.eu", "https://vault.bitwarden.eu"),
                ] {
                    let selected = self.server_url == url;
                    if ui.selectable_label(selected, label).clicked() {
                        self.server_url = url.to_string();
                    }
                }
                ui.label(
                    RichText::new(text.t(
                        "或输入自建 Vaultwarden/Bitwarden 域名",
                        "or custom self-hosted URL",
                    ))
                    .size(11.0)
                    .color(theme::muted_text(ui)),
                );
            });
            ui.add(
                TextEdit::singleline(&mut self.server_url)
                    .desired_width(f32::INFINITY)
                    .hint_text("https://vault.bitwarden.com"),
            );

            ui.add_space(8.0);

            match self.login_method {
                LoginMethod::MasterPassword => {
                    ui.label(RichText::new(text.t("邮箱地址", "Email Address")).strong());
                    ui.add(
                        TextEdit::singleline(&mut self.email)
                            .desired_width(f32::INFINITY)
                            .hint_text("you@example.com"),
                    );

                    ui.add_space(8.0);
                    ui.label(RichText::new(text.t("主密码", "Master Password")).strong());
                    let pw_resp = ui.add(
                        TextEdit::singleline(&mut self.password)
                            .password(true)
                            .desired_width(f32::INFINITY)
                            .hint_text(text.t(
                                "主密码仅在本地计算密钥，不会明文发送至服务器",
                                "Derived locally; never transmitted in plaintext",
                            )),
                    );

                    // Dynamic New Device Email Verification Section (Bitwarden NDLP)
                    let mut otp_enter = false;
                    if self.new_device_verification {
                        ui.add_space(10.0);
                        egui::Frame::NONE
                            .fill(Color32::from_rgba_unmultiplied(23, 93, 220, 22))
                            .corner_radius(egui::CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(text.t(
                                            "新设备邮箱验证 (New Device Verification)",
                                            "New Device Email Verification",
                                        ))
                                        .strong()
                                        .color(theme::accent(ui)),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui
                                            .add_enabled(
                                                !self.busy,
                                                Button::new(text.t("重新发送邮件", "Resend Email"))
                                                    .small(),
                                            )
                                            .clicked()
                                        {
                                            self.send_async(
                                                IpcRequest::LoginPassword {
                                                    server_url: self.server_url.clone(),
                                                    email: self.email.clone(),
                                                    password: self.password.clone(),
                                                    two_factor_provider: None,
                                                    two_factor_token: None,
                                                    two_factor_remember: false,
                                                    new_device_otp: None,
                                                },
                                                None,
                                            );
                                        }
                                    });
                                });
                                ui.label(
                                    RichText::new(text.t(
                                        "请查收 Bitwarden 发往您邮箱的 8 位一次性验证码并填写在下方：",
                                        "Check your email for the one-time verification code from Bitwarden:",
                                    ))
                                    .size(11.5)
                                    .color(theme::muted_text(ui)),
                                );
                                ui.add_space(4.0);
                                let otp_resp = ui.add(
                                    TextEdit::singleline(&mut self.new_device_otp)
                                        .desired_width(f32::INFINITY)
                                        .hint_text(text.t(
                                            "输入邮箱收到的 8 位验证码",
                                            "Enter email verification code",
                                        )),
                                );
                                otp_enter = otp_resp.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            });
                    }

                    // Dynamic Two-Factor Section when requested by Bitwarden
                    let mut tf_enter = false;
                    if let Some(challenge) = self.two_factor_challenge.clone() {
                        ui.add_space(10.0);
                        egui::Frame::NONE
                            .fill(Color32::from_rgba_unmultiplied(23, 93, 220, 22))
                            .corner_radius(egui::CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(
                                        text.t("两步验证 (2FA)", "Two-Step Verification (2FA)"),
                                    )
                                    .strong()
                                    .color(theme::accent(ui)),
                                );
                                ui.add_space(4.0);
                                ui.horizontal(|ui| {
                                    ui.label(text.t("验证方式:", "Provider:"));
                                    ComboBox::from_id_salt("tf_provider_combo")
                                        .selected_text(
                                            text.two_factor_provider_label(self.two_factor_provider),
                                        )
                                        .show_ui(ui, |ui| {
                                            for p in &challenge.providers {
                                                ui.selectable_value(
                                                    &mut self.two_factor_provider,
                                                    *p,
                                                    text.two_factor_provider_label(*p),
                                                );
                                            }
                                        });

                                    if self.two_factor_provider == TwoFactorProvider::Email
                                        && ui
                                            .add_enabled(
                                                !self.busy,
                                                Button::new(
                                                    text.t("发送邮箱验证码", "Send Email Code"),
                                                )
                                                .small(),
                                            )
                                            .clicked()
                                    {
                                        self.send_async(
                                            IpcRequest::SendTwoFactorEmail {
                                                server_url: self.server_url.clone(),
                                                email: self.email.clone(),
                                                password: self.password.clone(),
                                            },
                                            Some(
                                                text.t(
                                                    "邮箱验证码已发送，请查收邮件",
                                                    "Verification code sent to your email",
                                                )
                                                .to_string(),
                                            ),
                                        );
                                    }
                                });
                                ui.add_space(4.0);
                                let tf_resp = ui.add(
                                    TextEdit::singleline(&mut self.two_factor_token)
                                        .desired_width(f32::INFINITY)
                                        .hint_text(
                                            text.t("输入 6 位或 8 位验证码", "Enter verification code"),
                                        ),
                                );
                                tf_enter = tf_resp.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                ui.checkbox(
                                    &mut self.two_factor_remember,
                                    text.t("记住此设备", "Remember this device"),
                                );
                            });
                    }

                    ui.add_space(12.0);
                    let submit_enter = (pw_resp.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                        || otp_enter
                        || tf_enter;

                    let btn_label = if self.new_device_verification {
                        text.t("提交邮箱验证码并登录", "Verify Email Code & Sign In")
                    } else if self.two_factor_challenge.is_some() {
                        text.t("提交验证码并登录", "Verify 2FA & Sign In")
                    } else {
                        text.t("登录并同步 SSH 密钥", "Sign In & Sync Keys")
                    };
                    let login_btn = Button::new(
                        RichText::new(btn_label).strong().color(Color32::WHITE),
                    )
                    .fill(theme::BW_BLUE)
                    .min_size(Vec2::new(ui.available_width(), 36.0));

                    if (ui.add_enabled(!self.busy, login_btn).clicked() || submit_enter)
                        && !self.busy
                    {
                        let (tf_provider, tf_token) = if self.two_factor_challenge.is_some() {
                            (
                                Some(self.two_factor_provider.code()),
                                Some(self.two_factor_token.clone()),
                            )
                        } else {
                            (None, None)
                        };
                        let nd_otp = if self.new_device_verification
                            && !self.new_device_otp.trim().is_empty()
                        {
                            Some(self.new_device_otp.trim().to_string())
                        } else {
                            None
                        };
                        self.send_async(
                            IpcRequest::LoginPassword {
                                server_url: self.server_url.clone(),
                                email: self.email.clone(),
                                password: self.password.clone(),
                                two_factor_provider: tf_provider,
                                two_factor_token: tf_token,
                                two_factor_remember: self.two_factor_remember,
                                new_device_otp: nd_otp,
                            },
                            Some(
                                text.t(
                                    "Bitwarden 登录并同步 SSH 密钥成功",
                                    "Signed in to Bitwarden and synced SSH keys",
                                )
                                .to_string(),
                            ),
                        );
                    }
                }

                LoginMethod::ApiKey => {
                    ui.label(
                        RichText::new(text.t(
                            "在 Bitwarden Web -> 账号设置 -> 安全 -> 密钥 -> 查看 API 密钥获取（适合已启用 WebAuthn / Passkey / SSO 的账号）",
                            "Get your Personal API Key from Bitwarden Web -> Account Settings -> Security -> Keys (ideal for Passkey/WebAuthn/SSO).",
                        ))
                        .size(11.5)
                        .color(theme::muted_text(ui)),
                    );
                    ui.add_space(6.0);

                    ui.label(RichText::new("Client ID").strong());
                    ui.add(
                        TextEdit::singleline(&mut self.api_client_id)
                            .desired_width(f32::INFINITY)
                            .hint_text("user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"),
                    );

                    ui.add_space(6.0);
                    ui.label(RichText::new("Client Secret").strong());
                    ui.add(
                        TextEdit::singleline(&mut self.api_client_secret)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );

                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(text.t(
                            "主密码（仅用于本地解密保险库）",
                            "Master Password (Local Vault Decryption Only)",
                        ))
                        .strong(),
                    );
                    ui.add(
                        TextEdit::singleline(&mut self.password)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );

                    ui.add_space(12.0);
                    let login_btn = Button::new(
                        RichText::new(text.t("使用 API Key 登录并同步", "Sign In with API Key"))
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(theme::BW_BLUE)
                    .min_size(Vec2::new(ui.available_width(), 36.0));

                    if ui.add_enabled(!self.busy, login_btn).clicked() {
                        self.send_async(
                            IpcRequest::LoginApiKey {
                                server_url: self.server_url.clone(),
                                client_id: self.api_client_id.clone(),
                                client_secret: self.api_client_secret.clone(),
                                master_password: self.password.clone(),
                            },
                            Some(
                                text.t(
                                    "Bitwarden API Key 登录并同步成功",
                                    "Signed in via Bitwarden API Key and synced",
                                )
                                .to_string(),
                            ),
                        );
                    }
                }
            }
        });
    }

    fn render_locked_view(&mut self, ui: &mut Ui, text: Text, email: &str, server_url: &str) {
        ui.add_space(32.0);
        section_card(ui, |ui| {
            ui.vertical_centered(|ui| {
                pill_badge(
                    ui,
                    text.t("保险库已锁定（内存密钥已清零）", "Vault Locked (Keys Zeroized)"),
                    theme::warning(ui),
                );
                ui.add_space(8.0);
                ui.label(RichText::new(email).size(16.0).strong());
                ui.label(
                    RichText::new(server_url)
                        .size(12.0)
                        .color(theme::muted_text(ui)),
                );
            });

            ui.add_space(14.0);
            ui.label(
                RichText::new(text.t("输入主密码解锁", "Enter Master Password to Unlock"))
                    .strong(),
            );
            let pw_resp = ui.add(
                TextEdit::singleline(&mut self.password)
                    .password(true)
                    .desired_width(f32::INFINITY),
            );
            let enter = pw_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let unlock_btn = Button::new(
                    RichText::new(text.t("解锁并同步", "Unlock & Sync"))
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(theme::BW_BLUE)
                .min_size(Vec2::new(124.0, 32.0));

                if (ui.add_enabled(!self.busy, unlock_btn).clicked() || enter) && !self.busy {
                    self.send_async(
                        IpcRequest::Unlock {
                            password: self.password.clone(),
                        },
                        Some(text.t("保险库已解锁", "Vault unlocked").to_string()),
                    );
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            Button::new(
                                RichText::new(text.t("退出登录", "Sign Out"))
                                    .color(theme::danger(ui)),
                            )
                            .frame(false),
                        )
                        .clicked()
                    {
                        self.send_async(IpcRequest::Logout, None);
                    }
                });
            });
        });
    }

    fn render_overview_tab(
        &mut self,
        ui: &mut Ui,
        ctx: &egui::Context,
        text: Text,
        email: &str,
        server_url: &str,
    ) {
        // 1. Account, Agent Server & Sync Status Card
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

            // Real SSH Agent Server Status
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

        // 2. Read-only Synced SSH Keys List
        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        text.t("已同步的 SSH 密钥", "Synced SSH Keys"),
                        self.snapshot.keys.len()
                    ))
                    .size(14.5)
                    .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill_badge(
                        ui,
                        text.t("只读 · Web 端管理", "Read-only · Managed on Web"),
                        theme::muted_text(ui),
                    );
                });
            });
            ui.add_space(6.0);

            if self.snapshot.keys.is_empty() {
                inset_box(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(text.t(
                                "未在 Bitwarden 保险库中发现 SSH 密钥条目。请在 Bitwarden Web 端添加 SSH Key 后点击「立即同步」。",
                                "No SSH Key items found in your Bitwarden vault. Add SSH keys in Bitwarden Web Vault and click 'Sync Now'.",
                            ))
                            .size(12.0)
                            .color(theme::muted_text(ui)),
                        );
                    });
                });
            } else {
                let keys = self.snapshot.keys.clone();
                let cfg = self.snapshot.config.clone();
                for (idx, key) in keys.iter().enumerate() {
                    if idx > 0 {
                        ui.add_space(6.0);
                    }
                    let (in_white, in_black) = key_rule_status(&cfg, &key.fingerprint, &key.name);
                    inset_box(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&key.name).size(13.5).strong());
                                    pill_badge(ui, &key.key_type, theme::accent(ui));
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
                            });
                        });
                    });
                }
            }
        });
    }

    fn render_policy_tab(&mut self, ui: &mut Ui, ctx: &egui::Context, text: Text) {
        let mut cfg = self.snapshot.config.clone();
        let mut cfg_changed = false;

        // 1. Approval Mode Card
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

        // 2. Add Whitelist / Blacklist Rule Card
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

            // Row 1: Rule List (Segmented) + Match Target (Aligned right)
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

            // Row 2: Full-width Pattern Input + contextual quick-fill chips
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

            // Row 3: Fixed single-row height right-to-left layout keeps button flush with card edge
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

        // 3. Whitelist Card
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

        // 4. Blacklist Card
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

        // 5. Session Approvals Cache Card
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
                inset_box(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(
                                text.t("当前无活跃会话缓存", "No active session cache entries"),
                            )
                            .size(12.0)
                            .color(theme::muted_text(ui)),
                        );
                    });
                });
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

    fn render_logs_tab(&mut self, ui: &mut Ui, text: Text) {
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
                inset_box(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(text.t(
                                "暂无签名记录。使用 ssh / git 认证后会在此记录。",
                                "No activity yet. SSH/Git signing requests will be logged here.",
                            ))
                            .size(12.0)
                            .color(theme::muted_text(ui)),
                        );
                    });
                });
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

    fn render_settings_tab(&mut self, ui: &mut Ui, ctx: &egui::Context, text: Text) {
        let mut cfg = self.snapshot.config.clone();
        let mut cfg_changed = false;

        // 1. Appearance & Language Card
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

        // 2. SSH Agent Endpoint Card
        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(text.t("SSH Agent 监听端点", "SSH Agent Endpoint"))
                        .size(14.5)
                        .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    match &self.snapshot.agent_status {
                        AgentServerStatus::Listening { .. } => {
                            pill_badge(ui, text.t("监听正常", "Listening"), theme::success(ui));
                        }
                        AgentServerStatus::Error { .. } => {
                            pill_badge(ui, text.t("绑定失败", "Bind Error"), theme::danger(ui));
                        }
                        AgentServerStatus::Starting => {
                            pill_badge(ui, text.t("启动中", "Starting"), theme::muted_text(ui));
                        }
                    }
                });
            });
            ui.add_space(2.0);
            ui.label(
                RichText::new(text.t(
                    "Windows 默认使用 openssh-ssh-agent（\\\\.\\pipe\\openssh-ssh-agent）；如已被系统自带服务占用，可切换至 bw-ssh-agent。",
                    "Windows defaults to openssh-ssh-agent (\\\\.\\pipe\\openssh-ssh-agent). Use bw-ssh-agent if Windows' built-in service is active.",
                ))
                .size(11.5)
                .color(theme::muted_text(ui)),
            );

            ui.add_space(8.0);

            // Fixed single-row height right-to-left layout keeps Apply button flush with card edge
            let row_w = ui.available_width();
            ui.allocate_ui_with_layout(
                Vec2::new(row_w, 30.0),
                Layout::right_to_left(Align::Center),
                |ui| {
                    let apply_btn = Button::new(
                        RichText::new(text.t("应用并重启监听", "Apply & Rebind"))
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(theme::BW_BLUE)
                    .min_size(Vec2::new(122.0, 28.0));

                    let clicked = ui.add(apply_btn).clicked();
                    let resp = ui.add(
                        TextEdit::singleline(&mut self.agent_pipe_draft)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(ui.available_width()),
                    );
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

                    if (clicked || enter) && !self.agent_pipe_draft.trim().is_empty() {
                        cfg.agent_pipe_name = self.agent_pipe_draft.trim().to_string();
                        cfg_changed = true;
                    }
                },
            );

            #[cfg(target_os = "windows")]
            {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(text.t("快捷预设:", "Presets:"))
                            .size(11.5)
                            .color(theme::muted_text(ui)),
                    );
                    if ui
                        .small_button(
                            text.t("openssh-ssh-agent (默认)", "openssh-ssh-agent (default)"),
                        )
                        .clicked()
                    {
                        self.agent_pipe_draft = "openssh-ssh-agent".to_string();
                        cfg.agent_pipe_name = self.agent_pipe_draft.clone();
                        cfg_changed = true;
                    }
                    if ui
                        .small_button(text.t("bw-ssh-agent (独立管道)", "bw-ssh-agent (isolated)"))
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

        // 3. Background Sync & System Card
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
                inset_box(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(text.t("本地配置文件", "Config File"))
                                    .size(11.0)
                                    .color(theme::muted_text(ui)),
                            );
                            ui.label(RichText::new(&path_str).monospace().size(11.0));
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button(text.t("复制路径", "Copy Path")).clicked() {
                                ui.ctx().copy_text(path_str.clone());
                                self.set_info(text.t("已复制配置文件路径", "Copied config file path"));
                            }
                        });
                    });
                });
            }
        });

        ui.add_space(10.0);

        // 4. Daemon Control Card
        section_card(ui, |ui| {
            setting_row(
                ui,
                text.t("退出后台守护进程", "Quit Background Daemon"),
                text.t(
                    "彻底停止系统托盘、SSH Agent 监听与后台定时同步",
                    "Stop the system tray, SSH Agent listener, and background sync",
                ),
                |ui| {
                    let quit_btn = Button::new(
                        RichText::new(text.t("退出守护进程", "Quit Daemon"))
                            .strong()
                            .color(theme::danger(ui)),
                    )
                    .stroke(egui::Stroke::new(1.0, theme::danger(ui)))
                    .fill(Color32::from_rgba_unmultiplied(220, 38, 38, 18))
                    .min_size(Vec2::new(118.0, 30.0));
                    if ui.add(quit_btn).clicked() {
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

fn render_rule_list(
    ui: &mut Ui,
    text: Text,
    rules: &mut Vec<AccessRule>,
    empty_hint: &str,
) -> bool {
    let mut changed = false;
    if rules.is_empty() {
        inset_box(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new(empty_hint)
                        .size(12.0)
                        .color(theme::muted_text(ui)),
                );
            });
        });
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
                    if !rule.note.is_empty() {
                        ui.label(
                            RichText::new(&rule.note)
                                .size(11.5)
                                .color(theme::muted_text(ui)),
                        );
                    }
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let del_btn = Button::new(
                        RichText::new(text.t("删除", "Remove"))
                            .size(11.5)
                            .color(theme::danger(ui)),
                    )
                    .fill(Color32::from_rgba_unmultiplied(220, 38, 38, 16))
                    .stroke(egui::Stroke::new(
                        1.0,
                        Color32::from_rgba_unmultiplied(220, 38, 38, 60),
                    ));
                    if ui.add(del_btn).clicked() {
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
