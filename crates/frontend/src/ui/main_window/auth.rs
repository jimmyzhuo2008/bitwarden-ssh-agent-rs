use egui::{Color32, ComboBox, RichText, Stroke, TextEdit, Ui, Vec2};

use bw_ssh_agent_shared::ipc::protocol::IpcRequest;
use bw_ssh_agent_shared::models::TwoFactorProvider;

use crate::i18n::Text;
use crate::ui::layout::flex_split;
use crate::ui::{
    danger_outline_button_sized, outline_action_button, pill_badge, primary_button, section_card,
    segment_button, theme,
};

use super::{LoginMethod, MainWindowApp};

impl MainWindowApp {
    pub(super) fn render_login_view(&mut self, ui: &mut Ui, text: Text) {
        ui.add_space(10.0);
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new(text.t("连接 Bitwarden Vault", "Connect to Bitwarden Vault"))
                    .size(20.0)
                    .strong(),
            );
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(text.t(
                        "零知识本地解密 SSH 密钥（支持 PBKDF2 / Argon2id / 2FA / 组织密钥 / 自建服务）",
                        "Zero-knowledge local SSH key decryption (PBKDF2 / Argon2id / 2FA / Org Keys / Self-Hosted)",
                    ))
                    .size(12.0)
                    .color(theme::muted_text(ui)),
                )
                .wrap(),
            );
        });

        ui.add_space(14.0);

        section_card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if segment_button(
                    ui,
                    self.login_method == LoginMethod::MasterPassword,
                    text.t("邮箱 + 主密码 (支持 2FA)", "Email + Master Password (2FA)"),
                    theme::accent(ui),
                    150.0,
                )
                .clicked()
                {
                    self.login_method = LoginMethod::MasterPassword;
                    self.error_banner = None;
                }
                if segment_button(
                    ui,
                    self.login_method == LoginMethod::ApiKey,
                    "Personal API Key",
                    theme::accent(ui),
                    130.0,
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
            ui.horizontal_wrapped(|ui| {
                for (label, url) in [
                    ("bitwarden.com", "https://vault.bitwarden.com"),
                    ("bitwarden.eu", "https://vault.bitwarden.eu"),
                ] {
                    let selected = self.server_url == url;
                    if segment_button(ui, selected, label, theme::accent(ui), 96.0).clicked() {
                        self.server_url = url.to_string();
                    }
                }
                ui.add(
                    egui::Label::new(
                        RichText::new(text.t(
                            "或输入自建 Vaultwarden/Bitwarden 域名",
                            "or custom self-hosted URL",
                        ))
                        .size(11.0)
                        .color(theme::muted_text(ui)),
                    )
                    .wrap(),
                );
            });
            ui.add(
                TextEdit::singleline(&mut self.server_url)
                    .desired_width(f32::INFINITY)
                    .hint_text("https://vault.bitwarden.com"),
            );

            ui.add_space(8.0);

            match self.login_method {
                LoginMethod::MasterPassword => self.render_password_login(ui, text),
                LoginMethod::ApiKey => self.render_api_key_login(ui, text),
            }
        });
    }

    fn render_password_login(&mut self, ui: &mut Ui, text: Text) {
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

        let mut otp_enter = false;
        if self.new_device_verification {
            ui.add_space(10.0);
            let accent = theme::accent(ui);
            egui::Frame::NONE
                .fill(Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 20))
                .stroke(Stroke::new(
                    1.0,
                    Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 80),
                ))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let mut resend_clicked = false;
                    flex_split(
                        ui,
                        "auth_new_device_header",
                        150.0,
                        |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(text.t(
                                        "新设备邮箱验证 (New Device Verification)",
                                        "New Device Email Verification",
                                    ))
                                    .strong()
                                    .color(accent),
                                )
                                .wrap(),
                            );
                        },
                        |ui| {
                            ui.add_enabled_ui(!self.busy, |ui| {
                                if outline_action_button(
                                    ui,
                                    text.t("重新发送邮件", "Resend Email"),
                                )
                                .clicked()
                                {
                                    resend_clicked = true;
                                }
                            });
                        },
                    );
                    if resend_clicked {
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

        let mut tf_enter = false;
        if let Some(challenge) = self.two_factor_challenge.clone() {
            ui.add_space(10.0);
            let accent = theme::accent(ui);
            egui::Frame::NONE
                .fill(Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 20))
                .stroke(Stroke::new(
                    1.0,
                    Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 80),
                ))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(
                            text.t("两步验证 (2FA)", "Two-Step Verification (2FA)"),
                        )
                        .strong()
                        .color(accent),
                    );
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(text.t("验证方式:", "Provider:"));
                        ComboBox::from_id_salt("tf_provider_combo")
                            .truncate()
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
                                .add_enabled_ui(!self.busy, |ui| {
                                    outline_action_button(
                                        ui,
                                        text.t("发送邮箱验证码", "Send Email Code"),
                                    )
                                    .clicked()
                                })
                                .inner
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
        let login_clicked = primary_button(
            ui,
            !self.busy,
            btn_label,
            Vec2::new(ui.available_width(), 36.0),
        )
        .clicked();

        if (login_clicked || submit_enter) && !self.busy {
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

    fn render_api_key_login(&mut self, ui: &mut Ui, text: Text) {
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
        if primary_button(
            ui,
            !self.busy,
            text.t("使用 API Key 登录并同步", "Sign In with API Key"),
            Vec2::new(ui.available_width(), 36.0),
        )
        .clicked()
        {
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

    pub(super) fn render_locked_view(
        &mut self,
        ui: &mut Ui,
        text: Text,
        email: &str,
        server_url: &str,
    ) {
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
            let mut unlock_clicked = false;
            let mut logout_clicked = false;
            flex_split(
                ui,
                "auth_locked_actions_row",
                130.0,
                |ui| {
                    let clicked = primary_button(
                        ui,
                        !self.busy,
                        text.t("解锁并同步", "Unlock & Sync"),
                        Vec2::new(124.0, 32.0),
                    )
                    .clicked();
                    if (clicked || enter) && !self.busy {
                        unlock_clicked = true;
                    }
                },
                |ui| {
                    if danger_outline_button_sized(
                        ui,
                        text.t("退出登录", "Sign Out"),
                        Vec2::new(88.0, 32.0),
                    )
                    .clicked()
                    {
                        logout_clicked = true;
                    }
                },
            );
            if unlock_clicked {
                self.send_async(
                    IpcRequest::Unlock {
                        password: self.password.clone(),
                    },
                    Some(text.t("保险库已解锁", "Vault unlocked").to_string()),
                );
            } else if logout_clicked {
                self.send_async(IpcRequest::Logout, None);
            }
        });
    }
}
