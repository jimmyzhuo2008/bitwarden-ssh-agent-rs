use tray_icon::menu::{CheckMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use crate::core::models::{AuthStatus, LanguagePreference, SyncStatus};
use crate::i18n::Text;
use crate::ui::render_shield_rgba;

pub const MENU_OPEN_MAIN: &str = "open_main";
pub const MENU_SYNC_NOW: &str = "sync_now";
pub const MENU_TOGGLE_PAUSE: &str = "toggle_pause";
pub const MENU_LOCK_VAULT: &str = "lock_vault";
pub const MENU_QUIT: &str = "quit";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayBadge {
    LoggedOutOrLocked,
    Ready,
    Syncing,
    Paused,
    PendingApproval,
}

#[derive(Debug, Clone)]
pub struct TrayViewState {
    pub auth_status: AuthStatus,
    pub sync_status: SyncStatus,
    pub agent_paused: bool,
    pub key_count: usize,
    pub pending_approval_count: usize,
    pub language: LanguagePreference,
}

impl TrayViewState {
    pub fn badge(&self) -> TrayBadge {
        if self.pending_approval_count > 0 {
            TrayBadge::PendingApproval
        } else if !self.auth_status.is_unlocked() {
            TrayBadge::LoggedOutOrLocked
        } else if self.agent_paused {
            TrayBadge::Paused
        } else if matches!(self.sync_status, SyncStatus::Syncing) {
            TrayBadge::Syncing
        } else {
            TrayBadge::Ready
        }
    }

    pub fn tooltip(&self) -> String {
        let text = Text::new(self.language);
        let status = if self.pending_approval_count > 0 {
            format!(
                "{} ({})",
                text.t("等待 SSH 签名确认", "Pending SSH approval"),
                self.pending_approval_count
            )
        } else if !self.auth_status.is_logged_in() {
            text.t("未登录", "Signed out").to_string()
        } else if !self.auth_status.is_unlocked() {
            text.t("保险库已锁定", "Vault locked").to_string()
        } else if self.agent_paused {
            text.t("代理已暂停", "Agent paused").to_string()
        } else if matches!(self.sync_status, SyncStatus::Syncing) {
            text.t("正在同步密钥...", "Syncing keys...").to_string()
        } else {
            format!(
                "{} · {} {}",
                text.t("运行中", "Active"),
                self.key_count,
                text.t("个密钥", "keys")
            )
        };
        format!("Bitwarden SSH Agent — {status}")
    }
}

pub fn build_tray_icon(state: &TrayViewState) -> Result<TrayIcon, String> {
    let menu = build_menu(state)?;
    let icon = render_tray_icon(state.badge())?;
    TrayIconBuilder::new()
        .with_tooltip(state.tooltip())
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()
        .map_err(|e| format!("Failed to create tray icon: {e}"))
}

pub fn update_tray_icon(tray: &TrayIcon, state: &TrayViewState) {
    if let Ok(icon) = render_tray_icon(state.badge()) {
        let _ = tray.set_icon(Some(icon));
    }
    let _ = tray.set_tooltip(Some(state.tooltip()));
    if let Ok(menu) = build_menu(state) {
        tray.set_menu(Some(Box::new(menu)));
    }
}

fn build_menu(state: &TrayViewState) -> Result<Menu, String> {
    let text = Text::new(state.language);
    let menu = Menu::new();

    let summary_label = match &state.auth_status {
        AuthStatus::LoggedOut => text.t("状态：未登录（点击打开主界面）", "Status: Signed out").to_string(),
        AuthStatus::Locked { email, .. } => format!(
            "{}: {}",
            text.t("已锁定", "Locked"),
            email
        ),
        AuthStatus::Unlocked { .. } => {
            if state.agent_paused {
                format!(
                    "{} · {} {}",
                    text.t("已暂停", "Paused"),
                    state.key_count,
                    text.t("个密钥", "keys")
                )
            } else if matches!(state.sync_status, SyncStatus::Syncing) {
                text.t("正在同步 Bitwarden 密钥...", "Syncing Bitwarden keys...").to_string()
            } else {
                format!(
                    "{} · {} {}",
                    text.t("代理就绪", "Agent Ready"),
                    state.key_count,
                    text.t("个密钥", "keys")
                )
            }
        }
    };

    let status_item = MenuItem::with_id(MenuId::new("status_header"), summary_label, false, None);
    let open_item = MenuItem::with_id(
        MenuId::new(MENU_OPEN_MAIN),
        text.t("打开主界面...", "Open Control Panel..."),
        true,
        None,
    );
    let sync_item = MenuItem::with_id(
        MenuId::new(MENU_SYNC_NOW),
        text.t("立即同步密钥", "Sync Vault Now"),
        state.auth_status.is_unlocked() && !matches!(state.sync_status, SyncStatus::Syncing),
        None,
    );
    let pause_item = CheckMenuItem::with_id(
        MenuId::new(MENU_TOGGLE_PAUSE),
        text.t("暂停 SSH 代理", "Pause SSH Agent"),
        state.auth_status.is_unlocked(),
        state.agent_paused,
        None,
    );
    let lock_item = MenuItem::with_id(
        MenuId::new(MENU_LOCK_VAULT),
        text.t("锁定保险库", "Lock Vault"),
        state.auth_status.is_unlocked(),
        None,
    );
    let quit_item = MenuItem::with_id(
        MenuId::new(MENU_QUIT),
        text.t("退出后台代理", "Quit Agent"),
        true,
        None,
    );

    menu.append_items(&[
        &status_item,
        &PredefinedMenuItem::separator(),
        &open_item,
        &sync_item,
        &PredefinedMenuItem::separator(),
        &pause_item,
        &lock_item,
        &PredefinedMenuItem::separator(),
        &quit_item,
    ])
    .map_err(|e| format!("Failed to build tray menu: {e}"))?;

    Ok(menu)
}

fn render_tray_icon(badge: TrayBadge) -> Result<Icon, String> {
    let shield_color: [u8; 4] = match badge {
        TrayBadge::LoggedOutOrLocked => [110, 122, 140, 255],
        TrayBadge::Paused => [130, 138, 152, 255],
        TrayBadge::Ready | TrayBadge::Syncing | TrayBadge::PendingApproval => [23, 93, 220, 255],
    };
    let dot_color = match badge {
        TrayBadge::Ready => [34, 197, 94, 255],
        TrayBadge::Syncing => [56, 189, 248, 255],
        TrayBadge::PendingApproval => [245, 158, 11, 255],
        TrayBadge::Paused => [148, 163, 184, 255],
        TrayBadge::LoggedOutOrLocked => [239, 68, 68, 255],
    };
    let rgba = render_shield_rgba(shield_color, Some(dot_color), true);
    Icon::from_rgba(rgba, 32, 32).map_err(|e| format!("Failed to construct tray RGBA icon: {e}"))
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    fn base_state() -> TrayViewState {
        TrayViewState {
            auth_status: AuthStatus::Unlocked {
                email: "a@b.c".to_string(),
                server_url: "https://vault.bitwarden.com".to_string(),
            },
            sync_status: SyncStatus::Success {
                last_sync: Utc::now(),
            },
            agent_paused: false,
            key_count: 3,
            pending_approval_count: 0,
            language: LanguagePreference::EnUs,
        }
    }

    #[test]
    fn tray_badge_precedence_and_bilingual_tooltips() {
        let mut s = base_state();
        assert_eq!(s.badge(), TrayBadge::Ready);
        assert!(s.tooltip().contains("Active · 3 keys"));

        s.sync_status = SyncStatus::Syncing;
        assert_eq!(s.badge(), TrayBadge::Syncing);
        assert!(s.tooltip().contains("Syncing keys"));

        s.agent_paused = true;
        assert_eq!(s.badge(), TrayBadge::Paused);
        assert!(s.tooltip().contains("Agent paused"));

        s.auth_status = AuthStatus::LoggedOut;
        assert_eq!(s.badge(), TrayBadge::LoggedOutOrLocked);
        assert!(s.tooltip().contains("Signed out"));

        s.pending_approval_count = 2;
        s.language = LanguagePreference::ZhCn;
        assert_eq!(s.badge(), TrayBadge::PendingApproval);
        assert!(s.tooltip().contains("等待 SSH 签名确认 (2)"));
    }
}
