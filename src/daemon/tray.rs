use tray_icon::menu::{CheckMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use crate::core::models::{AuthStatus, LanguagePreference, SyncStatus};
use crate::i18n::Text;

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

/// Procedurally renders a crisp 32x32 RGBA shield icon with a status dot.
/// Eliminates runtime asset path issues and keeps the binary self-contained.
fn render_tray_icon(badge: TrayBadge) -> Result<Icon, String> {
    const SIZE: usize = 32;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    let shield_color: [u8; 4] = match badge {
        TrayBadge::LoggedOutOrLocked => [110, 122, 140, 255],
        TrayBadge::Paused => [130, 138, 152, 255],
        TrayBadge::Ready | TrayBadge::Syncing | TrayBadge::PendingApproval => [23, 93, 220, 255],
    };
    let inner_color: [u8; 4] = [245, 248, 255, 255];

    for y in 0..SIZE {
        for x in 0..SIZE {
            let fx = (x as f32 + 0.5) / SIZE as f32;
            let fy = (y as f32 + 0.5) / SIZE as f32;

            // Shield silhouette
            let dx = (fx - 0.5).abs();
            let in_top = (0.08..=0.55).contains(&fy) && dx <= 0.38;
            let in_bottom = fy > 0.55 && fy <= 0.92 && dx <= 0.38 * (1.0 - ((fy - 0.55) / 0.37).powf(1.25));

            let mut px = [0u8; 4];
            if in_top || in_bottom {
                px = shield_color;

                // Right-half vertical split accent (Bitwarden-inspired)
                if fx >= 0.5 && dx <= 0.28 && (0.17..=0.78).contains(&fy) {
                    let inner_ok = fy <= 0.55
                        || dx <= 0.28 * (1.0 - ((fy - 0.55) / 0.28).clamp(0.0, 1.0));
                    if inner_ok {
                        px = inner_color;
                    }
                }

                // Minimal key glyph on left half
                let key_ring_dist = ((fx - 0.35).powi(2) + (fy - 0.42).powi(2)).sqrt();
                let key_shaft = (0.33..=0.38).contains(&fx) && (0.48..=0.68).contains(&fy);
                let key_tooth = (0.38..=0.44).contains(&fx)
                    && ((0.57..=0.61).contains(&fy) || (0.64..=0.68).contains(&fy));
                if (0.04..=0.095).contains(&key_ring_dist) || key_shaft || key_tooth {
                    px = inner_color;
                }
            }

            // Status dot at bottom-right corner
            let dot_dist = ((fx - 0.80).powi(2) + (fy - 0.80).powi(2)).sqrt();
            if dot_dist <= 0.19 {
                let dot_color = match badge {
                    TrayBadge::Ready => [34, 197, 94, 255],           // Green
                    TrayBadge::Syncing => [56, 189, 248, 255],        // Sky Blue
                    TrayBadge::PendingApproval => [245, 158, 11, 255], // Amber
                    TrayBadge::Paused => [148, 163, 184, 255],        // Slate
                    TrayBadge::LoggedOutOrLocked => [239, 68, 68, 255], // Red
                };
                if dot_dist <= 0.145 {
                    px = dot_color;
                } else {
                    px = [20, 24, 32, 255]; // Crisp outline ring
                }
            }

            let idx = (y * SIZE + x) * 4;
            rgba[idx..idx + 4].copy_from_slice(&px);
        }
    }

    Icon::from_rgba(rgba, SIZE as u32, SIZE as u32)
        .map_err(|e| format!("Failed to construct tray RGBA icon: {e}"))
}
