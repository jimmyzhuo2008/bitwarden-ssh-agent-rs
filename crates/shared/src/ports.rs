use crate::models::{AuthStatus, LanguagePreference, SyncStatus};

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
}

/// Outbound port used by the headless backend daemon to notify or control the UI shell.
pub trait DaemonUiPort: Send + Sync {
    fn on_state_changed(&self, state: TrayViewState);
    fn open_or_focus_main_window(&self);
    fn spawn_approve_popup(&self, request_id: &str);
    fn close_all_windows(&self);
    fn request_exit(&self);
}

/// Inbound control port used by the tray/frontend shell to drive the daemon core.
pub trait DaemonControlPort: Send + Sync {
    fn tray_view_state(&self) -> TrayViewState;
    fn open_or_focus_main_window(&self);
    fn request_async_sync(&self);
    fn toggle_paused(&self);
    fn lock_vault(&self);
}
