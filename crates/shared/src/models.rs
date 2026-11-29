use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AgentServerStatus {
    #[default]
    Starting,
    Listening { endpoint: String },
    Error { endpoint: String, message: String },
}

pub fn default_agent_pipe_name() -> String {
    #[cfg(target_os = "windows")]
    {
        "openssh-ssh-agent".to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(dir) = crate::transport::private_runtime_dir() {
            return dir.join("agent.sock").display().to_string();
        }
        let user = crate::transport::sanitized_user_tag();
        std::env::temp_dir()
            .join(format!("bw-ssh-agent-{user}.sock"))
            .display()
            .to_string()
    }
}

pub fn format_agent_endpoint(configured: &str) -> String {
    let trimmed = configured.trim();
    #[cfg(target_os = "windows")]
    {
        let name = if trimmed.is_empty() {
            "openssh-ssh-agent"
        } else {
            trimmed
        };
        if name.starts_with(r"\\.\pipe\") {
            name.to_string()
        } else {
            format!(r"\\.\pipe\{name}")
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if trimmed.is_empty() {
            default_agent_pipe_name()
        } else {
            trimmed.to_string()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LanguagePreference {
    #[default]
    System,
    ZhCn,
    EnUs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ApprovalMode {
    #[default]
    AlwaysAsk,
    AskOncePerSession,
    AutoApprove,
    DenyAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RuleTarget {
    #[default]
    KeyFingerprint,
    ProcessName,
    HostPattern,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRule {
    pub id: String,
    pub target: RuleTarget,
    pub pattern: String,
    pub note: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyRule {
    pub id: String,
    pub host_pattern: String,
    pub key_fingerprint: String,
    pub key_name: String,
    pub note: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TwoFactorProvider {
    Authenticator,
    Email,
    Duo,
    YubiKey,
    Other(u8),
}

impl TwoFactorProvider {
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Authenticator,
            1 => Self::Email,
            2 => Self::Duo,
            3 => Self::YubiKey,
            other => Self::Other(other),
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::Authenticator => 0,
            Self::Email => 1,
            Self::Duo => 2,
            Self::YubiKey => 3,
            Self::Other(c) => c,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoFactorChallenge {
    pub providers: Vec<TwoFactorProvider>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AuthStatus {
    #[default]
    LoggedOut,
    Locked {
        email: String,
        server_url: String,
    },
    Unlocked {
        email: String,
        server_url: String,
    },
}

impl AuthStatus {
    pub fn is_unlocked(&self) -> bool {
        matches!(self, Self::Unlocked { .. })
    }

    pub fn is_logged_in(&self) -> bool {
        !matches!(self, Self::LoggedOut)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SyncStatus {
    #[default]
    Idle,
    Syncing,
    Success {
        last_sync: DateTime<Utc>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyInfo {
    pub id: String,
    pub name: String,
    pub key_type: String,
    pub fingerprint: String,
    pub public_key: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequest {
    pub request_id: String,
    pub key_id: String,
    pub key_name: String,
    pub key_type: String,
    pub key_fingerprint: String,
    pub client_process: String,
    pub client_pid: u32,
    pub target_host: String,
    pub created_at: DateTime<Utc>,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalAction {
    ApproveOnce,
    ApproveSession,
    ApproveAndWhitelist,
    Deny,
    DenyAndBlacklist,
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionOutcome {
    ApprovedOnce,
    ApprovedSession,
    ApprovedSessionCache,
    ApprovedWhitelist,
    ApprovedAuto,
    DeniedUser,
    DeniedBlacklist,
    DeniedPolicy,
    DeniedLockedOrPaused,
    TimedOut,
}

impl DecisionOutcome {
    pub fn is_allowed(self) -> bool {
        matches!(
            self,
            Self::ApprovedOnce
                | Self::ApprovedSession
                | Self::ApprovedSessionCache
                | Self::ApprovedWhitelist
                | Self::ApprovedAuto
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub key_name: String,
    pub key_fingerprint: String,
    pub client_process: String,
    pub target_host: String,
    pub outcome: DecisionOutcome,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionApprovalInfo {
    pub key_fingerprint: String,
    pub key_name: String,
    pub client_process: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonSnapshot {
    pub auth_status: AuthStatus,
    pub sync_status: SyncStatus,
    pub agent_paused: bool,
    pub agent_status: AgentServerStatus,
    pub pending_approval_count: usize,
    pub keys: Vec<SshKeyInfo>,
    pub session_approvals: Vec<SessionApprovalInfo>,
    pub audit_logs: Vec<AuditEntry>,
    pub config: crate::config::AppConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultState {
    LoggedOut,
    Locked,
    Unlocked,
}

impl From<&AuthStatus> for VaultState {
    fn from(status: &AuthStatus) -> Self {
        match status {
            AuthStatus::LoggedOut => Self::LoggedOut,
            AuthStatus::Locked { .. } => Self::Locked,
            AuthStatus::Unlocked { .. } => Self::Unlocked,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpSnapshot {
    pub mcp_enabled: bool,
    pub vault_state: VaultState,
    pub agent_paused: bool,
    pub agent_status: AgentServerStatus,
    pub keys: Vec<SshKeyInfo>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_endpoint_is_non_empty() {
        assert!(!default_agent_pipe_name().trim().is_empty());
    }

    #[test]
    fn format_agent_endpoint_handles_empty_custom_and_prefixed() {
        #[cfg(target_os = "windows")]
        {
            assert_eq!(format_agent_endpoint(""), r"\\.\pipe\openssh-ssh-agent");
            assert_eq!(format_agent_endpoint("  bw-ssh-agent  "), r"\\.\pipe\bw-ssh-agent");
            assert_eq!(
                format_agent_endpoint(r"\\.\pipe\custom"),
                r"\\.\pipe\custom"
            );
        }
        #[cfg(not(target_os = "windows"))]
        {
            assert!(!format_agent_endpoint("   ").is_empty());
            assert_eq!(
                format_agent_endpoint(" /tmp/my-agent.sock "),
                "/tmp/my-agent.sock"
            );
        }
    }
}
