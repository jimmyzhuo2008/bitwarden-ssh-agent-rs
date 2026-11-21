use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::core::models::{
    ApprovalAction, AuditEntry, DaemonSnapshot, McpSnapshot, SignRequest, TwoFactorChallenge,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    Ping,
    FocusOrOpenMain,
    GetSnapshot,
    GetMcpSnapshot,
    LoginPassword {
        server_url: String,
        email: String,
        password: String,
        two_factor_provider: Option<u8>,
        two_factor_token: Option<String>,
        two_factor_remember: bool,
        new_device_otp: Option<String>,
    },
    SendTwoFactorEmail {
        server_url: String,
        email: String,
        password: String,
    },
    LoginApiKey {
        server_url: String,
        client_id: String,
        client_secret: String,
        master_password: String,
    },
    Unlock {
        password: String,
    },
    Lock,
    Logout,
    TriggerSync,
    SetPaused(bool),
    UpdateConfig(AppConfig),
    ClearSessionCache,
    ClearAuditLogs,
    GetPendingApproval {
        request_id: String,
    },
    SubmitApproval {
        request_id: String,
        action: ApprovalAction,
    },
    ShutdownDaemon,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Ok,
    Snapshot(Box<DaemonSnapshot>),
    McpSnapshot(McpSnapshot),
    TwoFactorRequired(TwoFactorChallenge),
    NewDeviceVerificationRequired { message: String },
    PendingApproval(Option<SignRequest>),
    SignResolved(AuditEntry),
    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_messages_roundtrip_json() {
        let req = IpcRequest::SubmitApproval {
            request_id: "ssh-123".to_string(),
            action: ApprovalAction::ApproveOnce,
        };
        let encoded = serde_json::to_string(&req).unwrap();
        let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap();
        match decoded {
            IpcRequest::SubmitApproval { request_id, action } => {
                assert_eq!(request_id, "ssh-123");
                assert_eq!(action, ApprovalAction::ApproveOnce);
            }
            _ => panic!("unexpected variant"),
        }
    }
}
