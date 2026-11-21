pub mod event_loop;
pub mod sync;
pub mod tray;

use std::collections::{HashMap, VecDeque};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use zeroize::Zeroizing;

use crate::agent::AgentServerStatus;
use crate::agent::server::{AgentServerHandle, start_agent_server};
use crate::agent::signer::sign_openssh_data;
use crate::bitwarden::DecryptedSshKey;
use crate::bitwarden::api::{
    BitwardenClient, BitwardenSession, PasswordLoginOutcome, TwoFactorSubmission,
};
use crate::bitwarden::crypto::SymmetricKey;
use crate::config::AppConfig;
use crate::core::models::{
    AccessRule, ApprovalAction, AuditEntry, AuthStatus, DaemonSnapshot, DecisionOutcome,
    McpSnapshot, RuleTarget, SessionApprovalInfo, SignRequest, SshKeyInfo, SyncStatus, VaultState,
};
use crate::core::policy::{PolicyOutcome, evaluate_request};
use crate::core::routing::{PeerTargetContext, select_keys_for_target};
use crate::daemon::event_loop::{TrayCommand, TrayNotifier, run_headless_tray_loop};
use crate::daemon::sync::{SyncSignal, spawn_sync_scheduler};
use crate::daemon::tray::TrayViewState;
use crate::ipc::client;
use crate::ipc::protocol::{IpcRequest, IpcResponse};
use crate::ipc::server;

const MAX_PENDING_APPROVALS: usize = 16;

struct DaemonInner {
    auth_status: AuthStatus,
    sync_status: SyncStatus,
    agent_paused: bool,
    bw_session: Option<BitwardenSession>,
    user_sym_key: Option<SymmetricKey>,
    decrypted_keys: Vec<DecryptedSshKey>,
    session_approvals: Vec<SessionApprovalInfo>,
    audit_logs: Vec<AuditEntry>,
    config: AppConfig,
    active_approval: Option<SignRequest>,
    approval_queue: VecDeque<SignRequest>,
    approval_waiters: HashMap<String, mpsc::Sender<bool>>,
    main_ui_child: Option<Child>,
    approve_ui_child: Option<Child>,
    agent_handle: Option<AgentServerHandle>,
}

pub struct DaemonCore {
    inner: Mutex<DaemonInner>,
    bw_client: BitwardenClient,
    agent_status: Arc<Mutex<AgentServerStatus>>,
    tray_notifier: TrayNotifier,
    sync_signal: Arc<SyncSignal>,
    shutdown: Arc<AtomicBool>,
    seq: AtomicU64,
}

impl DaemonCore {
    fn new(
        tray_notifier: TrayNotifier,
        sync_signal: Arc<SyncSignal>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        let config = AppConfig::load();
        Self {
            inner: Mutex::new(DaemonInner {
                auth_status: AuthStatus::LoggedOut,
                sync_status: SyncStatus::Idle,
                agent_paused: false,
                bw_session: None,
                user_sym_key: None,
                decrypted_keys: Vec::new(),
                session_approvals: Vec::new(),
                audit_logs: Vec::new(),
                config,
                active_approval: None,
                approval_queue: VecDeque::new(),
                approval_waiters: HashMap::new(),
                main_ui_child: None,
                approve_ui_child: None,
                agent_handle: None,
            }),
            bw_client: BitwardenClient::new(),
            agent_status: Arc::new(Mutex::new(AgentServerStatus::Starting)),
            tray_notifier,
            sync_signal,
            shutdown,
            seq: AtomicU64::new(1),
        }
    }

    fn lock_inner(&self) -> MutexGuard<'_, DaemonInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_agent_status(&self) -> MutexGuard<'_, AgentServerStatus> {
        self.agent_status.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn clear_runtime_secrets(guard: &mut DaemonInner) {
        guard.user_sym_key = None;
        guard.decrypted_keys.clear();
        guard.session_approvals.clear();
        guard.active_approval = None;
        guard.approval_queue.clear();
        for (_, tx) in guard.approval_waiters.drain() {
            let _ = tx.send(false);
        }
    }

    fn start_or_restart_agent_server(self: &Arc<Self>, pipe_name: &str) {
        let old = self.lock_inner().agent_handle.take();
        if let Some(handle) = old {
            handle.stop();
            thread::sleep(Duration::from_millis(80));
        }

        *self.lock_agent_status() = AgentServerStatus::Starting;
        let handle = start_agent_server(
            Arc::clone(self),
            pipe_name,
            Arc::clone(&self.agent_status),
        );
        self.lock_inner().agent_handle = Some(handle);
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{}-{n}", Utc::now().timestamp_millis())
    }

    pub fn tray_view_state(&self) -> TrayViewState {
        let guard = self.lock_inner();
        let pending = usize::from(guard.active_approval.is_some()) + guard.approval_queue.len();
        TrayViewState {
            auth_status: guard.auth_status.clone(),
            sync_status: guard.sync_status.clone(),
            agent_paused: guard.agent_paused,
            key_count: guard.decrypted_keys.len(),
            pending_approval_count: pending,
            language: guard.config.language,
        }
    }

    fn refresh_tray(&self) {
        self.tray_notifier
            .send(TrayCommand::Refresh(self.tray_view_state()));
    }

    pub fn sync_interval_secs(&self) -> u64 {
        self.lock_inner().config.sync_interval_secs
    }

    pub fn is_unlocked(&self) -> bool {
        self.lock_inner().auth_status.is_unlocked()
    }

    pub fn snapshot(&self) -> DaemonSnapshot {
        let mut guard = self.lock_inner();
        let now = Utc::now();
        guard.session_approvals.retain(|s| s.expires_at > now);
        let pending_approval_count =
            usize::from(guard.active_approval.is_some()) + guard.approval_queue.len();
        let keys: Vec<SshKeyInfo> = guard.decrypted_keys.iter().map(|k| k.info.clone()).collect();
        let agent_status = self.lock_agent_status().clone();

        DaemonSnapshot {
            auth_status: guard.auth_status.clone(),
            sync_status: guard.sync_status.clone(),
            agent_paused: guard.agent_paused,
            agent_status,
            pending_approval_count,
            keys,
            session_approvals: guard.session_approvals.clone(),
            audit_logs: guard.audit_logs.clone(),
            config: guard.config.clone(),
        }
    }

    pub fn mcp_snapshot(&self) -> McpSnapshot {
        let guard = self.lock_inner();
        let mcp_enabled = guard.config.mcp_enabled;
        let vault_state = VaultState::from(&guard.auth_status);
        let agent_paused = guard.agent_paused;
        let keys = if mcp_enabled && guard.auth_status.is_unlocked() && !agent_paused {
            guard.decrypted_keys.iter().map(|k| k.info.clone()).collect()
        } else {
            Vec::new()
        };
        let agent_status = self.lock_agent_status().clone();

        McpSnapshot {
            mcp_enabled,
            vault_state,
            agent_paused,
            agent_status,
            keys,
        }
    }

    fn complete_authenticated_login(
        &self,
        session: BitwardenSession,
        user_key: SymmetricKey,
    ) -> IpcResponse {
        let normalized_url = session.endpoints.server_url.clone();
        let clean_email = session.email.clone();
        {
            let mut guard = self.lock_inner();
            guard.bw_session = Some(session);
            guard.user_sym_key = Some(user_key);
            guard.auth_status = AuthStatus::Unlocked {
                email: clean_email.clone(),
                server_url: normalized_url.clone(),
            };
            guard.config.server_url = normalized_url;
            guard.config.last_email = clean_email;
            let _ = guard.config.save();
        }
        self.refresh_tray();
        if let Err(err) = self.perform_sync() {
            return IpcResponse::Error(err);
        }
        IpcResponse::Snapshot(Box::new(self.snapshot()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn login_password(
        &self,
        server_url: String,
        email: String,
        password: String,
        two_factor_provider: Option<u8>,
        two_factor_token: Option<String>,
        two_factor_remember: bool,
        new_device_otp: Option<String>,
    ) -> IpcResponse {
        let password = Zeroizing::new(password);
        let device_id = self.lock_inner().config.device_id.clone();
        let two_factor = match (two_factor_provider, two_factor_token) {
            (Some(provider), Some(token)) if !token.trim().is_empty() => {
                Some(TwoFactorSubmission {
                    provider,
                    token,
                    remember: two_factor_remember,
                })
            }
            _ => None,
        };

        match self.bw_client.login_with_password(
            &server_url,
            &email,
            &password,
            &device_id,
            two_factor,
            new_device_otp.as_deref(),
        ) {
            Ok(PasswordLoginOutcome::TwoFactorRequired(challenge)) => {
                IpcResponse::TwoFactorRequired(challenge)
            }
            Ok(PasswordLoginOutcome::NewDeviceVerificationRequired { message }) => {
                IpcResponse::NewDeviceVerificationRequired { message }
            }
            Ok(PasswordLoginOutcome::Authenticated { session, user_key }) => {
                self.complete_authenticated_login(*session, *user_key)
            }
            Err(err) => IpcResponse::Error(err),
        }
    }

    pub fn send_two_factor_email(
        &self,
        server_url: String,
        email: String,
        password: String,
    ) -> IpcResponse {
        let password = Zeroizing::new(password);
        let device_id = self.lock_inner().config.device_id.clone();
        match self
            .bw_client
            .send_two_factor_email(&server_url, &email, &password, &device_id)
        {
            Ok(()) => IpcResponse::Ok,
            Err(err) => IpcResponse::Error(err),
        }
    }

    pub fn login_api_key(
        &self,
        server_url: String,
        client_id: String,
        client_secret: String,
        master_password: String,
    ) -> IpcResponse {
        let client_secret = Zeroizing::new(client_secret);
        let master_password = Zeroizing::new(master_password);
        let device_id = self.lock_inner().config.device_id.clone();
        match self.bw_client.login_with_api_key(
            &server_url,
            &client_id,
            &client_secret,
            &master_password,
            &device_id,
        ) {
            Ok((session, user_key)) => self.complete_authenticated_login(session, user_key),
            Err(err) => IpcResponse::Error(err),
        }
    }

    pub fn unlock(&self, password: String) -> Result<(), String> {
        let password = Zeroizing::new(password);
        let user_key = {
            let guard = self.lock_inner();
            let session = guard
                .bw_session
                .as_ref()
                .ok_or_else(|| "No active Bitwarden session; please sign in again".to_string())?;
            self.bw_client.unlock_local(session, &password)?
        };

        {
            let mut guard = self.lock_inner();
            guard.user_sym_key = Some(user_key);
            if let AuthStatus::Locked { email, server_url } = guard.auth_status.clone() {
                guard.auth_status = AuthStatus::Unlocked { email, server_url };
            }
        }
        self.refresh_tray();
        self.perform_sync()?;
        Ok(())
    }

    pub fn lock_vault(&self) {
        {
            let mut guard = self.lock_inner();
            if let AuthStatus::Unlocked { email, server_url } = guard.auth_status.clone() {
                guard.auth_status = AuthStatus::Locked { email, server_url };
            }
            Self::clear_runtime_secrets(&mut guard);
        }
        self.refresh_tray();
    }

    pub fn logout(&self) {
        {
            let mut guard = self.lock_inner();
            guard.auth_status = AuthStatus::LoggedOut;
            guard.sync_status = SyncStatus::Idle;
            guard.bw_session = None;
            Self::clear_runtime_secrets(&mut guard);
        }
        self.refresh_tray();
    }

    pub fn set_paused(&self, paused: bool) {
        self.lock_inner().agent_paused = paused;
        self.refresh_tray();
    }

    pub fn toggle_paused(&self) {
        let next = !self.lock_inner().agent_paused;
        self.set_paused(next);
    }

    pub fn request_async_sync(&self) {
        self.sync_signal.trigger_now();
    }

    pub fn perform_sync(&self) -> Result<(), String> {
        let (maybe_session, maybe_key) = {
            let mut guard = self.lock_inner();
            if !guard.auth_status.is_unlocked() {
                return Err("Vault is not unlocked".to_string());
            }
            guard.sync_status = SyncStatus::Syncing;
            (guard.bw_session.take(), guard.user_sym_key.clone())
        };
        self.refresh_tray();

        let (mut session, user_key) = match (maybe_session, maybe_key) {
            (Some(s), Some(k)) => (s, k),
            (s_opt, _) => {
                let mut guard = self.lock_inner();
                if guard.bw_session.is_none() {
                    guard.bw_session = s_opt;
                }
                guard.sync_status = SyncStatus::Error {
                    message: "Missing Bitwarden session or decryption key".to_string(),
                };
                self.refresh_tray();
                return Err("Missing Bitwarden session or decryption key".to_string());
            }
        };

        let sync_res = self.bw_client.sync_ssh_keys(&mut session, &user_key);

        {
            let mut guard = self.lock_inner();
            if guard.auth_status.is_logged_in() {
                guard.bw_session = Some(session);
            }
            match &sync_res {
                Ok(_) if guard.auth_status.is_unlocked() => {
                    if let Ok(keys) = sync_res {
                        guard.decrypted_keys = keys;
                        guard.sync_status = SyncStatus::Success {
                            last_sync: Utc::now(),
                        };
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    guard.sync_status = SyncStatus::Error {
                        message: err.clone(),
                    };
                }
            }
        }
        self.refresh_tray();

        match self.lock_inner().sync_status.clone() {
            SyncStatus::Error { message } => Err(message),
            _ => Ok(()),
        }
    }

    pub fn update_config(self: &Arc<Self>, mut new_config: AppConfig) -> Result<(), String> {
        new_config.sanitize();
        let interval_changed;
        let pipe_changed;
        let new_pipe = new_config.agent_pipe_name.clone();
        {
            let mut guard = self.lock_inner();
            interval_changed = guard.config.sync_interval_secs != new_config.sync_interval_secs;
            pipe_changed = guard.config.agent_pipe_name != new_config.agent_pipe_name;
            guard.config = new_config;
            guard.config.save()?;
        }
        if interval_changed {
            self.sync_signal.notify_config_changed();
        }
        if pipe_changed {
            self.start_or_restart_agent_server(&new_pipe);
        }
        self.refresh_tray();
        Ok(())
    }

    pub fn clear_session_cache(&self) {
        self.lock_inner().session_approvals.clear();
    }

    pub fn clear_audit_logs(&self) {
        self.lock_inner().audit_logs.clear();
    }

    pub fn agent_identities_for_target(&self, target: &PeerTargetContext) -> Vec<(Vec<u8>, String)> {
        let guard = self.lock_inner();
        if !guard.auth_status.is_unlocked() || guard.agent_paused {
            return Vec::new();
        }
        let resolution = select_keys_for_target(
            &guard.config,
            &guard.decrypted_keys,
            |k| k.info.fingerprint.as_str(),
            target,
        );
        resolution
            .keys
            .into_iter()
            .map(|k| (k.public_key_blob.clone(), k.info.name.clone()))
            .collect()
    }

    pub fn agent_sign_request(
        &self,
        key_blob: &[u8],
        data: &[u8],
        flags: u32,
        client_process: String,
        client_pid: u32,
        target_host: String,
    ) -> Result<Vec<u8>, String> {
        let (req, policy_outcome, timeout_secs) = {
            let mut guard = self.lock_inner();
            let now = Utc::now();
            guard.session_approvals.retain(|s| s.expires_at > now);

            let Some(key) = guard
                .decrypted_keys
                .iter()
                .find(|k| k.public_key_blob == key_blob)
            else {
                return Err("Requested SSH key not found in unlocked Bitwarden vault".to_string());
            };

            let timeout_secs = guard.config.approval_timeout_secs.max(5);
            let req = SignRequest {
                request_id: self.next_id("ssh"),
                key_id: key.info.id.clone(),
                key_name: key.info.name.clone(),
                key_type: key.info.key_type.clone(),
                key_fingerprint: key.info.fingerprint.clone(),
                client_process,
                client_pid,
                target_host,
                created_at: now,
                timeout_secs,
            };

            let outcome = evaluate_request(
                &guard.auth_status,
                guard.agent_paused,
                &guard.config,
                &guard.session_approvals,
                &req,
                now,
            );
            (req, outcome, timeout_secs)
        };

        let approved = match policy_outcome {
            PolicyOutcome::Allow { outcome, reason } => {
                let mut guard = self.lock_inner();
                self.push_audit(&mut guard, &req, outcome, reason);
                true
            }
            PolicyOutcome::Deny { outcome, reason } => {
                let mut guard = self.lock_inner();
                self.push_audit(&mut guard, &req, outcome, reason);
                false
            }
            PolicyOutcome::PromptUser => {
                let (tx, rx) = mpsc::channel::<bool>();
                let req_id = req.request_id.clone();
                let (queued, spawn_now) = {
                    let mut guard = self.lock_inner();
                    if guard.active_approval.is_some()
                        && guard.approval_queue.len() >= MAX_PENDING_APPROVALS
                    {
                        self.push_audit(
                            &mut guard,
                            &req,
                            DecisionOutcome::DeniedPolicy,
                            "Approval queue full".to_string(),
                        );
                        (false, false)
                    } else {
                        guard.approval_waiters.insert(req_id.clone(), tx);
                        if guard.active_approval.is_none() {
                            guard.active_approval = Some(req.clone());
                            (true, true)
                        } else {
                            guard.approval_queue.push_back(req.clone());
                            (true, false)
                        }
                    }
                };
                if !queued {
                    return Err("SSH signing request denied".to_string());
                }
                self.refresh_tray();
                if spawn_now {
                    self.spawn_approve_popup(&req_id);
                }

                match rx.recv_timeout(Duration::from_secs(timeout_secs + 10)) {
                    Ok(decision) => decision,
                    Err(_) => {
                        let _ = self.submit_approval(&req_id, ApprovalAction::Timeout);
                        false
                    }
                }
            }
        };

        if !approved {
            return Err("SSH signing request denied".to_string());
        }

        let pem = {
            let guard = self.lock_inner();
            if !guard.auth_status.is_unlocked() || guard.agent_paused {
                return Err("Vault locked or agent paused before signing".to_string());
            }
            guard
                .decrypted_keys
                .iter()
                .find(|k| k.public_key_blob == key_blob)
                .map(|k| k.private_key_openssh.clone())
                .ok_or_else(|| "SSH key disappeared before signing".to_string())?
        };

        sign_openssh_data(pem.as_str(), data, flags)
    }

    pub fn get_pending_approval(&self, request_id: &str) -> Option<SignRequest> {
        let guard = self.lock_inner();
        if let Some(active) = &guard.active_approval
            && active.request_id == request_id
        {
            return Some(active.clone());
        }
        guard
            .approval_queue
            .iter()
            .find(|r| r.request_id == request_id)
            .cloned()
    }

    pub fn submit_approval(
        &self,
        request_id: &str,
        action: ApprovalAction,
    ) -> Result<AuditEntry, String> {
        let next_to_spawn: Option<String>;
        let entry: AuditEntry;
        let waiter: Option<mpsc::Sender<bool>>;

        {
            let mut guard = self.lock_inner();
            let (req, was_active) = if guard
                .active_approval
                .as_ref()
                .is_some_and(|r| r.request_id == request_id)
            {
                (guard.active_approval.take().unwrap(), true)
            } else if let Some(pos) = guard
                .approval_queue
                .iter()
                .position(|r| r.request_id == request_id)
            {
                (guard.approval_queue.remove(pos).unwrap(), false)
            } else {
                return Err("Approval request not found or already resolved".to_string());
            };

            let now = Utc::now();
            let (outcome, detail) = match action {
                ApprovalAction::ApproveOnce => (
                    DecisionOutcome::ApprovedOnce,
                    "Approved once by user".to_string(),
                ),
                ApprovalAction::ApproveSession => {
                    let ttl = guard.config.session_cache_ttl_secs.max(60) as i64;
                    guard.session_approvals.retain(|s| {
                        !(s.key_fingerprint == req.key_fingerprint
                            && s.client_process.eq_ignore_ascii_case(&req.client_process))
                    });
                    guard.session_approvals.push(SessionApprovalInfo {
                        key_fingerprint: req.key_fingerprint.clone(),
                        key_name: req.key_name.clone(),
                        client_process: req.client_process.clone(),
                        expires_at: now + ChronoDuration::seconds(ttl),
                    });
                    (
                        DecisionOutcome::ApprovedSession,
                        format!("Approved for session ({}m)", ttl / 60),
                    )
                }
                ApprovalAction::ApproveAndWhitelist => {
                    let rule = AccessRule {
                        id: self.next_id("wl"),
                        target: RuleTarget::KeyFingerprint,
                        pattern: req.key_fingerprint.clone(),
                        note: format!("Added from popup ({})", req.key_name),
                        enabled: true,
                        created_at: now,
                    };
                    guard.config.whitelist.push(rule);
                    let _ = guard.config.save();
                    (
                        DecisionOutcome::ApprovedWhitelist,
                        "Approved and added key to whitelist".to_string(),
                    )
                }
                ApprovalAction::Deny => (DecisionOutcome::DeniedUser, "Denied by user".to_string()),
                ApprovalAction::DenyAndBlacklist => {
                    let rule = AccessRule {
                        id: self.next_id("bl"),
                        target: RuleTarget::HostPattern,
                        pattern: req.target_host.clone(),
                        note: format!("Blocked from popup ({})", req.client_process),
                        enabled: true,
                        created_at: now,
                    };
                    guard.config.blacklist.push(rule);
                    let _ = guard.config.save();
                    (
                        DecisionOutcome::DeniedBlacklist,
                        "Denied and added host to blacklist".to_string(),
                    )
                }
                ApprovalAction::Timeout => (
                    DecisionOutcome::TimedOut,
                    "Approval prompt timed out".to_string(),
                ),
            };

            waiter = guard.approval_waiters.remove(request_id);
            entry = self.push_audit(&mut guard, &req, outcome, detail);

            if was_active && let Some(next_req) = guard.approval_queue.pop_front() {
                next_to_spawn = Some(next_req.request_id.clone());
                guard.active_approval = Some(next_req);
            } else {
                next_to_spawn = None;
            }
        }

        if let Some(tx) = waiter {
            let _ = tx.send(entry.outcome.is_allowed());
        }

        self.refresh_tray();
        if let Some(next_id) = next_to_spawn {
            self.spawn_approve_popup(&next_id);
        }

        Ok(entry)
    }

    fn push_audit(
        &self,
        guard: &mut DaemonInner,
        req: &SignRequest,
        outcome: DecisionOutcome,
        detail: String,
    ) -> AuditEntry {
        let entry = AuditEntry {
            id: self.next_id("log"),
            timestamp: Utc::now(),
            key_name: req.key_name.clone(),
            key_fingerprint: req.key_fingerprint.clone(),
            client_process: req.client_process.clone(),
            target_host: req.target_host.clone(),
            outcome,
            detail,
        };
        guard.audit_logs.insert(0, entry.clone());
        if guard.audit_logs.len() > 200 {
            guard.audit_logs.truncate(200);
        }
        entry
    }

    pub fn open_or_focus_main_window(&self) {
        let mut guard = self.lock_inner();
        if let Some(child) = guard.main_ui_child.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    #[cfg(target_os = "windows")]
                    focus_window_by_title("Bitwarden SSH Agent", child.id());
                    return;
                }
                _ => {
                    guard.main_ui_child = None;
                }
            }
        }

        if let Ok(child) = spawn_self_ui(&["--ui", "main"]) {
            guard.main_ui_child = Some(child);
        }
    }

    fn spawn_approve_popup(&self, request_id: &str) {
        #[cfg(not(test))]
        if let Ok(child) = spawn_self_ui(&["--ui", "approve", "--request-id", request_id]) {
            let mut guard = self.lock_inner();
            if let Some(mut prev) = guard.approve_ui_child.take() {
                let _ = prev.try_wait();
            }
            guard.approve_ui_child = Some(child);
        }
        #[cfg(test)]
        let _ = request_id;
    }

    pub fn close_all_ui_windows(&self) {
        let (mut main_child, mut approve_child) = {
            let mut guard = self.lock_inner();
            for (_, tx) in guard.approval_waiters.drain() {
                let _ = tx.send(false);
            }
            (guard.main_ui_child.take(), guard.approve_ui_child.take())
        };

        #[cfg(target_os = "windows")]
        {
            if let Some(child) = main_child.as_ref() {
                close_window_by_title("Bitwarden SSH Agent", child.id());
            }
            if let Some(child) = approve_child.as_ref() {
                close_window_by_title("Bitwarden SSH Agent — Approval", child.id());
            }
        }

        if main_child.is_some() || approve_child.is_some() {
            thread::sleep(Duration::from_millis(120));
        }

        for child_opt in [&mut main_child, &mut approve_child] {
            if let Some(child) = child_opt
                && matches!(child.try_wait(), Ok(None))
            {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.sync_signal.wake_for_shutdown();
        if let Some(handle) = self.lock_inner().agent_handle.take() {
            handle.stop();
        }
        self.close_all_ui_windows();
        self.tray_notifier.send(TrayCommand::Quit);
    }
}

fn spawn_self_ui(args: &[&str]) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|e| format!("Failed to resolve current exe: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.args(args);

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.spawn()
        .map_err(|e| format!("Failed to spawn UI subprocess: {e}"))
}

#[cfg(target_os = "windows")]
fn find_child_window_by_title(
    title: &str,
    expected_pid: u32,
) -> Option<windows_sys::Win32::Foundation::HWND> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, GetWindowThreadProcessId};
    let mut wide: Vec<u16> = title.encode_utf16().collect();
    wide.push(0);
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), wide.as_ptr());
        if hwnd.is_null() {
            return None;
        }
        let mut window_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut window_pid);
        if window_pid == expected_pid {
            Some(hwnd)
        } else {
            None
        }
    }
}

#[cfg(target_os = "windows")]
fn focus_window_by_title(title: &str, expected_pid: u32) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_RESTORE, SetForegroundWindow, ShowWindow};
    if let Some(hwnd) = find_child_window_by_title(title, expected_pid) {
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(target_os = "windows")]
fn close_window_by_title(title: &str, expected_pid: u32) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};
    if let Some(hwnd) = find_child_window_by_title(title, expected_pid) {
        unsafe {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    }
}

pub fn run(open_main_on_start: bool) -> Result<(), String> {
    if client::is_daemon_running() {
        let _ = client::send(&IpcRequest::FocusOrOpenMain);
        return Ok(());
    }

    let (tx, rx) = mpsc::channel();
    let notifier = TrayNotifier::new(tx);
    let sync_signal = Arc::new(SyncSignal::new());
    let shutdown = Arc::new(AtomicBool::new(false));
    let core = Arc::new(DaemonCore::new(
        notifier.clone(),
        Arc::clone(&sync_signal),
        Arc::clone(&shutdown),
    ));

    let initial_pipe = core.lock_inner().config.agent_pipe_name.clone();
    core.start_or_restart_agent_server(&initial_pipe);

    let ipc_core = Arc::clone(&core);
    let handler = Arc::new(move |req: IpcRequest| match req {
        IpcRequest::Ping => IpcResponse::Ok,
        IpcRequest::FocusOrOpenMain => {
            ipc_core.open_or_focus_main_window();
            IpcResponse::Ok
        }
        IpcRequest::GetSnapshot => IpcResponse::Snapshot(Box::new(ipc_core.snapshot())),
        IpcRequest::GetMcpSnapshot => IpcResponse::McpSnapshot(ipc_core.mcp_snapshot()),
        IpcRequest::LoginPassword {
            server_url,
            email,
            password,
            two_factor_provider,
            two_factor_token,
            two_factor_remember,
            new_device_otp,
        } => ipc_core.login_password(
            server_url,
            email,
            password,
            two_factor_provider,
            two_factor_token,
            two_factor_remember,
            new_device_otp,
        ),
        IpcRequest::SendTwoFactorEmail {
            server_url,
            email,
            password,
        } => ipc_core.send_two_factor_email(server_url, email, password),
        IpcRequest::LoginApiKey {
            server_url,
            client_id,
            client_secret,
            master_password,
        } => ipc_core.login_api_key(server_url, client_id, client_secret, master_password),
        IpcRequest::Unlock { password } => match ipc_core.unlock(password) {
            Ok(()) => IpcResponse::Snapshot(Box::new(ipc_core.snapshot())),
            Err(e) => IpcResponse::Error(e),
        },
        IpcRequest::Lock => {
            ipc_core.lock_vault();
            IpcResponse::Snapshot(Box::new(ipc_core.snapshot()))
        }
        IpcRequest::Logout => {
            ipc_core.logout();
            IpcResponse::Snapshot(Box::new(ipc_core.snapshot()))
        }
        IpcRequest::TriggerSync => match ipc_core.perform_sync() {
            Ok(()) => IpcResponse::Snapshot(Box::new(ipc_core.snapshot())),
            Err(e) => IpcResponse::Error(e),
        },
        IpcRequest::SetPaused(paused) => {
            ipc_core.set_paused(paused);
            IpcResponse::Snapshot(Box::new(ipc_core.snapshot()))
        }
        IpcRequest::UpdateConfig(cfg) => match ipc_core.update_config(cfg) {
            Ok(()) => IpcResponse::Snapshot(Box::new(ipc_core.snapshot())),
            Err(e) => IpcResponse::Error(e),
        },
        IpcRequest::ClearSessionCache => {
            ipc_core.clear_session_cache();
            IpcResponse::Snapshot(Box::new(ipc_core.snapshot()))
        }
        IpcRequest::ClearAuditLogs => {
            ipc_core.clear_audit_logs();
            IpcResponse::Snapshot(Box::new(ipc_core.snapshot()))
        }
        IpcRequest::GetPendingApproval { request_id } => {
            IpcResponse::PendingApproval(ipc_core.get_pending_approval(&request_id))
        }
        IpcRequest::SubmitApproval { request_id, action } => {
            match ipc_core.submit_approval(&request_id, action) {
                Ok(entry) => IpcResponse::SignResolved(entry),
                Err(e) => IpcResponse::Error(e),
            }
        }
        IpcRequest::ShutdownDaemon => {
            ipc_core.request_shutdown();
            IpcResponse::Ok
        }
    });

    let ipc_handle = server::start_server(Arc::clone(&shutdown), handler)?;
    spawn_sync_scheduler(Arc::clone(&core), sync_signal, Arc::clone(&shutdown));

    if open_main_on_start {
        core.open_or_focus_main_window();
    }

    let res = run_headless_tray_loop(Arc::clone(&core), &notifier, rx);

    shutdown.store(true, Ordering::Relaxed);
    ipc_handle.stop();
    core.sync_signal.wake_for_shutdown();
    if let Some(handle) = core.lock_inner().agent_handle.take() {
        handle.stop();
    }
    core.close_all_ui_windows();
    res
}

#[cfg(test)]
impl DaemonCore {
    pub(crate) fn new_for_test(config: AppConfig) -> Arc<Self> {
        let (tx, _rx) = mpsc::channel();
        let notifier = TrayNotifier::new(tx);
        let sync_signal = Arc::new(SyncSignal::new());
        let shutdown = Arc::new(AtomicBool::new(false));
        Arc::new(Self {
            inner: Mutex::new(DaemonInner {
                auth_status: AuthStatus::LoggedOut,
                sync_status: SyncStatus::Idle,
                agent_paused: false,
                bw_session: None,
                user_sym_key: None,
                decrypted_keys: Vec::new(),
                session_approvals: Vec::new(),
                audit_logs: Vec::new(),
                config,
                active_approval: None,
                approval_queue: VecDeque::new(),
                approval_waiters: HashMap::new(),
                main_ui_child: None,
                approve_ui_child: None,
                agent_handle: None,
            }),
            bw_client: BitwardenClient::new(),
            agent_status: Arc::new(Mutex::new(AgentServerStatus::Starting)),
            tray_notifier: notifier,
            sync_signal,
            shutdown,
            seq: AtomicU64::new(1),
        })
    }

    pub(crate) fn seed_unlocked_keys_for_test(&self, keys: Vec<DecryptedSshKey>) {
        let mut guard = self.lock_inner();
        guard.auth_status = AuthStatus::Unlocked {
            email: "test@example.com".to_string(),
            server_url: "https://vault.bitwarden.com".to_string(),
        };
        guard.decrypted_keys = keys;
    }
}

#[cfg(test)]
mod tests {
    use signature::Verifier;
    use ssh_key::private::{Ed25519Keypair, KeypairData};
    use ssh_key::{HashAlg, PrivateKey};

    use crate::core::models::ApprovalMode;

    use super::*;

    fn make_test_key(seed_byte: u8, name: &str, id: &str) -> (DecryptedSshKey, ssh_key::PublicKey) {
        let kp = Ed25519Keypair::from_seed(&[seed_byte; 32]);
        let pk = PrivateKey::new(KeypairData::Ed25519(kp), name).unwrap();
        let pub_key = pk.public_key().clone();
        let pem = pk.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let decrypted = DecryptedSshKey {
            info: SshKeyInfo {
                id: id.to_string(),
                name: name.to_string(),
                key_type: pub_key.algorithm().as_str().to_string(),
                fingerprint: pub_key.fingerprint(HashAlg::Sha256).to_string(),
                public_key: pub_key.to_openssh().unwrap(),
                updated_at: Utc::now(),
            },
            public_key_blob: pub_key.to_bytes().unwrap(),
            private_key_openssh: pem,
        };
        (decrypted, pub_key)
    }

    #[test]
    fn lock_and_logout_clear_secrets_and_fail_pending_waiters() {
        let core = DaemonCore::new_for_test(AppConfig::default());
        let (key, _) = make_test_key(1, "prod-key", "k1");
        let fp = key.info.fingerprint.clone();
        let name = key.info.name.clone();
        core.seed_unlocked_keys_for_test(vec![key]);

        let (tx1, rx1) = mpsc::channel();
        let (tx2, rx2) = mpsc::channel();
        {
            let mut guard = core.lock_inner();
            guard.session_approvals.push(SessionApprovalInfo {
                key_fingerprint: fp.clone(),
                key_name: name,
                client_process: "ssh.exe".to_string(),
                expires_at: Utc::now() + ChronoDuration::minutes(10),
            });
            guard.active_approval = Some(SignRequest {
                request_id: "r1".to_string(),
                key_id: "k1".to_string(),
                key_name: "prod-key".to_string(),
                key_type: "ssh-ed25519".to_string(),
                key_fingerprint: fp,
                client_process: "ssh.exe".to_string(),
                client_pid: 100,
                target_host: "example.com".to_string(),
                created_at: Utc::now(),
                timeout_secs: 30,
            });
            guard.approval_waiters.insert("r1".to_string(), tx1);
            guard.approval_waiters.insert("r2".to_string(), tx2);
        }

        core.lock_vault();
        assert!(!rx1.recv().unwrap());
        assert!(!rx2.recv().unwrap());
        let snap = core.snapshot();
        assert!(matches!(snap.auth_status, AuthStatus::Locked { .. }));
        assert!(snap.keys.is_empty());
        assert!(snap.session_approvals.is_empty());
        assert_eq!(snap.pending_approval_count, 0);

        core.logout();
        assert!(matches!(core.snapshot().auth_status, AuthStatus::LoggedOut));
    }

    #[test]
    fn mcp_snapshot_enforces_least_privilege_states() {
        let cfg = AppConfig {
            mcp_enabled: false,
            ..Default::default()
        };
        let core = DaemonCore::new_for_test(cfg);
        let (key, _) = make_test_key(2, "mcp-key", "k2");

        assert_eq!(core.mcp_snapshot().vault_state, VaultState::LoggedOut);
        assert!(core.mcp_snapshot().keys.is_empty());

        core.seed_unlocked_keys_for_test(vec![key]);
        assert!(!core.mcp_snapshot().mcp_enabled);
        assert!(core.mcp_snapshot().keys.is_empty());

        {
            let mut guard = core.lock_inner();
            guard.config.mcp_enabled = true;
        }
        assert_eq!(core.mcp_snapshot().vault_state, VaultState::Unlocked);
        assert_eq!(core.mcp_snapshot().keys.len(), 1);

        core.set_paused(true);
        assert!(core.mcp_snapshot().agent_paused);
        assert!(core.mcp_snapshot().keys.is_empty());

        core.set_paused(false);
        core.lock_vault();
        assert_eq!(core.mcp_snapshot().vault_state, VaultState::Locked);
        assert!(core.mcp_snapshot().keys.is_empty());
    }

    #[test]
    fn agent_sign_request_policy_signing_and_audit_log_cap() {
        let cfg = AppConfig {
            approval_mode: ApprovalMode::AutoApprove,
            ..Default::default()
        };
        let core = DaemonCore::new_for_test(cfg);
        let (key, pub_key) = make_test_key(3, "auto-key", "k3");
        let blob = key.public_key_blob.clone();
        core.seed_unlocked_keys_for_test(vec![key]);

        let msg = b"verify-me-openssh";
        let sig_blob = core
            .agent_sign_request(&blob, msg, 0, "ssh.exe".to_string(), 42, "host".to_string())
            .unwrap();
        let sig = ssh_key::Signature::try_from(sig_blob.as_slice()).unwrap();
        Verifier::verify(&pub_key, msg, &sig).unwrap();

        {
            let mut guard = core.lock_inner();
            guard.config.approval_mode = ApprovalMode::DenyAll;
        }
        for i in 0..205 {
            let err = core.agent_sign_request(
                &blob,
                msg,
                0,
                "ssh.exe".to_string(),
                i,
                "host".to_string(),
            );
            assert!(err.is_err());
        }
        assert_eq!(core.snapshot().audit_logs.len(), 200);

        core.clear_audit_logs();
        assert!(core.snapshot().audit_logs.is_empty());
    }

    #[test]
    fn approval_queue_approve_session_caches_and_queued_timeout_cleans_up() {
        let cfg = AppConfig {
            approval_mode: ApprovalMode::AskOncePerSession,
            approval_timeout_secs: 30,
            session_cache_ttl_secs: 300,
            ..Default::default()
        };
        let core = DaemonCore::new_for_test(cfg);
        let (key, pub_key) = make_test_key(4, "prompt-key", "k4");
        let blob = key.public_key_blob.clone();
        core.seed_unlocked_keys_for_test(vec![key]);

        let c1 = Arc::clone(&core);
        let b1 = blob.clone();
        let t1 = thread::spawn(move || {
            c1.agent_sign_request(&b1, b"msg1", 0, "ssh.exe".to_string(), 1, "h1".to_string())
        });

        let req1_id = loop {
            if let Some(id) = core
                .lock_inner()
                .active_approval
                .as_ref()
                .map(|r| r.request_id.clone())
            {
                break id;
            }
            thread::sleep(Duration::from_millis(5));
        };

        let c2 = Arc::clone(&core);
        let b2 = blob.clone();
        let t2 = thread::spawn(move || {
            c2.agent_sign_request(&b2, b"msg2", 0, "ssh.exe".to_string(), 2, "h2".to_string())
        });

        let req2_id = loop {
            if let Some(id) = core
                .lock_inner()
                .approval_queue
                .front()
                .map(|r| r.request_id.clone())
            {
                break id;
            }
            thread::sleep(Duration::from_millis(5));
        };

        assert!(core.get_pending_approval(&req1_id).is_some());
        assert!(core.get_pending_approval(&req2_id).is_some());

        let timeout_entry = core
            .submit_approval(&req2_id, ApprovalAction::Timeout)
            .unwrap();
        assert_eq!(timeout_entry.outcome, DecisionOutcome::TimedOut);
        assert!(t2.join().unwrap().is_err());
        assert!(core.get_pending_approval(&req2_id).is_none());

        let approve_entry = core
            .submit_approval(&req1_id, ApprovalAction::ApproveSession)
            .unwrap();
        assert_eq!(approve_entry.outcome, DecisionOutcome::ApprovedSession);
        let sig1 = t1.join().unwrap().unwrap();
        let parsed1 = ssh_key::Signature::try_from(sig1.as_slice()).unwrap();
        Verifier::verify(&pub_key, b"msg1", &parsed1).unwrap();

        let sig_cached = core
            .agent_sign_request(&blob, b"msg3", 0, "SSH.EXE".to_string(), 3, "h3".to_string())
            .unwrap();
        let parsed3 = ssh_key::Signature::try_from(sig_cached.as_slice()).unwrap();
        Verifier::verify(&pub_key, b"msg3", &parsed3).unwrap();
        assert_eq!(
            core.snapshot().audit_logs[0].outcome,
            DecisionOutcome::ApprovedSessionCache
        );

        core.clear_session_cache();
        assert!(core.snapshot().session_approvals.is_empty());
    }

    #[test]
    fn approval_queue_enforces_max_pending_limit() {
        let cfg = AppConfig {
            approval_mode: ApprovalMode::AlwaysAsk,
            ..Default::default()
        };
        let core = DaemonCore::new_for_test(cfg);
        let (key, _) = make_test_key(5, "queue-key", "k5");
        let blob = key.public_key_blob.clone();
        let fp = key.info.fingerprint.clone();
        core.seed_unlocked_keys_for_test(vec![key]);

        {
            let mut guard = core.lock_inner();
            let mk_req = |id: &str| SignRequest {
                request_id: id.to_string(),
                key_id: "k5".to_string(),
                key_name: "queue-key".to_string(),
                key_type: "ssh-ed25519".to_string(),
                key_fingerprint: fp.clone(),
                client_process: "ssh.exe".to_string(),
                client_pid: 1,
                target_host: "h".to_string(),
                created_at: Utc::now(),
                timeout_secs: 30,
            };
            guard.active_approval = Some(mk_req("active-0"));
            for i in 0..MAX_PENDING_APPROVALS {
                guard.approval_queue.push_back(mk_req(&format!("q-{i}")));
            }
        }

        let res = core.agent_sign_request(&blob, b"overflow", 0, "ssh.exe".to_string(), 99, "h".to_string());
        assert!(res.is_err());
        assert_eq!(
            core.snapshot().audit_logs[0].outcome,
            DecisionOutcome::DeniedPolicy
        );
    }
}
