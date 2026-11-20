pub mod event_loop;
pub mod sync;
pub mod tray;

use std::collections::{HashMap, VecDeque};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};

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
    RuleTarget, SessionApprovalInfo, SignRequest, SshKeyInfo, SyncStatus,
};
use crate::core::policy::{PolicyOutcome, evaluate_request};
use crate::daemon::event_loop::{TrayCommand, TrayNotifier, run_headless_tray_loop};
use crate::daemon::sync::{SyncSignal, spawn_sync_scheduler};
use crate::daemon::tray::TrayViewState;
use crate::ipc::client;
use crate::ipc::protocol::{IpcRequest, IpcResponse};
use crate::ipc::server;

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

    fn start_or_restart_agent_server(self: &Arc<Self>, pipe_name: &str) {
        let old = self.inner.lock().unwrap().agent_handle.take();
        if let Some(handle) = old {
            handle.stop();
            thread::sleep(Duration::from_millis(80));
        }

        if let Ok(mut st) = self.agent_status.lock() {
            *st = AgentServerStatus::Starting;
        }
        let handle = start_agent_server(
            Arc::clone(self),
            pipe_name,
            Arc::clone(&self.agent_status),
        );
        self.inner.lock().unwrap().agent_handle = Some(handle);
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{}-{n}", Utc::now().timestamp_millis())
    }

    pub fn tray_view_state(&self) -> TrayViewState {
        let guard = self.inner.lock().unwrap();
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
        self.inner.lock().unwrap().config.sync_interval_secs
    }

    pub fn is_unlocked(&self) -> bool {
        self.inner.lock().unwrap().auth_status.is_unlocked()
    }

    pub fn snapshot(&self) -> DaemonSnapshot {
        let mut guard = self.inner.lock().unwrap();
        let now = Utc::now();
        guard.session_approvals.retain(|s| s.expires_at > now);
        let pending_approval_count =
            usize::from(guard.active_approval.is_some()) + guard.approval_queue.len();
        let keys: Vec<SshKeyInfo> = guard.decrypted_keys.iter().map(|k| k.info.clone()).collect();
        let agent_status = self
            .agent_status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();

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
        let device_id = self.inner.lock().unwrap().config.device_id.clone();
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
                let normalized_url = session.endpoints.server_url.clone();
                let clean_email = session.email.clone();
                {
                    let mut guard = self.inner.lock().unwrap();
                    guard.bw_session = Some(*session);
                    guard.user_sym_key = Some(*user_key);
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
                IpcResponse::Snapshot(self.snapshot())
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
        let device_id = self.inner.lock().unwrap().config.device_id.clone();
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
        let device_id = self.inner.lock().unwrap().config.device_id.clone();
        match self.bw_client.login_with_api_key(
            &server_url,
            &client_id,
            &client_secret,
            &master_password,
            &device_id,
        ) {
            Ok((session, user_key)) => {
                let normalized_url = session.endpoints.server_url.clone();
                let clean_email = session.email.clone();
                {
                    let mut guard = self.inner.lock().unwrap();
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
                IpcResponse::Snapshot(self.snapshot())
            }
            Err(err) => IpcResponse::Error(err),
        }
    }

    pub fn unlock(&self, password: String) -> Result<(), String> {
        let user_key = {
            let guard = self.inner.lock().unwrap();
            let session = guard
                .bw_session
                .as_ref()
                .ok_or_else(|| "No active Bitwarden session; please sign in again".to_string())?;
            self.bw_client.unlock_local(session, &password)?
        };

        {
            let mut guard = self.inner.lock().unwrap();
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
            let mut guard = self.inner.lock().unwrap();
            if let AuthStatus::Unlocked { email, server_url } = guard.auth_status.clone() {
                guard.auth_status = AuthStatus::Locked { email, server_url };
            }
            guard.user_sym_key = None;
            guard.decrypted_keys.clear();
            guard.session_approvals.clear();
            guard.active_approval = None;
            guard.approval_queue.clear();
            for (_, tx) in guard.approval_waiters.drain() {
                let _ = tx.send(false);
            }
        }
        self.refresh_tray();
    }

    pub fn logout(&self) {
        {
            let mut guard = self.inner.lock().unwrap();
            guard.auth_status = AuthStatus::LoggedOut;
            guard.sync_status = SyncStatus::Idle;
            guard.bw_session = None;
            guard.user_sym_key = None;
            guard.decrypted_keys.clear();
            guard.session_approvals.clear();
            guard.active_approval = None;
            guard.approval_queue.clear();
            for (_, tx) in guard.approval_waiters.drain() {
                let _ = tx.send(false);
            }
        }
        self.refresh_tray();
    }

    pub fn set_paused(&self, paused: bool) {
        {
            let mut guard = self.inner.lock().unwrap();
            guard.agent_paused = paused;
        }
        self.refresh_tray();
    }

    pub fn toggle_paused(&self) {
        let next = !self.inner.lock().unwrap().agent_paused;
        self.set_paused(next);
    }

    pub fn request_async_sync(&self) {
        self.sync_signal.trigger_now();
    }

    pub fn perform_sync(&self) -> Result<(), String> {
        let (maybe_session, maybe_key) = {
            let mut guard = self.inner.lock().unwrap();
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
                let mut guard = self.inner.lock().unwrap();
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
            let mut guard = self.inner.lock().unwrap();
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

        match self.inner.lock().unwrap().sync_status.clone() {
            SyncStatus::Error { message } => Err(message),
            _ => Ok(()),
        }
    }

    pub fn update_config(self: &Arc<Self>, new_config: AppConfig) -> Result<(), String> {
        let interval_changed;
        let pipe_changed;
        let new_pipe = new_config.agent_pipe_name.clone();
        {
            let mut guard = self.inner.lock().unwrap();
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
        self.inner.lock().unwrap().session_approvals.clear();
    }

    pub fn clear_audit_logs(&self) {
        self.inner.lock().unwrap().audit_logs.clear();
    }

    pub fn agent_identities(&self) -> Vec<(Vec<u8>, String)> {
        let guard = self.inner.lock().unwrap();
        if !guard.auth_status.is_unlocked() || guard.agent_paused {
            return Vec::new();
        }
        guard
            .decrypted_keys
            .iter()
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
            let mut guard = self.inner.lock().unwrap();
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
                let mut guard = self.inner.lock().unwrap();
                self.push_audit(&mut guard, &req, outcome, reason);
                true
            }
            PolicyOutcome::Deny { outcome, reason } => {
                let mut guard = self.inner.lock().unwrap();
                self.push_audit(&mut guard, &req, outcome, reason);
                false
            }
            PolicyOutcome::PromptUser => {
                let (tx, rx) = mpsc::channel::<bool>();
                let req_id = req.request_id.clone();
                let spawn_now = {
                    let mut guard = self.inner.lock().unwrap();
                    guard.approval_waiters.insert(req_id.clone(), tx);
                    if guard.active_approval.is_none() {
                        guard.active_approval = Some(req.clone());
                        true
                    } else {
                        guard.approval_queue.push_back(req.clone());
                        false
                    }
                };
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
            let guard = self.inner.lock().unwrap();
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
        let guard = self.inner.lock().unwrap();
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
            let mut guard = self.inner.lock().unwrap();
            let req = if guard
                .active_approval
                .as_ref()
                .is_some_and(|r| r.request_id == request_id)
            {
                guard.active_approval.take().unwrap()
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

            if let Some(next_req) = guard.approval_queue.pop_front() {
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
        let mut guard = self.inner.lock().unwrap();
        if let Some(child) = guard.main_ui_child.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    #[cfg(target_os = "windows")]
                    focus_window_by_title("Bitwarden SSH Agent");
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
        if let Ok(child) = spawn_self_ui(&["--ui", "approve", "--request-id", request_id]) {
            let mut guard = self.inner.lock().unwrap();
            if let Some(mut prev) = guard.approve_ui_child.take() {
                let _ = prev.try_wait();
            }
            guard.approve_ui_child = Some(child);
        }
    }

    /// Gracefully closes and terminates any foreground UI windows spawned by this daemon.
    pub fn close_all_ui_windows(&self) {
        #[cfg(target_os = "windows")]
        {
            close_window_by_title("Bitwarden SSH Agent");
            close_window_by_title("Bitwarden SSH Agent — Approval");
        }

        let (mut main_child, mut approve_child) = {
            let mut guard = self.inner.lock().unwrap();
            for (_, tx) in guard.approval_waiters.drain() {
                let _ = tx.send(false);
            }
            (guard.main_ui_child.take(), guard.approve_ui_child.take())
        };

        // Give WM_CLOSE a brief moment to exit cleanly before forcing termination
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
        if let Some(handle) = self.inner.lock().unwrap().agent_handle.take() {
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
fn focus_window_by_title(title: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SW_RESTORE, SetForegroundWindow, ShowWindow,
    };
    let mut wide: Vec<u16> = title.encode_utf16().collect();
    wide.push(0);
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), wide.as_ptr());
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(target_os = "windows")]
fn close_window_by_title(title: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, WM_CLOSE};
    let mut wide: Vec<u16> = title.encode_utf16().collect();
    wide.push(0);
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), wide.as_ptr());
        if !hwnd.is_null() {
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

    let initial_pipe = core.inner.lock().unwrap().config.agent_pipe_name.clone();
    core.start_or_restart_agent_server(&initial_pipe);

    let ipc_core = Arc::clone(&core);
    let handler = Arc::new(move |req: IpcRequest| match req {
        IpcRequest::Ping => IpcResponse::Ok,
        IpcRequest::FocusOrOpenMain => {
            ipc_core.open_or_focus_main_window();
            IpcResponse::Ok
        }
        IpcRequest::GetSnapshot => IpcResponse::Snapshot(ipc_core.snapshot()),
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
            Ok(()) => IpcResponse::Snapshot(ipc_core.snapshot()),
            Err(e) => IpcResponse::Error(e),
        },
        IpcRequest::Lock => {
            ipc_core.lock_vault();
            IpcResponse::Snapshot(ipc_core.snapshot())
        }
        IpcRequest::Logout => {
            ipc_core.logout();
            IpcResponse::Snapshot(ipc_core.snapshot())
        }
        IpcRequest::TriggerSync => match ipc_core.perform_sync() {
            Ok(()) => IpcResponse::Snapshot(ipc_core.snapshot()),
            Err(e) => IpcResponse::Error(e),
        },
        IpcRequest::SetPaused(paused) => {
            ipc_core.set_paused(paused);
            IpcResponse::Snapshot(ipc_core.snapshot())
        }
        IpcRequest::UpdateConfig(cfg) => match ipc_core.update_config(cfg) {
            Ok(()) => IpcResponse::Snapshot(ipc_core.snapshot()),
            Err(e) => IpcResponse::Error(e),
        },
        IpcRequest::ClearSessionCache => {
            ipc_core.clear_session_cache();
            IpcResponse::Snapshot(ipc_core.snapshot())
        }
        IpcRequest::ClearAuditLogs => {
            ipc_core.clear_audit_logs();
            IpcResponse::Snapshot(ipc_core.snapshot())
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

    server::start_server(Arc::clone(&shutdown), handler)?;
    spawn_sync_scheduler(Arc::clone(&core), sync_signal, Arc::clone(&shutdown));

    if open_main_on_start {
        core.open_or_focus_main_window();
    }

    let res = run_headless_tray_loop(Arc::clone(&core), &notifier, rx);

    // Ensure all background threads, SSH agent pipe, and foreground UI windows shut down cleanly
    shutdown.store(true, Ordering::Relaxed);
    core.sync_signal.wake_for_shutdown();
    if let Some(handle) = core.inner.lock().unwrap().agent_handle.take() {
        handle.stop();
    }
    core.close_all_ui_windows();
    #[cfg(not(target_os = "windows"))]
    {
        let _ = std::fs::remove_file(crate::ipc::unix_socket_path());
    }
    res
}
