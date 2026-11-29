use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::{
    AccessRule, ApprovalMode, HostKeyRule, LanguagePreference, ThemePreference,
    default_agent_pipe_name,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub device_id: String,
    pub language: LanguagePreference,
    pub theme: ThemePreference,
    pub server_url: String,
    pub last_email: String,
    pub agent_pipe_name: String,
    pub sync_interval_secs: u64,
    pub approval_mode: ApprovalMode,
    pub session_cache_ttl_secs: u64,
    pub approval_timeout_secs: u64,
    pub start_on_login: bool,
    pub mcp_enabled: bool,
    pub host_routing_enabled: bool,
    pub route_exclude_bound_keys_on_fallback: bool,
    pub host_routes: Vec<HostKeyRule>,
    pub whitelist: Vec<AccessRule>,
    pub blacklist: Vec<AccessRule>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            device_id: Uuid::new_v4().to_string(),
            language: LanguagePreference::System,
            theme: ThemePreference::System,
            server_url: "https://vault.bitwarden.com".to_string(),
            last_email: String::new(),
            agent_pipe_name: default_agent_pipe_name(),
            sync_interval_secs: 900,
            approval_mode: ApprovalMode::AlwaysAsk,
            session_cache_ttl_secs: 900,
            approval_timeout_secs: 30,
            start_on_login: false,
            mcp_enabled: true,
            host_routing_enabled: true,
            route_exclude_bound_keys_on_fallback: false,
            host_routes: Vec::new(),
            whitelist: Vec::new(),
            blacklist: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn config_path() -> Option<PathBuf> {
        ProjectDirs::from("io", "bitwarden-ssh-agent", "bw-ssh-agent")
            .map(|dirs| dirs.config_dir().join("config.json"))
    }

    pub fn sanitize(&mut self) {
        self.approval_timeout_secs = self.approval_timeout_secs.clamp(5, 600);
        self.session_cache_ttl_secs = self.session_cache_ttl_secs.clamp(60, 86_400);
        if self.sync_interval_secs != 0 {
            self.sync_interval_secs = self.sync_interval_secs.clamp(60, 86_400);
        }
        if self.device_id.trim().is_empty() {
            self.device_id = Uuid::new_v4().to_string();
        }
        if self.agent_pipe_name.trim().is_empty() {
            self.agent_pipe_name = default_agent_pipe_name();
        }
        if is_legacy_demo_email(&self.last_email) {
            self.last_email.clear();
        }
    }

    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        let mut cfg: Self = match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
            Err(_) => Self::default(),
        };
        let had_empty_device_id = cfg.device_id.trim().is_empty();
        let had_demo_email = is_legacy_demo_email(&cfg.last_email);
        cfg.sanitize();
        if had_empty_device_id || had_demo_email {
            let _ = cfg.save();
        }
        cfg
    }

    pub fn save(&self) -> Result<(), String> {
        let mut sanitized = self.clone();
        sanitized.sanitize();

        let Some(path) = Self::config_path() else {
            return Err("Could not determine config directory".to_string());
        };
        let json = serde_json::to_string_pretty(&sanitized)
            .map_err(|e| format!("Failed to serialize config: {e}"))?;

        write_file_atomically(&path, json.as_bytes())
    }
}

fn is_legacy_demo_email(email: &str) -> bool {
    email.eq_ignore_ascii_case("demo@bitwarden.com")
        || email.eq_ignore_ascii_case("demo@bitwarden.local")
}

fn write_file_atomically(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid config path".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("Failed to create config dir: {e}"))?;

    #[cfg(not(target_os = "windows"))]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let tmp_path = parent.join(format!(".config.json.tmp.{}", Uuid::new_v4()));
    let write_result = (|| -> Result<(), String> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(not(target_os = "windows"))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp_path)
            .map_err(|e| format!("Failed to create temp config file: {e}"))?;
        file.write_all(content)
            .map_err(|e| format!("Failed to write temp config file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("Failed to flush temp config file: {e}"))?;
        drop(file);
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("Failed to replace config file: {e}"))?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_defaults() {
        let cfg = AppConfig::default();
        assert!(!cfg.device_id.is_empty());
        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, decoded);

        let partial: AppConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(partial.approval_mode, ApprovalMode::AlwaysAsk);
        assert_eq!(partial.sync_interval_secs, 900);
        assert_eq!(partial.language, LanguagePreference::System);
        assert_eq!(partial.theme, ThemePreference::System);
        assert!(partial.mcp_enabled);
        assert!(partial.host_routing_enabled);
        assert!(!partial.route_exclude_bound_keys_on_fallback);
        assert!(partial.host_routes.is_empty());
    }

    #[test]
    fn config_sanitize_clamps_bounds() {
        let mut cfg = AppConfig {
            approval_timeout_secs: 1,
            session_cache_ttl_secs: 10,
            sync_interval_secs: 5,
            device_id: "   ".to_string(),
            agent_pipe_name: "".to_string(),
            ..Default::default()
        };
        cfg.sanitize();
        assert_eq!(cfg.approval_timeout_secs, 5);
        assert_eq!(cfg.session_cache_ttl_secs, 60);
        assert_eq!(cfg.sync_interval_secs, 60);
        assert!(!cfg.device_id.trim().is_empty());
        assert!(!cfg.agent_pipe_name.trim().is_empty());
    }
}
