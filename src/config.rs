use std::fs;
use std::path::PathBuf;

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::agent::default_agent_pipe_name;
use crate::core::models::{AccessRule, ApprovalMode, LanguagePreference, ThemePreference};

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

    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        let mut cfg: Self = match fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
            Err(_) => Self::default(),
        };
        if cfg.device_id.trim().is_empty() {
            cfg.device_id = Uuid::new_v4().to_string();
            let _ = cfg.save();
        }
        if cfg.agent_pipe_name.trim().is_empty() {
            cfg.agent_pipe_name = default_agent_pipe_name();
        }
        if cfg.last_email.eq_ignore_ascii_case("demo@bitwarden.com")
            || cfg.last_email.eq_ignore_ascii_case("demo@bitwarden.local")
        {
            cfg.last_email.clear();
            let _ = cfg.save();
        }
        cfg
    }

    pub fn save(&self) -> Result<(), String> {
        let Some(path) = Self::config_path() else {
            return Err("Could not determine config directory".to_string());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed to create config dir: {e}"))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize config: {e}"))?;
        fs::write(&path, json).map_err(|e| format!("Failed to write config: {e}"))?;
        Ok(())
    }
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
    }
}
