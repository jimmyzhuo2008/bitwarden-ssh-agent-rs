pub mod protocol;
pub mod server;
pub mod signer;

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
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
            && !xdg.trim().is_empty()
        {
            return std::path::PathBuf::from(xdg)
                .join("bw-ssh-agent.sock")
                .display()
                .to_string();
        }
        let user = std::env::var("USER").unwrap_or_else(|_| "user".to_string());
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
