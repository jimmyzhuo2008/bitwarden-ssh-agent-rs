pub mod peer_context;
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
