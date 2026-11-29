pub mod api;
pub mod crypto;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use bw_ssh_agent_shared::models::SshKeyInfo;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitwardenEndpoints {
    pub server_url: String,
    pub identity_url: String,
    pub api_url: String,
}

fn is_loopback_authority(authority: &str) -> bool {
    let lower = authority.to_ascii_lowercase();
    if lower == "localhost" || lower == "127.0.0.1" || lower == "[::1]" {
        return true;
    }
    if let Some(port) = lower.strip_prefix("localhost:") {
        return !port.is_empty() && port.chars().all(|c| c.is_ascii_digit());
    }
    if let Some(port) = lower.strip_prefix("127.0.0.1:") {
        return !port.is_empty() && port.chars().all(|c| c.is_ascii_digit());
    }
    if let Some(port) = lower.strip_prefix("[::1]:") {
        return !port.is_empty() && port.chars().all(|c| c.is_ascii_digit());
    }
    false
}

impl BitwardenEndpoints {
    pub fn from_server_url(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err("Server URL cannot be empty".to_string());
        }
        if trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '@' | '\\'))
        {
            return Err("Server URL contains invalid characters".to_string());
        }

        let lower_raw = trimmed.to_ascii_lowercase();
        let (is_http, without_scheme) = if lower_raw.starts_with("http://") {
            (true, &trimmed[7..])
        } else if lower_raw.starts_with("https://") {
            (false, &trimmed[8..])
        } else {
            (false, trimmed)
        };

        let authority = without_scheme.split('/').next().unwrap_or("");
        if authority.is_empty() {
            return Err("Server URL must include a valid host".to_string());
        }

        if is_http && !is_loopback_authority(authority) {
            return Err("HTTPS is required for non-local Bitwarden servers".to_string());
        }

        let scheme = if is_http { "http" } else { "https" };
        let normalized = format!("{scheme}://{without_scheme}");
        let lower = normalized.to_ascii_lowercase();

        if lower == "https://vault.bitwarden.com" || lower == "https://bitwarden.com" {
            return Ok(Self {
                server_url: "https://vault.bitwarden.com".to_string(),
                identity_url: "https://identity.bitwarden.com".to_string(),
                api_url: "https://api.bitwarden.com".to_string(),
            });
        }
        if lower == "https://vault.bitwarden.eu" || lower == "https://bitwarden.eu" {
            return Ok(Self {
                server_url: "https://vault.bitwarden.eu".to_string(),
                identity_url: "https://identity.bitwarden.eu".to_string(),
                api_url: "https://api.bitwarden.eu".to_string(),
            });
        }

        Ok(Self {
            server_url: normalized.clone(),
            identity_url: format!("{normalized}/identity"),
            api_url: format!("{normalized}/api"),
        })
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecryptedSshKey {
    #[zeroize(skip)]
    pub info: SshKeyInfo,
    #[zeroize(skip)]
    pub public_key_blob: Vec<u8>,
    pub private_key_openssh: Zeroizing<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_cloud_and_self_hosted_endpoints() {
        let com = BitwardenEndpoints::from_server_url("https://vault.bitwarden.com/").unwrap();
        assert_eq!(com.identity_url, "https://identity.bitwarden.com");
        assert_eq!(com.api_url, "https://api.bitwarden.com");

        let eu = BitwardenEndpoints::from_server_url("vault.bitwarden.eu").unwrap();
        assert_eq!(eu.identity_url, "https://identity.bitwarden.eu");
        assert_eq!(eu.api_url, "https://api.bitwarden.eu");

        let sh = BitwardenEndpoints::from_server_url("https://bw.mycorp.internal/").unwrap();
        assert_eq!(sh.identity_url, "https://bw.mycorp.internal/identity");
        assert_eq!(sh.api_url, "https://bw.mycorp.internal/api");
    }

    #[test]
    fn rejects_remote_http_and_url_injection_allows_loopback_http() {
        assert!(BitwardenEndpoints::from_server_url("http://localhost:8080").is_ok());
        assert!(BitwardenEndpoints::from_server_url("http://127.0.0.1:8080").is_ok());
        assert!(BitwardenEndpoints::from_server_url("http://[::1]:8080").is_ok());
        assert!(BitwardenEndpoints::from_server_url("http://vault.example.com").is_err());
        assert!(BitwardenEndpoints::from_server_url("https://user@vault.bitwarden.com").is_err());
        assert!(BitwardenEndpoints::from_server_url("https://vault.bitwarden.com?x=1").is_err());
        assert!(BitwardenEndpoints::from_server_url("https://vault.bitwarden.com#frag").is_err());
        assert!(BitwardenEndpoints::from_server_url("https://vault.bitwarden.com\\path").is_err());
    }
}
