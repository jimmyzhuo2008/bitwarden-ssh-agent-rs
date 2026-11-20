pub mod api;
pub mod crypto;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::core::models::SshKeyInfo;

/// Resolved Bitwarden Identity & API base URLs from a user-provided server URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitwardenEndpoints {
    pub server_url: String,
    pub identity_url: String,
    pub api_url: String,
}

impl BitwardenEndpoints {
    pub fn from_server_url(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err("Server URL cannot be empty".to_string());
        }

        let normalized = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_string()
        } else {
            format!("https://{trimmed}")
        };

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

        // Self-hosted Bitwarden / Vaultwarden standard layout
        Ok(Self {
            server_url: normalized.clone(),
            identity_url: format!("{normalized}/identity"),
            api_url: format!("{normalized}/api"),
        })
    }
}

/// Decrypted SSH key kept strictly inside the resident daemon's memory.
/// Private key material is zeroized automatically when dropped (on Lock / Logout / Quit).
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
}
