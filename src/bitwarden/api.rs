use std::collections::HashMap;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;
use ssh_key::{HashAlg, PrivateKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::bitwarden::crypto::{
    KdfParams, SymmetricKey, decrypt_cipher_string, decrypt_cipher_string_utf8,
    decrypt_rsa_cipher_string, decrypt_symmetric_key, derive_master_key,
    derive_master_password_hash, stretch_master_key,
};
use crate::bitwarden::{BitwardenEndpoints, DecryptedSshKey};
use crate::core::models::{SshKeyInfo, TwoFactorChallenge, TwoFactorProvider};

const CLIENT_NAME: &str = "desktop";
const CLIENT_VERSION: &str = "2025.2.0";

#[derive(Debug, Clone)]
pub struct TwoFactorSubmission {
    pub provider: u8,
    pub token: String,
    pub remember: bool,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub enum RefreshCredential {
    RefreshToken(Zeroizing<String>),
    ApiKey {
        client_id: Zeroizing<String>,
        client_secret: Zeroizing<String>,
    },
}

/// Persistent authenticated session kept in daemon RAM (even while locked, tokens remain so
/// unlock only requires re-deriving the local symmetric key from Master Password).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BitwardenSession {
    #[zeroize(skip)]
    pub endpoints: BitwardenEndpoints,
    #[zeroize(skip)]
    pub email: String,
    #[zeroize(skip)]
    pub kdf: KdfParams,
    #[zeroize(skip)]
    pub encrypted_user_key: String,
    #[zeroize(skip)]
    pub device_id: String,
    pub access_token: Zeroizing<String>,
    #[zeroize(skip)]
    pub token_expires_at: DateTime<Utc>,
    pub refresh_credential: RefreshCredential,
}

pub enum PasswordLoginOutcome {
    Authenticated {
        session: Box<BitwardenSession>,
        user_key: Box<SymmetricKey>,
    },
    TwoFactorRequired(TwoFactorChallenge),
    NewDeviceVerificationRequired {
        message: String,
    },
}

pub struct BitwardenClient {
    agent: ureq::Agent,
}

impl BitwardenClient {
    pub fn new() -> Self {
        let cfg = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(25)))
            .http_status_as_error(false)
            .build();
        Self { agent: cfg.into() }
    }

    fn device_type_str() -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "2" // macOS Desktop
        }
        #[cfg(target_os = "windows")]
        {
            "3" // Windows Desktop
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            "4" // Linux Desktop
        }
    }

    pub fn prelogin(
        &self,
        endpoints: &BitwardenEndpoints,
        email: &str,
    ) -> Result<KdfParams, String> {
        let url = format!("{}/accounts/prelogin", endpoints.identity_url);
        let payload = serde_json::json!({ "email": email.trim() });

        let mut resp = self
            .agent
            .post(&url)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("User-Agent", "Bitwarden-SSH-Agent-RS/0.1")
            .send_json(&payload)
            .map_err(|e| format!("Prelogin request failed: {e}"))?;

        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("Failed reading prelogin response: {e}"))?;

        if status != 200 {
            return Err(extract_api_error(&body, status, "Prelogin failed"));
        }

        let parsed: PreloginResp = serde_json::from_str(&body)
            .map_err(|e| format!("Failed parsing prelogin JSON: {e}"))?;
        KdfParams::from_raw(
            parsed.kdf,
            parsed.kdf_iterations,
            parsed.kdf_memory,
            parsed.kdf_parallelism,
        )
    }

    pub fn login_with_password(
        &self,
        server_url: &str,
        email: &str,
        password: &str,
        device_id: &str,
        two_factor: Option<TwoFactorSubmission>,
        new_device_otp: Option<&str>,
    ) -> Result<PasswordLoginOutcome, String> {
        let endpoints = BitwardenEndpoints::from_server_url(server_url)?;
        let email_clean = email.trim().to_string();
        if !email_clean.contains('@') {
            return Err("Please enter a valid email address".to_string());
        }
        if password.is_empty() {
            return Err("Master password cannot be empty".to_string());
        }

        let kdf = self.prelogin(&endpoints, &email_clean)?;
        let mut master_key = derive_master_key(password, &email_clean, &kdf)?;
        let pw_hash = derive_master_password_hash(&master_key, password);
        let stretched = stretch_master_key(&master_key)?;
        master_key.zeroize();

        let token_url = format!("{}/connect/token", endpoints.identity_url);
        let auth_email_b64 = B64URL.encode(email_clean.to_lowercase().as_bytes());

        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "password".to_string()),
            ("username", email_clean.clone()),
            ("password", pw_hash),
            ("scope", "api offline_access".to_string()),
            ("client_id", "desktop".to_string()),
            ("deviceType", Self::device_type_str().to_string()),
            ("deviceIdentifier", device_id.to_string()),
            ("deviceName", "bw-ssh-agent".to_string()),
        ];

        if let Some(tf) = two_factor {
            form.push(("twoFactorToken", tf.token.trim().to_string()));
            form.push(("twoFactorProvider", tf.provider.to_string()));
            form.push((
                "twoFactorRemember",
                if tf.remember { "1" } else { "0" }.to_string(),
            ));
        }

        if let Some(otp) = new_device_otp
            && !otp.trim().is_empty()
        {
            form.push(("newDeviceOtp", otp.trim().to_string()));
        }

        let form_refs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();

        let mut resp = self
            .agent
            .post(&token_url)
            .header("Auth-Email", &auth_email_b64)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("User-Agent", "Bitwarden-SSH-Agent-RS/0.1")
            .send_form(form_refs)
            .map_err(|e| format!("Token request failed: {e}"))?;

        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("Failed reading token response: {e}"))?;

        if status == 400
            && let Some(outcome) = parse_token_400_challenge(&body)
        {
            return Ok(outcome);
        }

        if status != 200 {
            return Err(extract_api_error(&body, status, "Authentication failed"));
        }

        let token: TokenSuccessResp = serde_json::from_str(&body)
            .map_err(|e| format!("Failed parsing token JSON: {e}"))?;

        let encrypted_user_key = token
            .key
            .ok_or_else(|| "Bitwarden token response did not include encrypted user key".to_string())?;
        let user_key = decrypt_symmetric_key(&encrypted_user_key, &stretched)?;

        let kdf_final = match (token.kdf, token.kdf_iterations) {
            (Some(k), Some(it)) => {
                KdfParams::from_raw(k, it, token.kdf_memory, token.kdf_parallelism).unwrap_or(kdf)
            }
            _ => kdf,
        };

        let expires_at = Utc::now() + ChronoDuration::seconds(token.expires_in.unwrap_or(3600) as i64);
        let refresh = token.refresh_token.unwrap_or_default();

        Ok(PasswordLoginOutcome::Authenticated {
            session: Box::new(BitwardenSession {
                endpoints,
                email: email_clean,
                kdf: kdf_final,
                encrypted_user_key,
                device_id: device_id.to_string(),
                access_token: Zeroizing::new(token.access_token),
                token_expires_at: expires_at,
                refresh_credential: RefreshCredential::RefreshToken(Zeroizing::new(refresh)),
            }),
            user_key: Box::new(user_key),
        })
    }

    /// Explicitly requests Bitwarden to send an Email 2FA login verification code.
    pub fn send_two_factor_email(
        &self,
        server_url: &str,
        email: &str,
        password: &str,
        device_id: &str,
    ) -> Result<(), String> {
        let endpoints = BitwardenEndpoints::from_server_url(server_url)?;
        let email_clean = email.trim().to_string();
        if !email_clean.contains('@') || password.is_empty() {
            return Err("Email and master password are required to send verification email".to_string());
        }

        let kdf = self.prelogin(&endpoints, &email_clean)?;
        let mut master_key = derive_master_key(password, &email_clean, &kdf)?;
        let pw_hash = derive_master_password_hash(&master_key, password);
        master_key.zeroize();

        let url = format!("{}/two-factor/send-email-login", endpoints.api_url);
        let payload = serde_json::json!({
            "email": email_clean,
            "masterPasswordHash": pw_hash,
            "deviceIdentifier": device_id,
        });

        let mut resp = self
            .agent
            .post(&url)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("User-Agent", "Bitwarden-SSH-Agent-RS/0.1")
            .send_json(&payload)
            .map_err(|e| format!("Send verification email request failed: {e}"))?;

        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(extract_api_error(&body, status, "Failed to send email code"));
        }
        Ok(())
    }

    pub fn login_with_api_key(
        &self,
        server_url: &str,
        client_id: &str,
        client_secret: &str,
        master_password: &str,
        device_id: &str,
    ) -> Result<(BitwardenSession, SymmetricKey), String> {
        let endpoints = BitwardenEndpoints::from_server_url(server_url)?;
        let cid = client_id.trim();
        let csec = client_secret.trim();
        if cid.is_empty() || csec.is_empty() {
            return Err("Client ID and Client Secret cannot be empty".to_string());
        }
        if master_password.is_empty() {
            return Err("Master password is required to decrypt your local vault".to_string());
        }

        let token_url = format!("{}/connect/token", endpoints.identity_url);
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "api"),
            ("client_id", cid),
            ("client_secret", csec),
            ("deviceType", Self::device_type_str()),
            ("deviceIdentifier", device_id),
            ("deviceName", "bw-ssh-agent"),
        ];

        let mut resp = self
            .agent
            .post(&token_url)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("User-Agent", "Bitwarden-SSH-Agent-RS/0.1")
            .send_form(form)
            .map_err(|e| format!("API key token request failed: {e}"))?;

        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("Failed reading API key token response: {e}"))?;

        if status != 200 {
            return Err(extract_api_error(&body, status, "API key login failed"));
        }

        let token: TokenSuccessResp = serde_json::from_str(&body)
            .map_err(|e| format!("Failed parsing API key token JSON: {e}"))?;

        // Fetch /sync once to retrieve email (and profile.key if not in token response)
        let sync_raw = self.fetch_sync_raw(&endpoints, &token.access_token)?;
        let email = sync_raw
            .profile
            .email
            .clone()
            .ok_or_else(|| "Bitwarden profile did not include email".to_string())?;
        let encrypted_user_key = token
            .key
            .or(sync_raw.profile.key.clone())
            .ok_or_else(|| "Could not find encrypted user key in Bitwarden account".to_string())?;

        let kdf = match (token.kdf, token.kdf_iterations) {
            (Some(k), Some(it)) => {
                KdfParams::from_raw(k, it, token.kdf_memory, token.kdf_parallelism)?
            }
            _ => self.prelogin(&endpoints, &email)?,
        };

        let mut master_key = derive_master_key(master_password, &email, &kdf)?;
        let stretched = stretch_master_key(&master_key)?;
        master_key.zeroize();

        let user_key = decrypt_symmetric_key(&encrypted_user_key, &stretched)?;
        let expires_at = Utc::now() + ChronoDuration::seconds(token.expires_in.unwrap_or(3600) as i64);

        let session = BitwardenSession {
            endpoints,
            email,
            kdf,
            encrypted_user_key,
            device_id: device_id.to_string(),
            access_token: Zeroizing::new(token.access_token),
            token_expires_at: expires_at,
            refresh_credential: RefreshCredential::ApiKey {
                client_id: Zeroizing::new(cid.to_string()),
                client_secret: Zeroizing::new(csec.to_string()),
            },
        };

        Ok((session, user_key))
    }

    pub fn unlock_local(
        &self,
        session: &BitwardenSession,
        password: &str,
    ) -> Result<SymmetricKey, String> {
        let mut master_key = derive_master_key(password, &session.email, &session.kdf)?;
        let stretched = stretch_master_key(&master_key)?;
        master_key.zeroize();
        decrypt_symmetric_key(&session.encrypted_user_key, &stretched)
    }

    pub fn ensure_fresh_token(&self, session: &mut BitwardenSession) -> Result<(), String> {
        if Utc::now() + ChronoDuration::seconds(90) < session.token_expires_at {
            return Ok(());
        }
        self.refresh_access_token(session)
    }

    pub fn refresh_access_token(&self, session: &mut BitwardenSession) -> Result<(), String> {
        let token_url = format!("{}/connect/token", session.endpoints.identity_url);

        let form: Vec<(&str, String)> = match &session.refresh_credential {
            RefreshCredential::RefreshToken(rt) => {
                if rt.is_empty() {
                    return Err("Session expired and no refresh token available; please sign in again".to_string());
                }
                vec![
                    ("grant_type", "refresh_token".to_string()),
                    ("client_id", "desktop".to_string()),
                    ("refresh_token", rt.as_str().to_string()),
                ]
            }
            RefreshCredential::ApiKey {
                client_id,
                client_secret,
            } => vec![
                ("grant_type", "client_credentials".to_string()),
                ("scope", "api".to_string()),
                ("client_id", client_id.as_str().to_string()),
                ("client_secret", client_secret.as_str().to_string()),
                ("deviceType", Self::device_type_str().to_string()),
                ("deviceIdentifier", session.device_id.clone()),
                ("deviceName", "bw-ssh-agent".to_string()),
            ],
        };

        let form_refs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();

        let mut resp = self
            .agent
            .post(&token_url)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("User-Agent", "Bitwarden-SSH-Agent-RS/0.1")
            .send_form(form_refs)
            .map_err(|e| format!("Token refresh failed: {e}"))?;

        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("Failed reading token refresh response: {e}"))?;

        if status != 200 {
            return Err(extract_api_error(&body, status, "Token refresh failed"));
        }

        let token: TokenSuccessResp = serde_json::from_str(&body)
            .map_err(|e| format!("Failed parsing refreshed token JSON: {e}"))?;

        session.access_token = Zeroizing::new(token.access_token);
        session.token_expires_at =
            Utc::now() + ChronoDuration::seconds(token.expires_in.unwrap_or(3600) as i64);
        if let Some(new_rt) = token.refresh_token
            && !new_rt.is_empty()
            && matches!(session.refresh_credential, RefreshCredential::RefreshToken(_))
        {
            session.refresh_credential = RefreshCredential::RefreshToken(Zeroizing::new(new_rt));
        }

        Ok(())
    }

    pub fn sync_ssh_keys(
        &self,
        session: &mut BitwardenSession,
        user_key: &SymmetricKey,
    ) -> Result<Vec<DecryptedSshKey>, String> {
        self.ensure_fresh_token(session)?;

        let sync = match self.fetch_sync_raw(&session.endpoints, &session.access_token) {
            Ok(s) => s,
            Err(e) if e.contains("401") => {
                self.refresh_access_token(session)?;
                self.fetch_sync_raw(&session.endpoints, &session.access_token)?
            }
            Err(e) => return Err(e),
        };

        // Decrypt organization symmetric keys if user has an RSA private key
        let mut org_keys: HashMap<String, SymmetricKey> = HashMap::new();
        if let Some(enc_priv_key) = &sync.profile.private_key
            && let Ok(mut pkcs8_der) = decrypt_cipher_string(enc_priv_key, user_key)
        {
            for org in &sync.profile.organizations {
                if let Some(enc_org_key) = &org.key
                    && let Ok(mut raw_org_key) = decrypt_rsa_cipher_string(enc_org_key, &pkcs8_der)
                {
                    if let Ok(sym) = SymmetricKey::from_64_bytes(&raw_org_key) {
                        org_keys.insert(org.id.clone(), sym);
                    }
                    raw_org_key.zeroize();
                }
            }
            pkcs8_der.zeroize();
        }

        let mut results = Vec::new();
        for cipher in &sync.ciphers {
            // Cipher type 5 == SSH Key; skip deleted/trashed items
            if cipher.cipher_type != 5 || cipher.deleted_date.is_some() {
                continue;
            }
            let Some(ssh_obj) = &cipher.ssh_key else {
                continue;
            };

            let base_key = match &cipher.organization_id {
                Some(org_id) => match org_keys.get(org_id) {
                    Some(k) => k,
                    None => continue,
                },
                None => user_key,
            };

            // Modern Bitwarden items may carry a per-cipher encryption key
            let item_key_owned = match &cipher.key {
                Some(enc_item_key) => match decrypt_symmetric_key(enc_item_key, base_key) {
                    Ok(k) => Some(k),
                    Err(_) => continue,
                },
                None => None,
            };
            let active_key = item_key_owned.as_ref().unwrap_or(base_key);

            let name = cipher
                .name
                .as_deref()
                .and_then(|s| decrypt_cipher_string_utf8(s, active_key).ok())
                .unwrap_or_else(|| "Unnamed SSH Key".to_string());

            let Some(enc_priv) = ssh_obj.private_key.as_deref() else {
                continue;
            };
            let Ok(priv_pem) = decrypt_cipher_string_utf8(enc_priv, active_key) else {
                continue;
            };
            let priv_pem = Zeroizing::new(priv_pem);

            let parsed_priv = match PrivateKey::from_openssh(priv_pem.as_str()) {
                Ok(pk) => pk,
                Err(_) => continue,
            };

            let public_key = parsed_priv.public_key();
            let key_type = public_key.algorithm().as_str().to_string();
            let public_key_blob = match public_key.to_bytes() {
                Ok(b) => b,
                Err(_) => continue,
            };

            let public_key_str = ssh_obj
                .public_key
                .as_deref()
                .and_then(|s| decrypt_cipher_string_utf8(s, active_key).ok())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    public_key
                        .to_openssh()
                        .unwrap_or_else(|_| key_type.clone())
                });

            let fingerprint = ssh_obj
                .key_fingerprint
                .as_deref()
                .and_then(|s| decrypt_cipher_string_utf8(s, active_key).ok())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| public_key.fingerprint(HashAlg::Sha256).to_string());

            let updated_at = cipher
                .revision_date
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(Utc::now);

            results.push(DecryptedSshKey {
                info: SshKeyInfo {
                    id: cipher.id.clone(),
                    name,
                    key_type,
                    fingerprint,
                    public_key: public_key_str,
                    updated_at,
                },
                public_key_blob,
                private_key_openssh: priv_pem,
            });
        }

        Ok(results)
    }

    fn fetch_sync_raw(
        &self,
        endpoints: &BitwardenEndpoints,
        access_token: &str,
    ) -> Result<SyncResp, String> {
        let url = format!("{}/sync?excludeDomains=true", endpoints.api_url);
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", &format!("Bearer {access_token}"))
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("User-Agent", "Bitwarden-SSH-Agent-RS/0.1")
            .call()
            .map_err(|e| format!("Vault sync request failed: {e}"))?;

        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("Failed reading sync response: {e}"))?;

        if status != 200 {
            return Err(extract_api_error(&body, status, "Vault sync failed"));
        }

        serde_json::from_str(&body).map_err(|e| format!("Failed parsing sync JSON: {e}"))
    }
}

impl Default for BitwardenClient {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_token_400_challenge(body: &str) -> Option<PasswordLoginOutcome> {
    let val = serde_json::from_str::<serde_json::Value>(body).ok()?;
    let err_desc = val
        .get("error_description")
        .and_then(|s| s.as_str())
        .or_else(|| {
            val.get("ErrorModel")
                .and_then(|m| m.get("Message"))
                .and_then(|s| s.as_str())
        })
        .unwrap_or("");
    let err_lower = err_desc.to_ascii_lowercase();

    // Bitwarden New Device Login Protection (email OTP sent automatically)
    if err_lower.contains("new device verification")
        || err_lower.contains("newdevice")
        || val.get("NewDeviceOtpRequired").and_then(|v| v.as_bool()) == Some(true)
    {
        return Some(PasswordLoginOutcome::NewDeviceVerificationRequired {
            message: if err_desc.is_empty() {
                "New device verification required".to_string()
            } else {
                err_desc.to_string()
            },
        });
    }

    // Standard Bitwarden 2FA (TwoFactorProviders can be strings OR integers)
    let mut providers: Vec<TwoFactorProvider> = Vec::new();
    if let Some(arr) = val.get("TwoFactorProviders").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(code) = item.as_u64() {
                providers.push(TwoFactorProvider::from_code(code as u8));
            } else if let Some(s) = item.as_str()
                && let Ok(code) = s.parse::<u8>()
            {
                providers.push(TwoFactorProvider::from_code(code));
            }
        }
    }
    if providers.is_empty()
        && let Some(obj) = val.get("TwoFactorProviders2").and_then(|v| v.as_object())
    {
        for key in obj.keys() {
            if let Ok(code) = key.parse::<u8>() {
                providers.push(TwoFactorProvider::from_code(code));
            }
        }
    }

    if !providers.is_empty() || err_lower.contains("two factor") {
        return Some(PasswordLoginOutcome::TwoFactorRequired(TwoFactorChallenge {
            providers: if providers.is_empty() {
                vec![TwoFactorProvider::Authenticator, TwoFactorProvider::Email]
            } else {
                providers
            },
            message: if err_desc.is_empty() {
                "Two-step login required".to_string()
            } else {
                err_desc.to_string()
            },
        }));
    }

    None
}

fn extract_api_error(body: &str, status: u16, fallback: &str) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(msg) = val
            .get("ErrorModel")
            .and_then(|m| m.get("Message"))
            .and_then(|s| s.as_str())
        {
            return format!("{fallback} (HTTP {status}): {msg}");
        }
        if let Some(msg) = val.get("error_description").and_then(|s| s.as_str()) {
            return format!("{fallback} (HTTP {status}): {msg}");
        }
        if let Some(msg) = val.get("message").and_then(|s| s.as_str()) {
            return format!("{fallback} (HTTP {status}): {msg}");
        }
    }
    format!("{fallback} (HTTP {status})")
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreloginResp {
    kdf: u8,
    kdf_iterations: u32,
    kdf_memory: Option<u32>,
    kdf_parallelism: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct TokenSuccessResp {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
    #[serde(rename = "Key")]
    key: Option<String>,
    #[serde(rename = "Kdf")]
    kdf: Option<u8>,
    #[serde(rename = "KdfIterations")]
    kdf_iterations: Option<u32>,
    #[serde(rename = "KdfMemory")]
    kdf_memory: Option<u32>,
    #[serde(rename = "KdfParallelism")]
    kdf_parallelism: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncResp {
    profile: SyncProfile,
    #[serde(default)]
    ciphers: Vec<SyncCipher>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncProfile {
    email: Option<String>,
    key: Option<String>,
    private_key: Option<String>,
    #[serde(default)]
    organizations: Vec<SyncOrganization>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncOrganization {
    id: String,
    key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncCipher {
    id: String,
    #[serde(rename = "type")]
    cipher_type: u8,
    organization_id: Option<String>,
    key: Option<String>,
    name: Option<String>,
    ssh_key: Option<SyncSshKey>,
    deleted_date: Option<String>,
    revision_date: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncSshKey {
    private_key: Option<String>,
    public_key: Option<String>,
    key_fingerprint: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_new_device_verification_400_response() {
        let body = r#"{"error":"invalid_grant","error_description":"new device verification required"}"#;
        let outcome = parse_token_400_challenge(body);
        assert!(matches!(
            outcome,
            Some(PasswordLoginOutcome::NewDeviceVerificationRequired { .. })
        ));
    }

    #[test]
    fn parses_two_factor_providers_as_ints_or_strings() {
        let body_int = r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":[1,0]}"#;
        match parse_token_400_challenge(body_int) {
            Some(PasswordLoginOutcome::TwoFactorRequired(ch)) => {
                assert_eq!(
                    ch.providers,
                    vec![TwoFactorProvider::Email, TwoFactorProvider::Authenticator]
                );
            }
            _ => panic!("Expected TwoFactorRequired"),
        }

        let body_str = r#"{"TwoFactorProviders":["1"],"TwoFactorProviders2":{"1":{"Email":"a***@example.com"}}}"#;
        match parse_token_400_challenge(body_str) {
            Some(PasswordLoginOutcome::TwoFactorRequired(ch)) => {
                assert_eq!(ch.providers, vec![TwoFactorProvider::Email]);
            }
            _ => panic!("Expected TwoFactorRequired"),
        }
    }
}
