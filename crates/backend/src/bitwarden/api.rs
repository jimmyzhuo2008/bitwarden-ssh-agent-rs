use std::collections::HashMap;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;
use ssh_key::{HashAlg, PrivateKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use bw_ssh_agent_shared::models::{SshKeyInfo, TwoFactorChallenge, TwoFactorProvider};
use bw_ssh_agent_shared::transport::sanitize_display_text;

use crate::bitwarden::crypto::{
    KdfParams, SymmetricKey, decrypt_cipher_string, decrypt_cipher_string_utf8,
    decrypt_rsa_cipher_string, decrypt_symmetric_key, derive_master_key,
    derive_master_password_hash, stretch_master_key,
};
use crate::bitwarden::{BitwardenEndpoints, DecryptedSshKey};

const CLIENT_NAME: &str = "desktop";
const CLIENT_VERSION: &str = "2025.2.0";
const MAX_HTTP_BODY_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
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
            .max_redirects(0)
            .build();
        Self { agent: cfg.into() }
    }

    fn send_token_form(
        &self,
        token_url: &str,
        auth_email_b64: Option<&str>,
        form: Vec<(&str, Zeroizing<String>)>,
        req_err_prefix: &str,
        read_err_prefix: &str,
    ) -> Result<(u16, Zeroizing<String>), String> {
        let form_refs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let mut req = self.apply_common_headers(self.agent.post(token_url));
        if let Some(auth_email) = auth_email_b64 {
            req = req.header("Auth-Email", auth_email);
        }
        let mut resp = req
            .send_form(form_refs)
            .map_err(|e| format!("{req_err_prefix}: {e}"))?;
        Self::read_body_bounded(&mut resp, read_err_prefix)
    }

    fn device_type_str() -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "2"
        }
        #[cfg(target_os = "windows")]
        {
            "3"
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            "4"
        }
    }

    fn apply_common_headers<B>(&self, req: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        req.header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("User-Agent", "Bitwarden-SSH-Agent-RS/0.1")
    }

    fn read_body_bounded(
        resp: &mut ureq::http::Response<ureq::Body>,
        context: &str,
    ) -> Result<(u16, Zeroizing<String>), String> {
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .with_config()
            .limit(MAX_HTTP_BODY_BYTES)
            .read_to_string()
            .map_err(|e| format!("{context}: {e}"))?;
        Ok((status, Zeroizing::new(body)))
    }

    fn derive_stretched_key(
        password: &str,
        email: &str,
        kdf: &KdfParams,
    ) -> Result<(SymmetricKey, Zeroizing<String>), String> {
        let mut master_key = derive_master_key(password, email, kdf)?;
        let pw_hash = Zeroizing::new(derive_master_password_hash(&master_key, password));
        let stretched = stretch_master_key(&master_key)?;
        master_key.zeroize();
        Ok((stretched, pw_hash))
    }

    pub fn prelogin(
        &self,
        endpoints: &BitwardenEndpoints,
        email: &str,
    ) -> Result<KdfParams, String> {
        let url = format!("{}/accounts/prelogin", endpoints.identity_url);
        let payload = serde_json::json!({ "email": email.trim() });

        let mut resp = self
            .apply_common_headers(self.agent.post(&url))
            .send_json(&payload)
            .map_err(|e| format!("Prelogin request failed: {e}"))?;

        let (status, body) =
            Self::read_body_bounded(&mut resp, "Failed reading prelogin response")?;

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
        let (stretched, pw_hash) = Self::derive_stretched_key(password, &email_clean, &kdf)?;

        let token_url = format!("{}/connect/token", endpoints.identity_url);
        let auth_email_b64 = B64URL.encode(email_clean.to_lowercase().as_bytes());

        let mut form: Vec<(&str, Zeroizing<String>)> = vec![
            ("grant_type", Zeroizing::new("password".to_string())),
            ("username", Zeroizing::new(email_clean.clone())),
            ("password", pw_hash),
            ("scope", Zeroizing::new("api offline_access".to_string())),
            ("client_id", Zeroizing::new("desktop".to_string())),
            (
                "deviceType",
                Zeroizing::new(Self::device_type_str().to_string()),
            ),
            ("deviceIdentifier", Zeroizing::new(device_id.to_string())),
            ("deviceName", Zeroizing::new("bw-ssh-agent".to_string())),
        ];

        if let Some(tf) = two_factor {
            form.push(("twoFactorToken", Zeroizing::new(tf.token.trim().to_string())));
            form.push(("twoFactorProvider", Zeroizing::new(tf.provider.to_string())));
            form.push((
                "twoFactorRemember",
                Zeroizing::new(if tf.remember { "1" } else { "0" }.to_string()),
            ));
        }

        if let Some(otp) = new_device_otp
            && !otp.trim().is_empty()
        {
            form.push(("newDeviceOtp", Zeroizing::new(otp.trim().to_string())));
        }

        let (status, body) = self.send_token_form(
            &token_url,
            Some(&auth_email_b64),
            form,
            "Token request failed",
            "Failed reading token response",
        )?;

        if status == 400
            && let Some(outcome) = parse_token_400_challenge(&body)
        {
            return Ok(outcome);
        }

        let token = parse_token_response(status, &body, "Authentication failed", "token JSON")?;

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

        let expires_at = compute_token_expiry(token.expires_in);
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
        let (_, pw_hash) = Self::derive_stretched_key(password, &email_clean, &kdf)?;

        let url = format!("{}/two-factor/send-email-login", endpoints.api_url);
        let payload = serde_json::json!({
            "email": email_clean,
            "masterPasswordHash": pw_hash.as_str(),
            "deviceIdentifier": device_id,
        });

        let mut resp = self
            .apply_common_headers(self.agent.post(&url))
            .send_json(&payload)
            .map_err(|e| format!("Send verification email request failed: {e}"))?;

        let (status, body) =
            Self::read_body_bounded(&mut resp, "Failed reading send-email response")
                .unwrap_or_else(|_| (resp.status().as_u16(), Zeroizing::new(String::new())));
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
        let form = vec![
            ("grant_type", Zeroizing::new("client_credentials".to_string())),
            ("scope", Zeroizing::new("api".to_string())),
            ("client_id", Zeroizing::new(cid.to_string())),
            ("client_secret", Zeroizing::new(csec.to_string())),
            (
                "deviceType",
                Zeroizing::new(Self::device_type_str().to_string()),
            ),
            ("deviceIdentifier", Zeroizing::new(device_id.to_string())),
            ("deviceName", Zeroizing::new("bw-ssh-agent".to_string())),
        ];

        let (status, body) = self.send_token_form(
            &token_url,
            None,
            form,
            "API key token request failed",
            "Failed reading API key token response",
        )?;

        let token = parse_token_response(
            status,
            &body,
            "API key login failed",
            "API key token JSON",
        )?;

        let sync_raw = self
            .fetch_sync_raw(&endpoints, &token.access_token)
            .map_err(SyncFetchError::into_message)?;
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

        let (stretched, _) = Self::derive_stretched_key(master_password, &email, &kdf)?;
        let user_key = decrypt_symmetric_key(&encrypted_user_key, &stretched)?;
        let expires_at = compute_token_expiry(token.expires_in);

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
        let (stretched, _) = Self::derive_stretched_key(password, &session.email, &session.kdf)?;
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

        let form: Vec<(&str, Zeroizing<String>)> = match &session.refresh_credential {
            RefreshCredential::RefreshToken(rt) => {
                if rt.is_empty() {
                    return Err("Session expired and no refresh token available; please sign in again".to_string());
                }
                vec![
                    ("grant_type", Zeroizing::new("refresh_token".to_string())),
                    ("client_id", Zeroizing::new("desktop".to_string())),
                    ("refresh_token", Zeroizing::new(rt.as_str().to_string())),
                ]
            }
            RefreshCredential::ApiKey {
                client_id,
                client_secret,
            } => vec![
                ("grant_type", Zeroizing::new("client_credentials".to_string())),
                ("scope", Zeroizing::new("api".to_string())),
                ("client_id", Zeroizing::new(client_id.as_str().to_string())),
                (
                    "client_secret",
                    Zeroizing::new(client_secret.as_str().to_string()),
                ),
                (
                    "deviceType",
                    Zeroizing::new(Self::device_type_str().to_string()),
                ),
                (
                    "deviceIdentifier",
                    Zeroizing::new(session.device_id.clone()),
                ),
                ("deviceName", Zeroizing::new("bw-ssh-agent".to_string())),
            ],
        };

        let (status, body) = self.send_token_form(
            &token_url,
            None,
            form,
            "Token refresh failed",
            "Failed reading token refresh response",
        )?;

        let token = parse_token_response(
            status,
            &body,
            "Token refresh failed",
            "refreshed token JSON",
        )?;

        session.access_token = Zeroizing::new(token.access_token);
        session.token_expires_at = compute_token_expiry(token.expires_in);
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
            Err(SyncFetchError::Unauthorized) => {
                self.refresh_access_token(session)?;
                self.fetch_sync_raw(&session.endpoints, &session.access_token)
                    .map_err(SyncFetchError::into_message)?
            }
            Err(e) => return Err(e.into_message()),
        };

        let mut org_keys: HashMap<String, SymmetricKey> = HashMap::new();
        if let Some(enc_priv_key) = &sync.profile.private_key
            && let Ok(pkcs8_der) = decrypt_cipher_string(enc_priv_key, user_key)
        {
            for org in &sync.profile.organizations {
                if let Some(enc_org_key) = &org.key
                    && let Ok(raw_org_key) = decrypt_rsa_cipher_string(enc_org_key, &pkcs8_der)
                    && let Ok(sym) = SymmetricKey::from_64_bytes(&raw_org_key)
                {
                    org_keys.insert(org.id.clone(), sym);
                }
            }
        }

        let mut results = Vec::new();
        for cipher in &sync.ciphers {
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
                .map(|s| sanitize_display_text(&s, 128))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Unnamed SSH Key".to_string());

            let Some(enc_priv) = ssh_obj.private_key.as_deref() else {
                continue;
            };
            let Ok(priv_pem) = decrypt_cipher_string_utf8(enc_priv, active_key) else {
                continue;
            };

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

            let public_key_str = public_key
                .to_openssh()
                .unwrap_or_else(|_| key_type.clone());
            let fingerprint = public_key.fingerprint(HashAlg::Sha256).to_string();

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
    ) -> Result<SyncResp, SyncFetchError> {
        let url = format!("{}/sync?excludeDomains=true", endpoints.api_url);
        let mut resp = self
            .apply_common_headers(self.agent.get(&url))
            .header("Authorization", &format!("Bearer {access_token}"))
            .call()
            .map_err(|e| SyncFetchError::Other(format!("Vault sync request failed: {e}")))?;

        let (status, body) =
            Self::read_body_bounded(&mut resp, "Failed reading sync response")
                .map_err(SyncFetchError::Other)?;

        if status == 401 {
            return Err(SyncFetchError::Unauthorized);
        }
        if status != 200 {
            return Err(SyncFetchError::Other(extract_api_error(
                &body,
                status,
                "Vault sync failed",
            )));
        }

        serde_json::from_str(&body)
            .map_err(|e| SyncFetchError::Other(format!("Failed parsing sync JSON: {e}")))
    }
}

enum SyncFetchError {
    Unauthorized,
    Other(String),
}

impl SyncFetchError {
    fn into_message(self) -> String {
        match self {
            Self::Unauthorized => "Vault sync failed (HTTP 401): Unauthorized".to_string(),
            Self::Other(msg) => msg,
        }
    }
}

fn compute_token_expiry(expires_in: Option<u64>) -> DateTime<Utc> {
    let secs = expires_in.unwrap_or(3600).clamp(30, 30 * 86_400) as i64;
    Utc::now() + ChronoDuration::seconds(secs)
}

fn parse_token_response(
    status: u16,
    body: &str,
    err_fallback: &str,
    json_label: &str,
) -> Result<TokenSuccessResp, String> {
    if status != 200 {
        return Err(extract_api_error(body, status, err_fallback));
    }
    serde_json::from_str(body).map_err(|e| format!("Failed parsing {json_label}: {e}"))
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

    let clean_desc = sanitize_display_text(err_desc, 300);

    if err_lower.contains("new device verification")
        || err_lower.contains("newdevice")
        || val.get("NewDeviceOtpRequired").and_then(|v| v.as_bool()) == Some(true)
    {
        return Some(PasswordLoginOutcome::NewDeviceVerificationRequired {
            message: if clean_desc.is_empty() {
                "New device verification required".to_string()
            } else {
                clean_desc
            },
        });
    }

    let mut providers: Vec<TwoFactorProvider> = Vec::new();
    if let Some(arr) = val.get("TwoFactorProviders").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(code) = item.as_u64().and_then(|c| u8::try_from(c).ok()) {
                providers.push(TwoFactorProvider::from_code(code));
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
            message: if clean_desc.is_empty() {
                "Two-step login required".to_string()
            } else {
                clean_desc
            },
        }));
    }

    None
}

fn extract_api_error(body: &str, status: u16, fallback: &str) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        let msg = val
            .get("ErrorModel")
            .and_then(|m| m.get("Message"))
            .and_then(|s| s.as_str())
            .or_else(|| val.get("error_description").and_then(|s| s.as_str()))
            .or_else(|| val.get("message").and_then(|s| s.as_str()));
        if let Some(raw_msg) = msg {
            let clean = sanitize_display_text(raw_msg, 300);
            if !clean.is_empty() {
                return format!("{fallback} (HTTP {status}): {clean}");
            }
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
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{Shutdown, TcpListener};
    use std::thread;

    use aes::Aes256;
    use base64::engine::general_purpose::STANDARD as B64;
    use cbc::cipher::block_padding::Pkcs7;
    use cbc::cipher::{BlockEncryptMut, KeyIvInit};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use ssh_key::private::{Ed25519Keypair, KeypairData};

    use super::*;

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;
    type HmacSha256 = Hmac<Sha256>;

    fn encrypt_type2(plaintext: &[u8], key: &SymmetricKey, iv: [u8; 16]) -> String {
        let mut buf = vec![0u8; plaintext.len() + 16];
        buf[..plaintext.len()].copy_from_slice(plaintext);
        let ct = Aes256CbcEnc::new_from_slices(&key.enc_key, &iv)
            .unwrap()
            .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
            .unwrap();
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&key.mac_key).unwrap();
        mac.update(&iv);
        mac.update(ct);
        let tag = mac.finalize().into_bytes();
        format!("2.{}|{}|{}", B64.encode(iv), B64.encode(ct), B64.encode(tag))
    }

    fn spawn_mock_http_server(
        responses: Vec<(u16, String)>,
    ) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut paths = Vec::new();
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first_line = String::new();
                let _ = reader.read_line(&mut first_line);
                paths.push(first_line.trim().to_string());

                let mut content_len = 0usize;
                let mut header_line = String::new();
                loop {
                    header_line.clear();
                    if reader.read_line(&mut header_line).unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = header_line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body_buf = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body_buf);
                }

                let reason = match status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    _ => "Error",
                };
                let reply = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).unwrap();
                stream.flush().unwrap();
                let _ = stream.shutdown(Shutdown::Write);
            }
            paths
        });
        (format!("http://127.0.0.1:{}", addr.port()), handle)
    }

    #[test]
    fn parses_new_device_verification_400_response() {
        let body = r#"{"error":"invalid_grant","error_description":"new device verification required"}"#;
        let out = parse_token_400_challenge(body).unwrap();
        assert!(matches!(
            out,
            PasswordLoginOutcome::NewDeviceVerificationRequired { .. }
        ));
    }

    #[test]
    fn parses_two_factor_providers_as_ints_or_strings() {
        let body = r#"{"TwoFactorProviders":[0,"1"],"error_description":"Two factor required."}"#;
        let out = parse_token_400_challenge(body).unwrap();
        match out {
            PasswordLoginOutcome::TwoFactorRequired(c) => {
                assert_eq!(
                    c.providers,
                    vec![TwoFactorProvider::Authenticator, TwoFactorProvider::Email]
                );
            }
            _ => panic!("expected TwoFactorRequired"),
        }
    }

    #[test]
    fn extract_api_error_and_challenge_edge_cases() {
        let em = r#"{"ErrorModel":{"Message":"Invalid master password"}}"#;
        assert_eq!(
            extract_api_error(em, 400, "Auth"),
            "Auth (HTTP 400): Invalid master password"
        );
        let desc = r#"{"error_description":"invalid_grant"}"#;
        assert_eq!(
            extract_api_error(desc, 401, "Token"),
            "Token (HTTP 401): invalid_grant"
        );
        let msg = r#"{"message":"rate limited"}"#;
        assert_eq!(
            extract_api_error(msg, 429, "Sync"),
            "Sync (HTTP 429): rate limited"
        );
        assert_eq!(
            extract_api_error("plain text error", 502, "Gateway"),
            "Gateway (HTTP 502)"
        );

        let tf2 = r#"{"TwoFactorProviders2":{"0":null,"3":{}}}"#;
        match parse_token_400_challenge(tf2).unwrap() {
            PasswordLoginOutcome::TwoFactorRequired(c) => {
                assert!(c.providers.contains(&TwoFactorProvider::Authenticator));
                assert!(c.providers.contains(&TwoFactorProvider::YubiKey));
            }
            _ => panic!("expected TwoFactorRequired"),
        }

        let nd_flag = r#"{"NewDeviceOtpRequired":true}"#;
        assert!(matches!(
            parse_token_400_challenge(nd_flag).unwrap(),
            PasswordLoginOutcome::NewDeviceVerificationRequired { .. }
        ));
        assert!(parse_token_400_challenge(r#"{"error":"invalid_client"}"#).is_none());
    }

    #[test]
    fn prelogin_and_password_login_and_unlock_local_end_to_end() {
        let client = BitwardenClient::new();
        assert!(
            client
                .login_with_password("http://localhost:8080", "not-an-email", "pw", "dev1", None, None)
                .is_err()
        );
        assert!(
            client
                .login_with_password("http://localhost:8080", "alice@example.com", "", "dev1", None, None)
                .is_err()
        );

        let kdf = KdfParams::Pbkdf2 { iterations: 5_000 };
        let (stretched, _) =
            BitwardenClient::derive_stretched_key("correct-pw", "alice@example.com", &kdf)
                .unwrap();
        let raw_user_key = [0xABu8; 64];
        let enc_user_key = encrypt_type2(&raw_user_key, &stretched, [1u8; 16]);

        let prelogin_body = serde_json::json!({
            "kdf": 0,
            "kdfIterations": 5000
        })
        .to_string();
        let token_body = serde_json::json!({
            "access_token": "tok-initial",
            "expires_in": 3600,
            "refresh_token": "rt-initial",
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": 5000
        })
        .to_string();

        let (base_url, server_join) =
            spawn_mock_http_server(vec![(200, prelogin_body), (200, token_body)]);

        let outcome = client
            .login_with_password(&base_url, "alice@example.com", "correct-pw", "dev1", None, None)
            .unwrap();

        let (session, user_key) = match outcome {
            PasswordLoginOutcome::Authenticated { session, user_key } => (session, user_key),
            _ => panic!("expected Authenticated"),
        };
        assert_eq!(session.email, "alice@example.com");
        assert_eq!(session.access_token.as_str(), "tok-initial");
        assert_eq!(user_key.enc_key, [0xABu8; 32]);

        let unlocked = client.unlock_local(&session, "correct-pw").unwrap();
        assert_eq!(unlocked.enc_key, user_key.enc_key);
        assert!(client.unlock_local(&session, "wrong-pw").is_err());

        let paths = server_join.join().unwrap();
        assert!(paths[0].starts_with("POST /identity/accounts/prelogin"));
        assert!(paths[1].starts_with("POST /identity/connect/token"));
    }

    #[test]
    fn sync_ssh_keys_decrypts_personal_and_item_key_and_refreshes_on_401() {
        let user_key = SymmetricKey::from_64_bytes(&[0x33u8; 64]).unwrap();
        let item_key_bytes = [0x77u8; 64];
        let item_key = SymmetricKey::from_64_bytes(&item_key_bytes).unwrap();
        let enc_item_key = encrypt_type2(&item_key_bytes, &user_key, [2u8; 16]);

        let kp = Ed25519Keypair::from_seed(&[19u8; 32]);
        let pk = PrivateKey::new(KeypairData::Ed25519(kp), "test-ssh").unwrap();
        let pem = pk.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let expected_fp = pk.public_key().fingerprint(HashAlg::Sha256).to_string();
        let expected_pub = pk.public_key().to_openssh().unwrap();

        let enc_name = encrypt_type2("prod-\u{202E}bastion\n".as_bytes(), &item_key, [3u8; 16]);
        let enc_priv = encrypt_type2(pem.as_bytes(), &item_key, [4u8; 16]);

        let sync_body = serde_json::json!({
            "profile": {
                "email": "alice@example.com",
                "organizations": []
            },
            "ciphers": [
                {
                    "id": "cipher-ssh-1",
                    "type": 5,
                    "key": enc_item_key,
                    "name": enc_name,
                    "sshKey": {
                        "privateKey": enc_priv
                    },
                    "revisionDate": "2026-01-01T00:00:00Z"
                },
                {
                    "id": "cipher-ssh-trashed",
                    "type": 5,
                    "name": encrypt_type2(b"trashed", &user_key, [5u8; 16]),
                    "sshKey": {
                        "privateKey": encrypt_type2(pem.as_bytes(), &user_key, [6u8; 16])
                    },
                    "deletedDate": "2026-01-02T00:00:00Z"
                },
                {
                    "id": "cipher-login",
                    "type": 1,
                    "name": encrypt_type2(b"web-login", &user_key, [7u8; 16])
                }
            ]
        })
        .to_string();

        let refresh_body = serde_json::json!({
            "access_token": "tok-refreshed",
            "expires_in": 3600,
            "refresh_token": "rt-refreshed"
        })
        .to_string();

        let (base_url, server_join) = spawn_mock_http_server(vec![
            (401, r#"{"message":"expired"}"#.to_string()),
            (200, refresh_body),
            (200, sync_body),
        ]);

        let endpoints = BitwardenEndpoints::from_server_url(&base_url).unwrap();
        let mut session = BitwardenSession {
            endpoints,
            email: "alice@example.com".to_string(),
            kdf: KdfParams::Pbkdf2 { iterations: 5_000 },
            encrypted_user_key: String::new(),
            device_id: "dev1".to_string(),
            access_token: Zeroizing::new("tok-expired".to_string()),
            token_expires_at: Utc::now() + ChronoDuration::hours(1),
            refresh_credential: RefreshCredential::RefreshToken(Zeroizing::new(
                "rt-old".to_string(),
            )),
        };

        let client = BitwardenClient::new();
        let keys = client.sync_ssh_keys(&mut session, &user_key).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].info.id, "cipher-ssh-1");
        assert_eq!(keys[0].info.name, "prod-bastion");
        assert_eq!(keys[0].info.fingerprint, expected_fp);
        assert_eq!(keys[0].info.public_key, expected_pub);
        assert_eq!(session.access_token.as_str(), "tok-refreshed");

        let paths = server_join.join().unwrap();
        assert!(paths[0].starts_with("GET /api/sync"));
        assert!(paths[1].starts_with("POST /identity/connect/token"));
        assert!(paths[2].starts_with("GET /api/sync"));
    }

    #[test]
    fn token_expiry_is_clamped_and_api_errors_are_sanitized() {
        let now = Utc::now();
        let max_exp = compute_token_expiry(Some(u64::MAX));
        assert!(max_exp <= now + ChronoDuration::days(31));
        assert!(max_exp >= now + ChronoDuration::days(29));

        let min_exp = compute_token_expiry(Some(0));
        assert!(min_exp >= now + ChronoDuration::seconds(20));

        let msg = extract_api_error(
            r#"{"error_description":"bad\u202E\n\rinput"}"#,
            400,
            "Auth",
        );
        assert_eq!(msg, "Auth (HTTP 400): badinput");
    }
}
