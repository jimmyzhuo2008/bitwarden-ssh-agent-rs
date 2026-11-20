use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Oaep, RsaPrivateKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfParams {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mb: u32,
        parallelism: u32,
    },
}

impl KdfParams {
    pub fn from_raw(
        kdf: u8,
        iterations: u32,
        memory: Option<u32>,
        parallelism: Option<u32>,
    ) -> Result<Self, String> {
        match kdf {
            0 => Ok(Self::Pbkdf2 {
                iterations: iterations.max(5_000),
            }),
            1 => Ok(Self::Argon2id {
                iterations: iterations.max(1),
                memory_mb: memory.unwrap_or(64).clamp(15, 1024),
                parallelism: parallelism.unwrap_or(4).clamp(1, 16),
            }),
            other => Err(format!("Unsupported Bitwarden KDF type: {other}")),
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
}

impl SymmetricKey {
    pub fn from_64_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 64 {
            return Err(format!(
                "Expected 64-byte symmetric key, got {} bytes",
                bytes.len()
            ));
        }
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 32];
        enc_key.copy_from_slice(&bytes[..32]);
        mac_key.copy_from_slice(&bytes[32..64]);
        Ok(Self { enc_key, mac_key })
    }
}

/// Derives the 32-byte Bitwarden Master Key from password + email using PBKDF2 or Argon2id.
pub fn derive_master_key(
    password: &str,
    email: &str,
    kdf: &KdfParams,
) -> Result<[u8; 32], String> {
    let salt_email = email.trim().to_lowercase();
    let mut master_key = [0u8; 32];

    match *kdf {
        KdfParams::Pbkdf2 { iterations } => {
            pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                salt_email.as_bytes(),
                iterations,
                &mut master_key,
            );
            Ok(master_key)
        }
        KdfParams::Argon2id {
            iterations,
            memory_mb,
            parallelism,
        } => {
            let salt_hash = Sha256::digest(salt_email.as_bytes());
            let params = Params::new(
                memory_mb.saturating_mul(1024),
                iterations,
                parallelism,
                Some(32),
            )
            .map_err(|e| format!("Invalid Argon2id parameters: {e}"))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(password.as_bytes(), &salt_hash, &mut master_key)
                .map_err(|e| format!("Argon2id key derivation failed: {e}"))?;
            Ok(master_key)
        }
    }
}

/// Derives the Base64 Master Password Hash transmitted to `/identity/connect/token`.
pub fn derive_master_password_hash(master_key: &[u8; 32], password: &str) -> String {
    let mut hash = [0u8; 32];
    pbkdf2_hmac::<Sha256>(master_key, password.as_bytes(), 1, &mut hash);
    let encoded = B64.encode(hash);
    hash.zeroize();
    encoded
}

/// Stretches the 32-byte Master Key into a 64-byte (enc + mac) SymmetricKey via HKDF-Expand.
pub fn stretch_master_key(master_key: &[u8; 32]) -> Result<SymmetricKey, String> {
    let hk = Hkdf::<Sha256>::from_prk(master_key)
        .map_err(|_| "HKDF-Expand rejected master key PRK".to_string())?;
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hk.expand(b"enc", &mut enc_key)
        .map_err(|_| "HKDF-Expand(enc) failed".to_string())?;
    hk.expand(b"mac", &mut mac_key)
        .map_err(|_| "HKDF-Expand(mac) failed".to_string())?;
    Ok(SymmetricKey { enc_key, mac_key })
}

/// Decrypts a Bitwarden symmetric CipherString (`0.<iv>|<ct>` or `2.<iv>|<ct>|<mac>`).
pub fn decrypt_cipher_string(cipher_str: &str, key: &SymmetricKey) -> Result<Vec<u8>, String> {
    let (enc_type, rest) = cipher_str
        .split_once('.')
        .ok_or_else(|| "Malformed Bitwarden CipherString (missing type prefix)".to_string())?;

    let parts: Vec<&str> = rest.split('|').collect();
    match enc_type {
        "2" => {
            if parts.len() != 3 {
                return Err("Malformed type-2 CipherString (expected iv|ct|mac)".to_string());
            }
            let iv = B64
                .decode(parts[0])
                .map_err(|e| format!("Invalid IV base64: {e}"))?;
            let ct = B64
                .decode(parts[1])
                .map_err(|e| format!("Invalid ciphertext base64: {e}"))?;
            let expected_mac = B64
                .decode(parts[2])
                .map_err(|e| format!("Invalid MAC base64: {e}"))?;

            if iv.len() != 16 {
                return Err(format!("Invalid AES-CBC IV length: {}", iv.len()));
            }

            let mut mac = <HmacSha256 as Mac>::new_from_slice(&key.mac_key)
                .map_err(|_| "Invalid HMAC key".to_string())?;
            mac.update(&iv);
            mac.update(&ct);
            let actual_mac = mac.finalize().into_bytes();

            if actual_mac.as_slice().ct_eq(&expected_mac).unwrap_u8() != 1 {
                return Err("MAC verification failed (wrong master password or corrupted data)".to_string());
            }

            aes256_cbc_decrypt(&key.enc_key, &iv, &ct)
        }
        "0" => {
            if parts.len() != 2 {
                return Err("Malformed type-0 CipherString (expected iv|ct)".to_string());
            }
            let iv = B64
                .decode(parts[0])
                .map_err(|e| format!("Invalid IV base64: {e}"))?;
            let ct = B64
                .decode(parts[1])
                .map_err(|e| format!("Invalid ciphertext base64: {e}"))?;
            if iv.len() != 16 {
                return Err(format!("Invalid AES-CBC IV length: {}", iv.len()));
            }
            aes256_cbc_decrypt(&key.enc_key, &iv, &ct)
        }
        other => Err(format!("Unsupported symmetric CipherString type: {other}")),
    }
}

pub fn decrypt_cipher_string_utf8(cipher_str: &str, key: &SymmetricKey) -> Result<String, String> {
    let bytes = decrypt_cipher_string(cipher_str, key)?;
    String::from_utf8(bytes).map_err(|e| format!("Decrypted field is not valid UTF-8: {e}"))
}

pub fn decrypt_symmetric_key(
    enc_key_str: &str,
    parent_key: &SymmetricKey,
) -> Result<SymmetricKey, String> {
    let mut raw = decrypt_cipher_string(enc_key_str, parent_key)?;
    let res = SymmetricKey::from_64_bytes(&raw);
    raw.zeroize();
    res
}

/// Decrypts a Bitwarden RSA CipherString (`4.<ct>` OAEP-SHA1 or `3.<ct>` OAEP-SHA256)
/// used to wrap Organization symmetric keys.
pub fn decrypt_rsa_cipher_string(
    cipher_str: &str,
    pkcs8_private_key_der: &[u8],
) -> Result<Vec<u8>, String> {
    let (enc_type, rest) = cipher_str
        .split_once('.')
        .ok_or_else(|| "Malformed RSA CipherString".to_string())?;
    // Ignore optional trailing MAC segment if present (e.g. type 5/6)
    let ct_b64 = rest.split('|').next().unwrap_or(rest);
    let ct = B64
        .decode(ct_b64)
        .map_err(|e| format!("Invalid RSA ciphertext base64: {e}"))?;

    let priv_key = RsaPrivateKey::from_pkcs8_der(pkcs8_private_key_der)
        .map_err(|e| format!("Failed to parse user RSA PKCS#8 private key: {e}"))?;

    match enc_type {
        "4" | "6" => priv_key
            .decrypt(Oaep::new::<Sha1>(), &ct)
            .map_err(|e| format!("RSA-OAEP-SHA1 decrypt failed: {e}")),
        "3" | "5" => priv_key
            .decrypt(Oaep::new::<Sha256>(), &ct)
            .map_err(|e| format!("RSA-OAEP-SHA256 decrypt failed: {e}")),
        other => Err(format!("Unsupported RSA CipherString type: {other}")),
    }
}

fn aes256_cbc_decrypt(enc_key: &[u8; 32], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    let mut buf = ct.to_vec();
    let dec = Aes256CbcDec::new_from_slices(enc_key, iv)
        .map_err(|_| "Invalid AES-256-CBC key or IV".to_string())?;
    let pt_len = dec
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| "AES-256-CBC PKCS7 unpadding failed".to_string())?
        .len();
    buf.truncate(pt_len);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use cbc::cipher::BlockEncryptMut;

    use super::*;

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;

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

    #[test]
    fn pbkdf2_and_hkdf_and_type2_decrypt_roundtrip() {
        let kdf = KdfParams::Pbkdf2 { iterations: 5_000 };
        let mk = derive_master_key("correct-horse-battery", "User@Example.com", &kdf).unwrap();
        let mk_same =
            derive_master_key("correct-horse-battery", "  user@example.com ", &kdf).unwrap();
        assert_eq!(mk, mk_same);

        let hash = derive_master_password_hash(&mk, "correct-horse-battery");
        assert!(!hash.is_empty());

        let stretched = stretch_master_key(&mk).unwrap();
        assert_ne!(stretched.enc_key, stretched.mac_key);

        let iv = [7u8; 16];
        let enc = encrypt_type2(b"ssh-ed25519 demo secret", &stretched, iv);
        let dec = decrypt_cipher_string_utf8(&enc, &stretched).unwrap();
        assert_eq!(dec, "ssh-ed25519 demo secret");

        // Tamper MAC -> must fail
        let tampered = format!("{}A", &enc[..enc.len() - 1]);
        assert!(decrypt_cipher_string(&tampered, &stretched).is_err());
    }

    #[test]
    fn argon2id_key_derivation_works() {
        let kdf = KdfParams::Argon2id {
            iterations: 2,
            memory_mb: 16,
            parallelism: 2,
        };
        let mk = derive_master_key("my-master-pw", "alice@example.org", &kdf).unwrap();
        assert_ne!(mk, [0u8; 32]);
    }
}
