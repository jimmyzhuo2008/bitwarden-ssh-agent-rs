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
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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
            0 => {
                if iterations > 5_000_000 {
                    return Err("PBKDF2 iteration count exceeds safe maximum".to_string());
                }
                Ok(Self::Pbkdf2 {
                    iterations: iterations.max(5_000),
                })
            }
            1 => {
                let mem = memory.unwrap_or(64);
                let par = parallelism.unwrap_or(4);
                if iterations > 100 || mem > 1024 || par > 16 {
                    return Err("Argon2id parameters exceed safe maximum".to_string());
                }
                Ok(Self::Argon2id {
                    iterations: iterations.max(1),
                    memory_mb: mem.max(15),
                    parallelism: par.max(1),
                })
            }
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

pub fn derive_master_password_hash(master_key: &[u8; 32], password: &str) -> String {
    let mut hash = [0u8; 32];
    pbkdf2_hmac::<Sha256>(master_key, password.as_bytes(), 1, &mut hash);
    let encoded = B64.encode(hash);
    hash.zeroize();
    encoded
}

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

pub fn decrypt_cipher_string(
    cipher_str: &str,
    key: &SymmetricKey,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let (enc_type, rest) = cipher_str
        .split_once('.')
        .ok_or_else(|| "Malformed Bitwarden CipherString (missing type prefix)".to_string())?;

    if enc_type != "2" {
        return Err(format!(
            "Unsupported or unauthenticated symmetric CipherString type: {enc_type}"
        ));
    }

    let parts: Vec<&str> = rest.split('|').collect();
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
    if expected_mac.len() != 32 {
        return Err(format!("Invalid HMAC-SHA256 length: {}", expected_mac.len()));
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

pub fn decrypt_cipher_string_utf8(
    cipher_str: &str,
    key: &SymmetricKey,
) -> Result<Zeroizing<String>, String> {
    let mut bytes = decrypt_cipher_string(cipher_str, key)?;
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            let err = format!("Decrypted field is not valid UTF-8: {e}");
            let mut bad = e.into_bytes();
            bad.zeroize();
            Err(err)
        }
    }
}

pub fn decrypt_symmetric_key(
    enc_key_str: &str,
    parent_key: &SymmetricKey,
) -> Result<SymmetricKey, String> {
    let raw = decrypt_cipher_string(enc_key_str, parent_key)?;
    SymmetricKey::from_64_bytes(&raw)
}

pub fn decrypt_rsa_cipher_string(
    cipher_str: &str,
    pkcs8_private_key_der: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let (enc_type, rest) = cipher_str
        .split_once('.')
        .ok_or_else(|| "Malformed RSA CipherString".to_string())?;
    if rest.contains('|') {
        return Err("RSA CipherString contains unsupported unverified segments".to_string());
    }
    let ct = B64
        .decode(rest)
        .map_err(|e| format!("Invalid RSA ciphertext base64: {e}"))?;

    let priv_key = RsaPrivateKey::from_pkcs8_der(pkcs8_private_key_der)
        .map_err(|e| format!("Failed to parse user RSA PKCS#8 private key: {e}"))?;

    match enc_type {
        "4" => priv_key
            .decrypt(Oaep::new::<Sha1>(), &ct)
            .map(Zeroizing::new)
            .map_err(|e| format!("RSA-OAEP-SHA1 decrypt failed: {e}")),
        "3" => priv_key
            .decrypt(Oaep::new::<Sha256>(), &ct)
            .map(Zeroizing::new)
            .map_err(|e| format!("RSA-OAEP-SHA256 decrypt failed: {e}")),
        other => Err(format!("Unsupported RSA CipherString type: {other}")),
    }
}

fn aes256_cbc_decrypt(
    enc_key: &[u8; 32],
    iv: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(ct.to_vec());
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
    use rsa::pkcs8::EncodePrivateKey;
    use ssh_key::rand_core::{CryptoRng, RngCore};

    use super::*;

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;

    struct TestRng(u64);

    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            self.0 = x;
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            x ^ (x >> 31)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ssh_key::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for TestRng {}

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
        assert_eq!(dec.as_str(), "ssh-ed25519 demo secret");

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

    #[test]
    fn rejects_unauthenticated_type0_excessive_kdf_and_rsa_mac_segments() {
        let kdf = KdfParams::Pbkdf2 { iterations: 5_000 };
        let mk = derive_master_key("pw", "a@b.c", &kdf).unwrap();
        let stretched = stretch_master_key(&mk).unwrap();

        let iv = B64.encode([0u8; 16]);
        let ct = B64.encode([0u8; 16]);
        assert!(decrypt_cipher_string(&format!("0.{iv}|{ct}"), &stretched).is_err());

        assert!(KdfParams::from_raw(0, 9_000_000, None, None).is_err());
        assert!(KdfParams::from_raw(1, 200, Some(64), Some(4)).is_err());
        assert!(KdfParams::from_raw(1, 2, Some(2048), Some(4)).is_err());
        assert!(KdfParams::from_raw(1, 2, Some(64), Some(32)).is_err());

        assert!(decrypt_rsa_cipher_string("5.AAAA|BBBB", &[]).is_err());
        assert!(decrypt_rsa_cipher_string("6.AAAA|BBBB", &[]).is_err());
    }

    #[test]
    fn symmetric_key_validates_length_and_decrypt_symmetric_key_roundtrip() {
        assert!(SymmetricKey::from_64_bytes(&[]).is_err());
        assert!(SymmetricKey::from_64_bytes(&[1u8; 32]).is_err());
        assert!(SymmetricKey::from_64_bytes(&[1u8; 63]).is_err());
        assert!(SymmetricKey::from_64_bytes(&[1u8; 65]).is_err());

        let parent = SymmetricKey::from_64_bytes(&[9u8; 64]).unwrap();
        let child_bytes = [5u8; 64];
        let enc = encrypt_type2(&child_bytes, &parent, [3u8; 16]);
        let dec = decrypt_symmetric_key(&enc, &parent).unwrap();
        assert_eq!(dec.enc_key, [5u8; 32]);
        assert_eq!(dec.mac_key, [5u8; 32]);
    }

    #[test]
    fn decrypt_cipher_string_rejects_malformed_inputs_and_invalid_utf8() {
        let key = SymmetricKey::from_64_bytes(&[7u8; 64]).unwrap();
        let wrong_key = SymmetricKey::from_64_bytes(&[8u8; 64]).unwrap();

        assert!(decrypt_cipher_string("missing_dot", &key).is_err());
        assert!(decrypt_cipher_string("2.only_one_part", &key).is_err());
        assert!(decrypt_cipher_string("2.a|b|c|d", &key).is_err());
        assert!(decrypt_cipher_string("2.!!!|b|c", &key).is_err());
        assert!(decrypt_cipher_string("2.AAAA|b|c", &key).is_err());

        let short_iv = B64.encode([0u8; 15]);
        let ct = B64.encode([0u8; 16]);
        let mac = B64.encode([0u8; 32]);
        assert!(decrypt_cipher_string(&format!("2.{short_iv}|{ct}|{mac}"), &key).is_err());

        let valid_iv = B64.encode([0u8; 16]);
        let short_mac = B64.encode([0u8; 16]);
        assert!(decrypt_cipher_string(&format!("2.{valid_iv}|{ct}|{short_mac}"), &key).is_err());

        let enc = encrypt_type2(b"secret", &key, [1u8; 16]);
        assert!(decrypt_cipher_string(&enc, &wrong_key).is_err());

        let invalid_utf8_enc = encrypt_type2(&[0xff, 0xfe, 0xfd], &key, [2u8; 16]);
        assert!(decrypt_cipher_string_utf8(&invalid_utf8_enc, &key).is_err());
    }

    #[test]
    fn kdf_params_from_raw_clamps_lower_bounds_and_rejects_unknown_type() {
        assert_eq!(
            KdfParams::from_raw(0, 100, None, None).unwrap(),
            KdfParams::Pbkdf2 { iterations: 5_000 }
        );
        assert_eq!(
            KdfParams::from_raw(1, 0, Some(4), Some(0)).unwrap(),
            KdfParams::Argon2id {
                iterations: 1,
                memory_mb: 15,
                parallelism: 1,
            }
        );
        assert_eq!(
            KdfParams::from_raw(1, 3, None, None).unwrap(),
            KdfParams::Argon2id {
                iterations: 3,
                memory_mb: 64,
                parallelism: 4,
            }
        );
        assert!(KdfParams::from_raw(2, 100_000, None, None).is_err());
    }

    #[test]
    fn decrypt_rsa_cipher_string_roundtrips_oaep_sha1_and_sha256() {
        let mut rng = TestRng(5555);
        let priv_key = RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let pub_key = priv_key.to_public_key();
        let der = priv_key.to_pkcs8_der().unwrap();

        let pt1 = [0x42u8; 64];
        let ct_sha1 = pub_key.encrypt(&mut rng, Oaep::new::<Sha1>(), &pt1).unwrap();
        let dec1 =
            decrypt_rsa_cipher_string(&format!("4.{}", B64.encode(ct_sha1)), der.as_bytes())
                .unwrap();
        assert_eq!(dec1.as_slice(), pt1);

        let pt2 = [0x99u8; 32];
        let ct_sha256 = pub_key
            .encrypt(&mut rng, Oaep::new::<Sha256>(), &pt2)
            .unwrap();
        let dec2 =
            decrypt_rsa_cipher_string(&format!("3.{}", B64.encode(ct_sha256)), der.as_bytes())
                .unwrap();
        assert_eq!(dec2.as_slice(), pt2);

        assert!(decrypt_rsa_cipher_string("2.AAAA", der.as_bytes()).is_err());
        assert!(decrypt_rsa_cipher_string("3.!!!", der.as_bytes()).is_err());
    }
}
