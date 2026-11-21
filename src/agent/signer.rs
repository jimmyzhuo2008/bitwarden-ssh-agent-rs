use rsa::RsaPrivateKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use signature::{SignatureEncoding, Signer};
use ssh_key::PrivateKey;
use ssh_key::private::KeypairData;

use crate::agent::protocol::{
    SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512, encode_ssh_signature_blob,
};

pub fn sign_openssh_data(
    private_key_openssh: &str,
    data: &[u8],
    flags: u32,
) -> Result<Vec<u8>, String> {
    let private_key = PrivateKey::from_openssh(private_key_openssh)
        .map_err(|e| format!("Failed to parse OpenSSH private key: {e}"))?;

    match private_key.key_data() {
        KeypairData::Rsa(rsa_kp) => {
            let n = rsa::BigUint::try_from(&rsa_kp.public.n)
                .map_err(|e| format!("Invalid RSA modulus: {e}"))?;
            let e = rsa::BigUint::try_from(&rsa_kp.public.e)
                .map_err(|e| format!("Invalid RSA exponent: {e}"))?;
            let d = rsa::BigUint::try_from(&rsa_kp.private.d)
                .map_err(|e| format!("Invalid RSA private exponent: {e}"))?;
            let p = rsa::BigUint::try_from(&rsa_kp.private.p)
                .map_err(|e| format!("Invalid RSA prime p: {e}"))?;
            let q = rsa::BigUint::try_from(&rsa_kp.private.q)
                .map_err(|e| format!("Invalid RSA prime q: {e}"))?;
            let rsa_priv = RsaPrivateKey::from_components(n, e, d, vec![p, q])
                .map_err(|e| format!("Failed to convert RSA private key: {e}"))?;

            if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                let signer = RsaSigningKey::<Sha512>::new(rsa_priv);
                let sig = signer.sign(data);
                Ok(encode_ssh_signature_blob("rsa-sha2-512", &sig.to_bytes()))
            } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                let signer = RsaSigningKey::<Sha256>::new(rsa_priv);
                let sig = signer.sign(data);
                Ok(encode_ssh_signature_blob("rsa-sha2-256", &sig.to_bytes()))
            } else {
                let signer = RsaSigningKey::<Sha1>::new(rsa_priv);
                let sig = signer.sign(data);
                Ok(encode_ssh_signature_blob("ssh-rsa", &sig.to_bytes()))
            }
        }
        _ => {
            let sig: ssh_key::Signature = private_key
                .try_sign(data)
                .map_err(|e| format!("SSH signing failed: {e}"))?;
            Ok(encode_ssh_signature_blob(
                sig.algorithm().as_str(),
                sig.as_bytes(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
    use signature::Verifier;
    use ssh_key::EcdsaCurve;
    use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, RsaKeypair};
    use ssh_key::rand_core::{CryptoRng, RngCore};

    use super::*;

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

    #[test]
    fn ed25519_signing_produces_valid_ssh_signature_blob() {
        let seed = [42u8; 32];
        let kp = Ed25519Keypair::from_seed(&seed);
        let pk = PrivateKey::new(KeypairData::Ed25519(kp), "test-key").unwrap();
        let pem = pk.to_openssh(ssh_key::LineEnding::LF).unwrap();

        let msg = b"hello bitwarden ssh agent";
        let sig_blob = sign_openssh_data(pem.as_str(), msg, 0).unwrap();

        let parsed_sig = ssh_key::Signature::try_from(sig_blob.as_slice()).unwrap();
        assert_eq!(parsed_sig.algorithm(), ssh_key::Algorithm::Ed25519);
        Verifier::verify(pk.public_key(), msg, &parsed_sig).unwrap();
    }

    #[test]
    fn ecdsa_p256_signing_produces_valid_ssh_signature_blob() {
        let mut rng = TestRng(12345);
        let kp = EcdsaKeypair::random(&mut rng, EcdsaCurve::NistP256).unwrap();
        let pk = PrivateKey::new(KeypairData::Ecdsa(kp), "ecdsa-test").unwrap();
        let pem = pk.to_openssh(ssh_key::LineEnding::LF).unwrap();

        let msg = b"ecdsa p256 ssh auth payload";
        let sig_blob = sign_openssh_data(pem.as_str(), msg, 0).unwrap();
        let parsed_sig = ssh_key::Signature::try_from(sig_blob.as_slice()).unwrap();
        Verifier::verify(pk.public_key(), msg, &parsed_sig).unwrap();
    }

    #[test]
    fn rsa_signing_respects_sha1_sha256_and_sha512_flags() {
        let mut rng = TestRng(98765);
        let rsa_priv = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_pub = rsa_priv.to_public_key();
        let rsa_kp = RsaKeypair::try_from(rsa_priv).unwrap();
        let pk = PrivateKey::new(KeypairData::Rsa(rsa_kp), "rsa-test").unwrap();
        let pem = pk.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let msg = b"rsa ssh auth payload";

        let read_alg_and_sig = |blob: &[u8]| -> (String, Vec<u8>) {
            let len1 = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
            let alg = String::from_utf8(blob[4..4 + len1].to_vec()).unwrap();
            let off = 4 + len1;
            let len2 = u32::from_be_bytes([blob[off], blob[off + 1], blob[off + 2], blob[off + 3]]) as usize;
            let raw = blob[off + 4..off + 4 + len2].to_vec();
            (alg, raw)
        };

        let (alg1, sig1) = read_alg_and_sig(&sign_openssh_data(pem.as_str(), msg, 0).unwrap());
        assert_eq!(alg1, "ssh-rsa");
        RsaVerifyingKey::<Sha1>::new(rsa_pub.clone())
            .verify(msg, &RsaSignature::try_from(sig1.as_slice()).unwrap())
            .unwrap();

        let (alg256, sig256) = read_alg_and_sig(
            &sign_openssh_data(pem.as_str(), msg, SSH_AGENT_RSA_SHA2_256).unwrap(),
        );
        assert_eq!(alg256, "rsa-sha2-256");
        RsaVerifyingKey::<Sha256>::new(rsa_pub.clone())
            .verify(msg, &RsaSignature::try_from(sig256.as_slice()).unwrap())
            .unwrap();

        let (alg512, sig512) = read_alg_and_sig(
            &sign_openssh_data(pem.as_str(), msg, SSH_AGENT_RSA_SHA2_512).unwrap(),
        );
        assert_eq!(alg512, "rsa-sha2-512");
        RsaVerifyingKey::<Sha512>::new(rsa_pub)
            .verify(msg, &RsaSignature::try_from(sig512.as_slice()).unwrap())
            .unwrap();
    }

    #[test]
    fn invalid_openssh_pem_returns_error() {
        assert!(sign_openssh_data("not-a-valid-openssh-key", b"msg", 0).is_err());
    }
}
