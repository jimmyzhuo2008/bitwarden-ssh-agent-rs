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

/// Signs `data` using an OpenSSH private key PEM string and returns the RFC 4253
/// encoded SSH signature blob (`string algorithm || string signature_bytes`).
pub fn sign_openssh_data(
    private_key_openssh: &str,
    data: &[u8],
    flags: u32,
) -> Result<Vec<u8>, String> {
    let private_key = PrivateKey::from_openssh(private_key_openssh)
        .map_err(|e| format!("Failed to parse OpenSSH private key: {e}"))?;

    match private_key.key_data() {
        KeypairData::Rsa(rsa_kp) => {
            let rsa_priv = RsaPrivateKey::try_from(rsa_kp)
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
    use signature::Verifier;
    use ssh_key::private::Ed25519Keypair;

    use super::*;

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
}
