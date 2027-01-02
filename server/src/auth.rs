//! 定义注册与认证消息，校验 P-384 和 ML-DSA-65 两份签名。

use anyhow::{Result, ensure};
use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use p384::{
    ecdsa::{Signature, VerifyingKey, signature::Verifier},
    pkcs8::DecodePublicKey,
};
use serde::Deserialize;
pub const LABEL: &[u8] = b"EXPORTER-MengLing-Auth-v3";
pub const ALG: &str = "ecdsa-p384+mldsa65";
pub const RC: &str = "/v3/devices/register/challenge";
pub const RV: &str = "/v3/devices/register/verify";
pub const AC: &str = "/v3/auth/challenge";
pub const AV: &str = "/v3/auth/verify";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enroll {
    pub device_id: String,
    pub key_algorithm: String,
    pub public_key: String,
    pub mldsa65_public_key: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub device_id: String,
    // Present in auth-first clients; checked before disclosing registration state.
    pub auth_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub device_id: String,
    pub registration_id: Option<String>,
    pub session_id: Option<String>,
    pub challenge: Option<String>,
    pub signature: String,
    pub mldsa65_signature: String,
}
pub fn valid(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
}
pub struct Keys {
    pub ec: Vec<u8>,
    pub pq: Vec<u8>,
}
impl Keys {
    pub fn parse(e: &Enroll) -> Result<Self> {
        ensure!(
            valid(&e.device_id)
                && e.key_algorithm == ALG
                && e.public_key.len() == 240
                && e.mldsa65_public_key.len() == 3904,
            "format"
        );
        let keys = Self {
            ec: hex::decode(&e.public_key)?,
            pq: hex::decode(&e.mldsa65_public_key)?,
        };
        let _ = VerifyingKey::from_public_key_der(&keys.ec)?;
        Ok(keys)
    }
    pub fn verify(&self, msg: &[u8], ec: &[u8], pq: &[u8]) -> Result<()> {
        ensure!(
            (8..=104).contains(&ec.len()) && pq.len() == 3309 && self.pq.len() == 1952,
            "length"
        );
        let key = VerifyingKey::from_public_key_der(&self.ec)?;
        let sig = Signature::from_der(ec)?;
        ensure!(
            sig.normalize_s().is_none() && sig.to_der().as_bytes() == ec,
            "noncanonical"
        );
        key.verify(msg, &sig)?;
        UnparsedPublicKey::new(&ML_DSA_65, &self.pq)
            .verify(msg, pq)
            .map_err(|_| anyhow::anyhow!("ML-DSA rejected"))
    }
}
pub fn message(
    server: &str,
    device: &str,
    id: &str,
    challenge: &[u8],
    keys: &Keys,
    binding: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(2304);
    let mut field = |v: &[u8]| {
        out.extend_from_slice(&(v.len() as u32).to_be_bytes());
        out.extend_from_slice(v);
    };
    field(if binding.is_some() {
        b"MengLing-Device-Authentication-TLS-Exporter-v3"
    } else {
        b"MengLing-Device-Registration-ProofOfPossession-v3"
    });
    field(b"3");
    field(ALG.as_bytes());
    field(server.as_bytes());
    field(device.as_bytes());
    field(id.as_bytes());
    field(challenge);
    match binding {
        Some(b) => {
            field(LABEL);
            field(b)
        }
        None => {
            field(&keys.ec);
            field(&keys.pq)
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
    use p384::{
        ecdsa::{SigningKey, signature::Signer},
        pkcs8::EncodePublicKey,
    };

    #[test]
    fn requires_both_signatures() {
        let ec = SigningKey::from_slice(&[7; 48]).unwrap();
        let pq = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let keys = Keys {
            ec: ec
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .as_bytes()
                .to_vec(),
            pq: pq.public_key().as_ref().to_vec(),
        };
        let message = b"device proof";
        let signature: Signature = ec.sign(message);
        let der = signature.normalize_s().unwrap_or(signature).to_der();
        let mut second = [0; 3309];
        pq.sign(message, &mut second).unwrap();
        keys.verify(message, der.as_bytes(), &second).unwrap();
        assert!(keys.verify(message, &[], &second).is_err());
        assert!(keys.verify(message, der.as_bytes(), &[]).is_err());
        assert!(keys.verify(b"other", der.as_bytes(), &second).is_err());
    }
}
