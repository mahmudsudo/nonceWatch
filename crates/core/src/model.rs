use serde::{Deserialize, Serialize};

/// Public signature metadata only. Secret keys and nonce scalars are not accepted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Observation {
    pub chain: String,
    pub scheme: SignatureScheme,
    pub public_key: String,
    /// Public nonce commitment (for BIP340: x-coordinate r), never secret scalar k.
    pub nonce_commitment: String,
    pub message_digest: String,
    pub signature: String,
    #[serde(default)] pub txid: Option<String>,
    #[serde(default)] pub block_height: Option<u64>,
    #[serde(default)] pub source: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SignatureScheme { Bip340, Ecdsa, Ed25519, Other(String) }

impl Observation {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [("chain",&self.chain),("public_key",&self.public_key),
            ("nonce_commitment",&self.nonce_commitment),("message_digest",&self.message_digest),
            ("signature",&self.signature)] {
            if value.trim().is_empty() { return Err(format!("{name} must not be empty")); }
        }
        if self.chain.len()>64 || self.public_key.len()>256 || self.nonce_commitment.len()>256
            || self.message_digest.len()>256 || self.signature.len()>1024 {
            return Err("one or more fields exceed safe input limits".into());
        }
        Ok(())
    }
}
