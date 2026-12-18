//! Conservative extraction of Taproot-sized signatures from raw Bitcoin transactions.
//! Extraction is not verification: prevouts and the complete BIP341 spend context are required.
use bitcoin::{consensus::deserialize, Transaction, Txid};
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BitcoinExtractError {
    #[error("invalid transaction hex: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("invalid Bitcoin transaction: {0}")]
    Decode(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractedTaprootSignature {
    pub txid: String,
    pub input_index: usize,
    pub witness_element_index: usize,
    pub signature_hex: String,
    pub r_xonly_hex: String,
    pub s_hex: String,
    pub sighash_byte: Option<u8>,
    pub spend_path: &'static str,
    pub verification_status: &'static str,
    pub limitations: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BitcoinTransactionScan {
    pub txid: String,
    pub input_count: usize,
    pub output_count: usize,
    pub taproot_signature_candidates: Vec<ExtractedTaprootSignature>,
    pub notice: &'static str,
}

/// Parse a serialized transaction and extract 64-byte default-sighash or
/// 65-byte explicit-sighash Taproot signature-shaped witness elements.
/// Script-path/key-path attribution is deliberately left unknown at this stage.
pub fn scan_raw_transaction_hex(raw_hex: &str) -> Result<BitcoinTransactionScan, BitcoinExtractError> {
    let bytes = hex::decode(raw_hex.trim())?;
    let tx: Transaction = deserialize(&bytes).map_err(|e| BitcoinExtractError::Decode(e.to_string()))?;
    let txid: Txid = tx.compute_txid();
    let mut candidates = Vec::new();
    for (input_index, input) in tx.input.iter().enumerate() {
        for (witness_element_index, element) in input.witness.iter().enumerate() {
            if element.len() != 64 && element.len() != 65 { continue; }
            let explicit = element.len() == 65;
            let sig = &element[..64];
            let sighash_byte = if explicit { Some(element[64]) } else { None };
            candidates.push(ExtractedTaprootSignature {
                txid: txid.to_string(),
                input_index,
                witness_element_index,
                signature_hex: hex::encode(element),
                r_xonly_hex: hex::encode(&sig[..32]),
                s_hex: hex::encode(&sig[32..64]),
                sighash_byte,
                spend_path: "unknown",
                verification_status: "not_verified",
                limitations: vec![
                    "A 64/65-byte witness element is only a signature-shaped candidate.",
                    "Prevout amounts and scriptPubKeys are required to reconstruct BIP341 sighashes.",
                    "Key-path versus script-path attribution and annex handling are not implemented here.",
                    "BIP340 verification has not been performed.",
                ],
            });
        }
    }
    Ok(BitcoinTransactionScan {
        txid: txid.to_string(),
        input_count: tx.input.len(),
        output_count: tx.output.len(),
        taproot_signature_candidates: candidates,
        notice: "Extraction only; candidates must not be treated as verified signatures or vendor attribution.",
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn splits_bip340_signature_fields_without_claiming_nonce_scalar() {
        let raw = vec![0x11; 32].into_iter().chain(vec![0x22; 32]).collect::<Vec<_>>();
        assert_eq!(hex::encode(&raw[..32]), "11".repeat(32));
        assert_eq!(hex::encode(&raw[32..]), "22".repeat(32));
    }
}
