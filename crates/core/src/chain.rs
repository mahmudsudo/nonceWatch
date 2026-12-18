use bitcoin::{
    consensus::deserialize,
    hashes::Hash,
    secp256k1::{schnorr::Signature as SchnorrSignature, Message, Secp256k1, XOnlyPublicKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    Transaction, Txid, TxOut,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("HTTP error: {0}")] Http(#[from] reqwest::Error),
    #[error("API status {status} for {url}")] Status { status: reqwest::StatusCode, url: String },
    #[error("transaction parse error: {0}")] Parse(String),
    #[error("invalid range: maximum 100 inclusive blocks")] Range,
}

#[derive(Debug, Serialize)]
pub struct ChainReport {
    pub schema_version: u32,
    pub provider: String,
    pub start_height: u32,
    pub end_height: u32,
    pub blocks_scanned: u32,
    pub transactions_scanned: usize,
    pub transactions_with_keypath_candidates: usize,
    pub keypath_candidates_total: usize,
    pub verified_keypath_signatures: usize,
    pub invalid_keypath_signatures: usize,
    pub script_path_inputs_skipped: usize,
    pub non_taproot_or_unclassified_inputs: usize,
    pub prevout_resolution_failures: usize,
    pub signer_groups_total: usize,
    pub signer_groups_with_repeated_public_commitments: usize,
    pub caveats: Vec<&'static str>,
}
#[derive(serde::Deserialize)]
struct Block { tx_count: usize }
#[derive(serde::Deserialize)]
struct Tx { txid: String }

fn get_bytes(c: &reqwest::blocking::Client, url: &str) -> Result<Vec<u8>, ChainError> {
    let response = c.get(url).send()?;
    if !response.status().is_success() {
        return Err(ChainError::Status { status: response.status(), url: url.to_owned() });
    }
    Ok(response.bytes()?.to_vec())
}
fn get_json<T: for<'a> serde::Deserialize<'a>>(
    c: &reqwest::blocking::Client, url: &str,
) -> Result<T, ChainError> {
    let bytes = get_bytes(c, url)?;
    serde_json::from_slice(&bytes).map_err(|e| ChainError::Parse(format!("{url}: {e}")))
}
fn decode_tx(raw: &[u8]) -> Result<Transaction, ChainError> {
    deserialize(raw).map_err(|e| ChainError::Parse(e.to_string()))
}
fn has_annex(stack: &mut Vec<&[u8]>) -> bool {
    if stack.len() >= 2 && stack.last().is_some_and(|last| last.first() == Some(&0x50)) {
        stack.pop();
        true
    } else { false }
}

/// Resolve a transaction's complete prevout vector. Cache previous transactions so
/// multiple inputs spending the same parent do not cause duplicate HTTP requests.
fn resolve_prevouts(
    c: &reqwest::blocking::Client,
    base: &str,
    tx: &Transaction,
    cache: &mut HashMap<Txid, Transaction>,
) -> Result<Vec<TxOut>, ChainError> {
    let mut outputs = Vec::with_capacity(tx.input.len());
    for input in &tx.input {
        let outpoint = input.previous_output;
        let parent = if let Some(parent) = cache.get(&outpoint.txid) {
            parent
        } else {
            let url = format!("{base}/tx/{}/raw", outpoint.txid);
            let raw = get_bytes(c, &url)?;
            let parsed = decode_tx(&raw)?;
            if parsed.compute_txid() != outpoint.txid {
                return Err(ChainError::Parse(format!("prevout txid mismatch for {}", outpoint.txid)));
            }
            cache.insert(outpoint.txid, parsed);
            cache.get(&outpoint.txid).expect("inserted parent transaction")
        };
        let output = parent.output.get(outpoint.vout as usize)
            .ok_or_else(|| ChainError::Parse(format!("prevout index out of range: {}:{}", outpoint.txid, outpoint.vout)))?;
        outputs.push(output.clone());
    }
    Ok(outputs)
}

#[derive(Default)]
struct SignerStats {
    commitments: HashMap<String, HashSet<String>>,
}

/// Fetch Bitcoin transactions directly from an Esplora API. This version verifies
/// key-path BIP340 signatures only. Script-path signatures are counted as skipped:
/// verifying them correctly requires tapscript execution context and code-separator
/// semantics, not merely the scriptPubKey's output key.
pub fn scan_range(base: &str, start: u32, end: u32) -> Result<ChainReport, ChainError> {
    if end < start || end - start >= 100 { return Err(ChainError::Range); }
    let base = base.trim_end_matches('/');
    let client = reqwest::blocking::Client::builder()
        .user_agent("NonceWatch/0.2 defensive research")
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let secp = Secp256k1::verification_only();
    let mut prevout_cache: HashMap<Txid, Transaction> = HashMap::new();
    let mut signers: HashMap<String, SignerStats> = HashMap::new();
    let mut out = ChainReport {
        schema_version: 2, provider: base.into(), start_height: start, end_height: end,
        blocks_scanned: 0, transactions_scanned: 0, transactions_with_keypath_candidates: 0,
        keypath_candidates_total: 0, verified_keypath_signatures: 0,
        invalid_keypath_signatures: 0, script_path_inputs_skipped: 0,
        non_taproot_or_unclassified_inputs: 0, prevout_resolution_failures: 0,
        signer_groups_total: 0, signer_groups_with_repeated_public_commitments: 0,
        caveats: vec![
            "Only Taproot key-path signatures are verified; script-path signatures are explicitly skipped.",
            "Key-path verification uses all resolved prevouts and rust-bitcoin BIP341 sighash construction, including annex handling.",
            "This verifies signature validity, not nonce-scalar bias, device identity, wallet software, or vendor attribution.",
            "BIP340 r is the public x-coordinate of R and is not the secret nonce scalar k.",
            "Repeated public commitments are descriptive anomalies, not evidence of the reported six-bit secret-scalar pattern.",
            "A public Esplora provider may rate-limit or omit data; preserve provider and range when reproducing results.",
        ],
    };
    for height in start..=end {
        let hash_url = format!("{base}/block-height/{height}");
        let hash = String::from_utf8(get_bytes(&client, &hash_url)?)
            .map_err(|e| ChainError::Parse(e.to_string()))?.trim().to_owned();
        let block: Block = get_json(&client, &format!("{base}/block/{hash}"))?;
        out.blocks_scanned += 1;
        let mut offset = 0usize;
        while offset < block.tx_count {
            let page: Vec<Tx> = get_json(&client, &format!("{base}/block/{hash}/txs/{offset}"))?;
            if page.is_empty() { break; }
            for item in &page {
                out.transactions_scanned += 1;
                let raw = get_bytes(&client, &format!("{base}/tx/{}/raw", item.txid))?;
                let tx = decode_tx(&raw)?;
                if tx.compute_txid().to_string() != item.txid {
                    return Err(ChainError::Parse(format!("transaction txid mismatch: {}", item.txid)));
                }

                // Classify witness shape first; no per-signer records are emitted.
                let mut keypath_inputs = Vec::new();
                for (index, input) in tx.input.iter().enumerate() {
                    let mut stack: Vec<&[u8]> = input.witness.iter().collect();
                    let annex = has_annex(&mut stack);
                    if stack.len() == 1 && (stack[0].len() == 64 || stack[0].len() == 65) {
                        keypath_inputs.push((index, stack[0].to_vec(), annex));
                    } else if stack.len() >= 2 {
                        out.script_path_inputs_skipped += 1;
                    } else {
                        out.non_taproot_or_unclassified_inputs += 1;
                    }
                }
                if !keypath_inputs.is_empty() {
                    out.transactions_with_keypath_candidates += 1;
                    let prevouts = match resolve_prevouts(&client, base, &tx, &mut prevout_cache) {
                        Ok(prevouts) => prevouts,
                        Err(_) => {
                            out.prevout_resolution_failures += keypath_inputs.len();
                            offset += 1;
                            continue;
                        }
                    };
                    for (input_index, bytes, has_annex) in keypath_inputs {
                        out.keypath_candidates_total += 1;
                        let prevout = &prevouts[input_index];
                        let script = prevout.script_pubkey.as_bytes();
                        if !prevout.script_pubkey.is_p2tr() || script.len() != 34 {
                            out.invalid_keypath_signatures += 1;
                            continue;
                        }
                        let key = match XOnlyPublicKey::from_slice(&script[2..34]) {
                            Ok(key) => key,
                            Err(_) => { out.invalid_keypath_signatures += 1; continue; }
                        };
                        let (sig_bytes, sighash_type) = if bytes.len() == 64 {
                            (&bytes[..], TapSighashType::Default)
                        } else {
                            let ty = match TapSighashType::from_consensus_u8(bytes[64]) {
                                Ok(ty) => ty,
                                Err(_) => { out.invalid_keypath_signatures += 1; continue; }
                            };
                            (&bytes[..64], ty)
                        };
                        let signature = match SchnorrSignature::from_slice(sig_bytes) {
                            Ok(signature) => signature,
                            Err(_) => { out.invalid_keypath_signatures += 1; continue; }
                        };
                        let mut cache = SighashCache::new(&tx);
                        let sighash = match cache.taproot_signature_hash(
                            input_index, &Prevouts::All(&prevouts),
                            if has_annex {
                                let mut stack: Vec<&[u8]> = tx.input[input_index].witness.iter().collect();
                                let _ = has_annex(&mut stack);
                                stack.last().and_then(|_| tx.input[input_index].witness.last())
                                    .and_then(|a| bitcoin::sighash::Annex::new(a).ok())
                            } else { None },
                            None, sighash_type,
                        ) {
                            Ok(hash) => hash,
                            Err(_) => { out.invalid_keypath_signatures += 1; continue; }
                        };
                        let message = Message::from_digest(sighash.to_byte_array());
                        if secp.verify_schnorr(&signature, &message, &key).is_ok() {
                            out.verified_keypath_signatures += 1;
                            let signer = hex::encode(key.serialize());
                            let r = hex::encode(&sig_bytes[..32]);
                            signers.entry(signer).or_default().commitments
                                .entry(r).or_default().insert(hex::encode(sighash.as_ref()));
                        } else {
                            out.invalid_keypath_signatures += 1;
                        }
                    }
                }
            }
            offset += page.len();
            std::thread::sleep(std::time::Duration::from_millis(80));
        }
    }
    out.signer_groups_total = signers.len();
    out.signer_groups_with_repeated_public_commitments = signers.values()
        .filter(|stats| stats.commitments.values().any(|messages| messages.len() > 1))
        .count();
    Ok(out)
}
