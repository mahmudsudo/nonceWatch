use bitcoin::{
    consensus::deserialize,
    Block as BitcoinBlock,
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
    pub multi_element_witness_inputs_skipped: usize,
    pub non_taproot_or_unclassified_inputs: usize,
    pub prevout_resolution_failures: usize,
    pub signer_groups_total: usize,
    pub signer_groups_with_repeated_public_commitments: usize,
    pub caveats: Vec<&'static str>,
}

// Pace every request, including prevout lookups, and retry transient failures.
const REQUEST_INTERVAL: std::time::Duration = std::time::Duration::from_millis(1000);
const MAX_ATTEMPTS: u32 = 6;
const MAX_BACKOFF_SECS: u64 = 120;

fn retry_delay(attempt: u32, retry_after: Option<&str>) -> std::time::Duration {
    let backoff = 2u64.saturating_pow(attempt.min(7)).min(MAX_BACKOFF_SECS);
    let server_delay = retry_after.and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
    std::time::Duration::from_secs(backoff.max(server_delay))
}

fn get_bytes(c: &reqwest::blocking::Client, url: &str) -> Result<Vec<u8>, ChainError> {
    for attempt in 0..MAX_ATTEMPTS {
        std::thread::sleep(REQUEST_INTERVAL);
        match c.get(url).send() {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    return Ok(response.bytes()?.to_vec());
                }
                let transient = status == reqwest::StatusCode::TOO_MANY_REQUESTS
                    || status.is_server_error();
                if !transient || attempt + 1 == MAX_ATTEMPTS {
                    return Err(ChainError::Status { status, url: url.to_owned() });
                }
                let delay = retry_delay(attempt + 1, response.headers()
                    .get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok()));
                eprintln!("API returned {status}; retrying in {}s (attempt {}/{MAX_ATTEMPTS})", delay.as_secs(), attempt + 1);
                std::thread::sleep(delay);
            }
            Err(error) => {
                if attempt + 1 == MAX_ATTEMPTS || !(error.is_timeout() || error.is_connect()) {
                    return Err(error.into());
                }
                let delay = retry_delay(attempt + 1, None);
                eprintln!("API connection failed; retrying in {}s", delay.as_secs());
                std::thread::sleep(delay);
            }
        }
    }
    unreachable!("retry loop returns on final attempt")
}
fn decode_tx(raw: &[u8]) -> Result<Transaction, ChainError> {
    deserialize(raw).map_err(|e| ChainError::Parse(e.to_string()))
}
fn take_annex(stack: &mut Vec<&[u8]>) -> Option<Vec<u8>> {
    if stack.len() >= 2 && stack.last().is_some_and(|last| last.first() == Some(&0x50)) {
        stack.pop().map(|annex| annex.to_vec())
    } else { None }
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

/// Verify a single key-path signature against its P2TR prevout and complete
/// transaction context. Returns the output key and reconstructed message digest.
fn verify_keypath_signature(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[TxOut],
    signature_bytes: &[u8],
    annex_bytes: Option<&[u8]>,
) -> Option<(XOnlyPublicKey, [u8; 32])> {
    if input_index >= tx.input.len() || prevouts.len() != tx.input.len() {
        return None;
    }
    let script = prevouts[input_index].script_pubkey.as_bytes();
    if !prevouts[input_index].script_pubkey.is_p2tr() || script.len() != 34 {
        return None;
    }
    let key = XOnlyPublicKey::from_slice(&script[2..34]).ok()?;
    let (sig_bytes, sighash_type) = if signature_bytes.len() == 64 {
        (signature_bytes, TapSighashType::Default)
    } else if signature_bytes.len() == 65 {
        (signature_bytes.get(..64)?, TapSighashType::from_consensus_u8(signature_bytes[64]).ok()?)
    } else {
        return None;
    };
    let signature = SchnorrSignature::from_slice(sig_bytes).ok()?;
    let annex = annex_bytes.map(bitcoin::sighash::Annex::new).transpose().ok()?;
    let mut cache = SighashCache::new(tx);
    let sighash = cache.taproot_signature_hash(
        input_index, &Prevouts::All(prevouts), annex, None, sighash_type,
    ).ok()?;
    let digest = sighash.to_byte_array();
    let message = Message::from_digest(digest);
    Secp256k1::verification_only().verify_schnorr(&signature, &message, &key).ok()?;
    Some((key, digest))
}

/// Fetch Bitcoin transactions directly from an Esplora API. This version verifies
/// key-path BIP340 signatures only. Script-path signatures are counted as skipped:
/// verifying them correctly requires tapscript execution context and code-separator
/// semantics, not merely the scriptPubKey's output key.
pub fn scan_range(base: &str, start: u32, end: u32) -> Result<ChainReport, ChainError> {
    if end < start || end - start >= 100 { return Err(ChainError::Range); }
    let base = base.trim_end_matches('/');
    let client = reqwest::blocking::Client::builder()
        .user_agent("NonceWatch/0.3 defensive research")
        .timeout(std::time::Duration::from_secs(120))
        .build()?;
    let mut prevout_cache: HashMap<Txid, Transaction> = HashMap::new();
    let mut signers: HashMap<String, SignerStats> = HashMap::new();
    let mut out = ChainReport {
        schema_version: 3, provider: base.into(), start_height: start, end_height: end,
        blocks_scanned: 0, transactions_scanned: 0, transactions_with_keypath_candidates: 0,
        keypath_candidates_total: 0, verified_keypath_signatures: 0,
        invalid_keypath_signatures: 0, multi_element_witness_inputs_skipped: 0,
        non_taproot_or_unclassified_inputs: 0, prevout_resolution_failures: 0,
        signer_groups_total: 0, signer_groups_with_repeated_public_commitments: 0,
        caveats: vec![
            "Blocks are retrieved as raw binary from Esplora; transactions are decoded and filtered locally before prevout requests.",
            "Only Taproot key-path signatures are verified; script-path signatures are explicitly skipped.",
            "Key-path verification uses all resolved prevouts and rust-bitcoin BIP341 sighash construction, including annex handling.",
            "This verifies signature validity, not nonce-scalar bias, device identity, wallet software, or vendor attribution.",
            "BIP340 r is the public x-coordinate of R and is not the secret nonce scalar k.",
            "Repeated public commitments are descriptive anomalies, not evidence of the reported six-bit secret-scalar pattern.",
            "A public Esplora provider may rate-limit or omit data; preserve provider and range when reproducing results.",
        ],
    };
    for height in start..=end {
        // Prevout transactions are likely to be reused only within a block; bounding
        // this cache avoids retaining the entire historical scan in memory.
        prevout_cache.clear();
        let hash_url = format!("{base}/block-height/{height}");
        let hash = String::from_utf8(get_bytes(&client, &hash_url)?)
            .map_err(|e| ChainError::Parse(e.to_string()))?.trim().to_owned();
        let raw_block = get_bytes(&client, &format!("{base}/block/{hash}/raw"))?;
        let block: BitcoinBlock = deserialize(&raw_block)
            .map_err(|e| ChainError::Parse(format!("block {height} decode failed: {e}")))?;
        if block.block_hash().to_string() != hash {
            return Err(ChainError::Parse(format!("block hash mismatch at height {height}")));
        }
        out.blocks_scanned += 1;

        for tx in &block.txdata {
            out.transactions_scanned += 1;
            let mut keypath_inputs = Vec::new();
            for (index, input) in tx.input.iter().enumerate() {
                let mut stack: Vec<&[u8]> = input.witness.iter().collect();
                let annex = take_annex(&mut stack);
                if stack.len() == 1 && (stack[0].len() == 64 || stack[0].len() == 65) {
                    keypath_inputs.push((index, stack[0].to_vec(), annex));
                } else if stack.len() >= 2 {
                    out.multi_element_witness_inputs_skipped += 1;
                } else if !input.witness.is_empty() {
                    out.non_taproot_or_unclassified_inputs += 1;
                }
            }
            if keypath_inputs.is_empty() { continue; }
            out.transactions_with_keypath_candidates += 1;
            out.keypath_candidates_total += keypath_inputs.len();

            // Resolve prevouts only after a transaction contains a key-path-shaped witness.
            let prevouts = match resolve_prevouts(&client, base, tx, &mut prevout_cache) {
                Ok(prevouts) => prevouts,
                Err(error) => {
                    // Do not continue issuing requests after a provider-wide rate limit.
                    // An incomplete scan must not be reported as a successful census.
                    if matches!(&error, ChainError::Status { status, .. }
                        if *status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error())
                        || matches!(&error, ChainError::Http(e) if e.is_timeout() || e.is_connect())
                    {
                        return Err(error);
                    }
                    eprintln!("Prevout resolution failed at block {height}: {error}");
                    out.prevout_resolution_failures += keypath_inputs.len();
                    continue;
                }
            };
            for (input_index, bytes, annex) in keypath_inputs {
                let Some((key, digest)) = verify_keypath_signature(
                    tx, input_index, &prevouts, &bytes, annex.as_deref(),
                ) else {
                    if !prevouts[input_index].script_pubkey.is_p2tr() {
                        out.non_taproot_or_unclassified_inputs += 1;
                    } else {
                        out.invalid_keypath_signatures += 1;
                    }
                    continue;
                };
                out.verified_keypath_signatures += 1;
                let signer = hex::encode(key.serialize());
                let r = hex::encode(&bytes[..32]);
                signers.entry(signer).or_default().commitments
                    .entry(r).or_default().insert(hex::encode(digest));
            }
        }
    }
    out.signer_groups_total = signers.len();
    out.signer_groups_with_repeated_public_commitments = signers.values()
        .filter(|stats| stats.commitments.values().any(|messages| messages.len() > 1))
        .count();
    Ok(out)
}


/// A UTC window resolved against Esplora's block median-time-past metadata.
#[derive(Debug, Serialize)]
pub struct DateWindowPlan {
    pub schema_version: u32,
    pub provider: String,
    pub requested_start_unix: u64,
    pub requested_end_unix: u64,
    pub time_basis: &'static str,
    pub start_height: u32,
    pub end_height: u32,
    pub start_block_mediantime: u64,
    pub end_block_mediantime: u64,
    pub tip_height_at_resolution: u32,
    pub end_clamped_to_tip: bool,
    pub caveats: Vec<&'static str>,
}

fn block_mediantime(
    client: &reqwest::blocking::Client,
    base: &str,
    height: u32,
    cache: &mut HashMap<u32, u64>,
) -> Result<u64, ChainError> {
    if let Some(value) = cache.get(&height) {
        return Ok(*value);
    }
    let hash = String::from_utf8(get_bytes(client, &format!("{base}/block-height/{height}"))?)
        .map_err(|e| ChainError::Parse(e.to_string()))?
        .trim()
        .to_owned();
    let metadata: serde_json::Value = serde_json::from_slice(
        &get_bytes(client, &format!("{base}/block/{hash}"))?
    ).map_err(|e| ChainError::Parse(format!("invalid block metadata at height {height}: {e}")))?;
    let reported_height = metadata["height"].as_u64()
        .ok_or_else(|| ChainError::Parse(format!("missing block height metadata at {height}")))?;
    if reported_height != u64::from(height) {
        return Err(ChainError::Parse(format!("block metadata height mismatch at {height}")));
    }
    if metadata["id"].as_str() != Some(hash.as_str()) {
        return Err(ChainError::Parse(format!("block metadata hash mismatch at height {height}")));
    }
    let mtp = metadata["mediantime"].as_u64().ok_or_else(|| {
        ChainError::Parse(format!(
            "provider does not expose block mediantime at height {height}; date planning requires Esplora mediantime support"
        ))
    })?;
    cache.insert(height, mtp);
    Ok(mtp)
}

/// Find the first height whose median-time-past is >= target. MTP is the
/// monotonic consensus-time field; individual block timestamps are not monotonic.
fn lower_bound_mtp_values<F>(
    target: u64,
    tip: u32,
    mut mtp_at: F,
) -> Result<u64, ChainError>
where
    F: FnMut(u32) -> Result<u64, ChainError>,
{
    let mut low = 0u64;
    let mut high = u64::from(tip) + 1;
    while low < high {
        let mid = low + (high - low) / 2;
        let mtp = mtp_at(mid as u32)?;
        if mtp < target {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    Ok(low)
}

fn lower_bound_mtp(
    client: &reqwest::blocking::Client,
    base: &str,
    target: u64,
    tip: u32,
    cache: &mut HashMap<u32, u64>,
) -> Result<u64, ChainError> {
    lower_bound_mtp_values(target, tip, |height| {
        block_mediantime(client, base, height, cache)
    })
}

/// Resolve an inclusive UTC Unix-time window to approximate block-height bounds.
/// Boundaries use block MTP, not each block's header timestamp.
pub fn resolve_date_window(
    base: &str,
    start_unix: u64,
    end_unix: u64,
) -> Result<DateWindowPlan, ChainError> {
    if end_unix < start_unix {
        return Err(ChainError::Range);
    }
    let base = base.trim_end_matches('/');
    let client = reqwest::blocking::Client::builder()
        .user_agent("NonceWatch/0.3 defensive research")
        .timeout(std::time::Duration::from_secs(120))
        .build()?;
    let tip_bytes = get_bytes(&client, &format!("{base}/blocks/tip/height"))?;
    let tip_text = String::from_utf8(tip_bytes).map_err(|e| ChainError::Parse(e.to_string()))?;
    let tip: u32 = tip_text.trim().parse()
        .map_err(|e| ChainError::Parse(format!("invalid tip height: {e}")))?;
    let mut cache = HashMap::new();
    let tip_mtp = block_mediantime(&client, base, tip, &mut cache)?;
    if start_unix > tip_mtp {
        return Err(ChainError::Parse(
            "requested start is later than the chain tip's median-time-past".into()
        ));
    }
    let start = lower_bound_mtp(&client, base, start_unix, tip, &mut cache)?;
    let end_target = end_unix.saturating_add(1);
    let end_exclusive = if end_unix == u64::MAX {
        u64::from(tip) + 1
    } else {
        lower_bound_mtp(&client, base, end_target, tip, &mut cache)?
    };
    if end_exclusive == 0 || start >= end_exclusive {
        return Err(ChainError::Parse(
            "the requested UTC window contains no blocks by median-time-past".into()
        ));
    }
    let start_height = u32::try_from(start)
        .map_err(|e| ChainError::Parse(format!("start height overflow: {e}")))?;
    let end_height = u32::try_from((end_exclusive - 1).min(u64::from(tip)))
        .map_err(|e| ChainError::Parse(format!("end height overflow: {e}")))?;
    let start_mtp = block_mediantime(&client, base, start_height, &mut cache)?;
    let end_mtp = block_mediantime(&client, base, end_height, &mut cache)?;
    Ok(DateWindowPlan {
        schema_version: 1,
        provider: base.into(),
        requested_start_unix: start_unix,
        requested_end_unix: end_unix,
        time_basis: "median-time-past (MTP), inclusive",
        start_height,
        end_height,
        start_block_mediantime: start_mtp,
        end_block_mediantime: end_mtp,
        tip_height_at_resolution: tip,
        end_clamped_to_tip: end_unix > tip_mtp,
        caveats: vec![
            "MTP is a consensus-time boundary proxy, not the individual block header timestamp.",
            "The resolved height range is approximate for calendar-time research; preserve the returned heights and MTP values.",
            "A time-window match cannot establish a wallet vendor, hardware device, firmware, or app version.",
            "The public Esplora provider must expose the mediantime field; providers that omit it are rejected.",
            "If end_clamped_to_tip is true, the requested end is later than the observed chain tip and the returned range stops at that tip.",
        ],
    })
}


#[cfg(test)]
mod date_window_tests {
    use super::*;

    #[test]
    fn mtp_lower_bound_handles_equal_values_and_out_of_range_targets() {
        let values = [100, 100, 110, 120, 120];
        let resolve = |target| {
            lower_bound_mtp_values(target, 4, |height| Ok(values[height as usize])).unwrap()
        };
        assert_eq!(resolve(99), 0);
        assert_eq!(resolve(100), 0);
        assert_eq!(resolve(101), 2);
        assert_eq!(resolve(120), 3);
        assert_eq!(resolve(121), 5);
    }
}

#[cfg(test)]
mod verification_tests {
    use super::*;
    use bitcoin::{
        absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness,
    };
    use bitcoin::secp256k1::{Keypair, SecretKey};

    fn fixture(annex: Option<Vec<u8>>) -> (Transaction, Vec<TxOut>, Vec<u8>, Option<Vec<u8>>) {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let keypair = Keypair::from_secret_key(&secp, &secret);
        let (output_key, _) = keypair.x_only_public_key();
        let mut script = vec![0x51, 0x20];
        script.extend_from_slice(&output_key.serialize());
        let prevouts = vec![TxOut {
            value: Amount::from_sat(25_000),
            script_pubkey: ScriptBuf::from_bytes(script),
        }];
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([3u8; 32]), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut { value: Amount::from_sat(24_000), script_pubkey: ScriptBuf::new() }],
        };
        let annex_ref = annex.as_deref().map(bitcoin::sighash::Annex::new).transpose().unwrap();
        let mut cache = SighashCache::new(&tx);
        let digest = cache.taproot_signature_hash(
            0, &Prevouts::All(&prevouts), annex_ref, None, TapSighashType::Default,
        ).unwrap().to_byte_array();
        let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        let bytes = signature.as_ref().to_vec();
        (tx, prevouts, bytes, annex)
    }

    #[test]
    fn verifies_keypath_signature_with_resolved_prevout() {
        let (tx, prevouts, signature, annex) = fixture(None);
        assert!(verify_keypath_signature(&tx, 0, &prevouts, &signature, annex.as_deref()).is_some());
    }

    #[test]
    fn rejects_signature_when_prevout_amount_is_changed() {
        let (tx, mut prevouts, signature, annex) = fixture(None);
        prevouts[0].value = Amount::from_sat(25_001);
        assert!(verify_keypath_signature(&tx, 0, &prevouts, &signature, annex.as_deref()).is_none());
    }

    #[test]
    fn verifies_annex_committed_keypath_signature() {
        let annex = vec![0x50, 0x01, 0x02];
        let (tx, prevouts, signature, annex) = fixture(Some(annex));
        assert!(verify_keypath_signature(&tx, 0, &prevouts, &signature, annex.as_deref()).is_some());
    }
}

#[cfg(test)]
mod retry_tests {
    use super::*;

    #[test]
    fn backoff_respects_retry_after() {
        assert_eq!(retry_delay(1, None).as_secs(), 2);
        assert_eq!(retry_delay(3, Some("30")).as_secs(), 30);
        assert_eq!(retry_delay(3, Some("invalid")).as_secs(), 8);
        assert_eq!(retry_delay(20, None).as_secs(), MAX_BACKOFF_SECS);
    }
}

#[path = "core_rpc.rs"]
pub mod core_rpc;
