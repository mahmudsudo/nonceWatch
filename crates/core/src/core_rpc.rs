//! Bitcoin Core RPC backend. Requires block undo data for getblock verbosity 3.
use super::*;
use bitcoin::Amount;
use serde_json::{json, Value};
use std::path::Path;

pub struct RpcClient {
    client: reqwest::blocking::Client,
    url: String,
    user: String,
    password: String,
}

impl RpcClient {
    /// Read Core's .cookie file, or use BITCOIN_RPC_USER / BITCOIN_RPC_PASSWORD.
    pub fn new(url: &str, cookie: Option<&Path>) -> Result<Self, ChainError> {
        let (user, password) = if let Some(path) = cookie {
            let value = std::fs::read_to_string(path)
                .map_err(|e| ChainError::Parse(format!("cannot read RPC cookie: {e}")))?;
            let (user, password) = value.trim().split_once(':')
                .ok_or_else(|| ChainError::Parse("invalid RPC cookie".into()))?;
            (user.to_owned(), password.to_owned())
        } else {
            let user = std::env::var("BITCOIN_RPC_USER")
                .map_err(|_| ChainError::Parse("set BITCOIN_RPC_USER and BITCOIN_RPC_PASSWORD or pass --cookie".into()))?;
            let password = std::env::var("BITCOIN_RPC_PASSWORD")
                .map_err(|_| ChainError::Parse("set BITCOIN_RPC_PASSWORD or pass --cookie".into()))?;
            (user, password)
        };
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(120)).build()?;
        Ok(Self { client, url: url.into(), user, password })
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, ChainError> {
        let response = self.client.post(&self.url).basic_auth(&self.user, Some(&self.password))
            .json(&json!({"jsonrpc":"1.0","id":"noncewatch","method":method,"params":params}))
            .send()?;
        let status = response.status();
        let body: Value = response.json()?;
        if !body["error"].is_null() {
            return Err(ChainError::Parse(format!("Bitcoin Core {method}: {}", body["error"])));
        }
        if !status.is_success() {
            return Err(ChainError::Status { status, url: "Bitcoin Core RPC".into() });
        }
        body.get("result").cloned().ok_or_else(|| ChainError::Parse(format!("missing RPC result for {method}")))
    }
}

fn btc_number_to_sats(number: &serde_json::Number) -> Result<u64, ChainError> {
    // Parse decimal notation exactly; do not round BIP341 prevout amounts via f64.
    let text = number.to_string();
    if text.starts_with('-') { return Err(ChainError::Parse("negative BTC amount".into())); }
    let (mantissa, exponent) = match text.find(['e', 'E']) {
        Some(i) => (&text[..i], text[i + 1..].parse::<i32>()
            .map_err(|_| ChainError::Parse("invalid BTC exponent".into()))?),
        None => (text.as_str(), 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty() && fraction.is_empty()
        || !whole.bytes().chain(fraction.bytes()).all(|b| b.is_ascii_digit()) {
        return Err(ChainError::Parse("invalid BTC amount".into()));
    }
    let mut sats = format!("{whole}{fraction}").parse::<u128>()
        .map_err(|_| ChainError::Parse("BTC amount out of range".into()))?;
    let shift = 8_i32 - fraction.len() as i32 + exponent;
    if shift >= 0 {
        sats = sats.checked_mul(10_u128.checked_pow(shift as u32)
            .ok_or_else(|| ChainError::Parse("BTC amount out of range".into()))?)
            .ok_or_else(|| ChainError::Parse("BTC amount out of range".into()))?;
    } else {
        let divisor = 10_u128.checked_pow((-shift) as u32)
            .ok_or_else(|| ChainError::Parse("BTC amount has sub-satoshi precision".into()))?;
        if sats % divisor != 0 {
            return Err(ChainError::Parse("BTC amount has sub-satoshi precision".into()));
        }
        sats /= divisor;
    }
    u64::try_from(sats).map_err(|_| ChainError::Parse("BTC amount out of range".into()))
}

fn parse_prevouts(vins: &[Value]) -> Result<Vec<TxOut>, ChainError> {
    vins.iter().map(|vin| {
        let prev = &vin["prevout"];
        let amount = prev["value"].as_number()
            .ok_or_else(|| ChainError::Parse("missing prevout value; getblock verbosity 3 requires undo data".into()))?;
        let value = Amount::from_sat(btc_number_to_sats(amount)?);
        let script = prev["scriptPubKey"]["hex"].as_str()
            .ok_or_else(|| ChainError::Parse("missing prevout script".into()))?;
        let bytes = hex::decode(script).map_err(|e| ChainError::Parse(e.to_string()))?;
        Ok(TxOut { value, script_pubkey: bitcoin::ScriptBuf::from_bytes(bytes) })
    }).collect()
}

/// Scan locally indexed blocks using getblock verbosity 3. No txindex is needed.
/// Missing undo data is reported as a failure, never as a verified signature.
pub fn scan_core_range(rpc: &RpcClient, start: u32, end: u32) -> Result<ChainReport, ChainError> {
    if end < start || end - start >= 100 { return Err(ChainError::Range); }
    let mut out = ChainReport {
        schema_version: 2, provider: "bitcoin-core-rpc".into(), start_height: start, end_height: end,
        blocks_scanned: 0, transactions_scanned: 0, transactions_with_keypath_candidates: 0,
        keypath_candidates_total: 0, verified_keypath_signatures: 0, invalid_keypath_signatures: 0,
        multi_element_witness_inputs_skipped: 0, non_taproot_or_unclassified_inputs: 0,
        prevout_resolution_failures: 0, signer_groups_total: 0,
        signer_groups_with_repeated_public_commitments: 0,
        caveats: vec![
            "Only key-path signatures are verified; script-path inputs are skipped.",
            "Requires Bitcoin Core getblock verbosity 3 and available block undo data.",
            "Signature validity does not establish nonce bias or vendor attribution.",
            "Public r is not the secret nonce scalar; no secret-scalar recovery is performed.",
            "The node is trusted for block and prevout data; this is not independent consensus validation.",
        ],
    };
    let mut signers: HashMap<String, SignerStats> = HashMap::new();
    for height in start..=end {
        let hash = rpc.call("getblockhash", json!([height]))?;
        let block = rpc.call("getblock", json!([hash, 3]))?;
        let txs = block["tx"].as_array().ok_or_else(|| ChainError::Parse("missing block transactions".into()))?;
        out.blocks_scanned += 1;
        for item in txs {
            out.transactions_scanned += 1;
            let raw = item["hex"].as_str().ok_or_else(|| ChainError::Parse("missing transaction hex".into()))?;
            let tx = decode_tx(&hex::decode(raw).map_err(|e| ChainError::Parse(e.to_string()))?)?;
            if item["txid"].as_str() != Some(&tx.compute_txid().to_string()) {
                return Err(ChainError::Parse("RPC transaction ID mismatch".into()));
            }
            let mut candidates = Vec::new();
            for (index, input) in tx.input.iter().enumerate() {
                let mut stack: Vec<&[u8]> = input.witness.iter().collect();
                let annex = take_annex(&mut stack);
                if stack.len() == 1 && (stack[0].len() == 64 || stack[0].len() == 65) {
                    candidates.push((index, stack[0].to_vec(), annex));
                } else if stack.len() >= 2 {
                    out.multi_element_witness_inputs_skipped += 1;
                } else {
                    out.non_taproot_or_unclassified_inputs += 1;
                }
            }
            if candidates.is_empty() { continue; }
            out.transactions_with_keypath_candidates += 1;
            out.keypath_candidates_total += candidates.len();
            let vins = item["vin"].as_array().ok_or_else(|| ChainError::Parse("missing vin".into()))?;
            let prevouts = match parse_prevouts(vins) {
                Ok(p) if p.len() == tx.input.len() => p,
                _ => {
                    out.prevout_resolution_failures += candidates.len();
                    continue;
                }
            };
            for (index, bytes, annex) in candidates {
                if !prevouts[index].script_pubkey.is_p2tr() {
                    out.non_taproot_or_unclassified_inputs += 1;
                    continue;
                }
                if let Some((key, digest)) = verify_keypath_signature(&tx, index, &prevouts, &bytes, annex.as_deref()) {
                    out.verified_keypath_signatures += 1;
                    signers.entry(hex::encode(key.serialize())).or_default().commitments
                        .entry(hex::encode(&bytes[..32])).or_default().insert(hex::encode(digest));
                } else {
                    out.invalid_keypath_signatures += 1;
                }
            }
        }
    }
    out.signer_groups_total = signers.len();
    out.signer_groups_with_repeated_public_commitments = signers.values()
        .filter(|s| s.commitments.values().any(|messages| messages.len() > 1)).count();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_btc_amounts_exactly_including_exponents() {
        for (input, expected) in [("0.00000001", 1_u64), ("1.23456789", 123_456_789),
            ("1e-8", 1), ("1e-7", 10), ("2.5e-3", 250_000), ("0", 0)] {
            let number: serde_json::Number = input.parse().unwrap();
            assert_eq!(btc_number_to_sats(&number).unwrap(), expected, "{input}");
        }
        let sub_sat: serde_json::Number = "0.000000001".parse().unwrap();
        assert!(btc_number_to_sats(&sub_sat).is_err());
    }

    #[test]
    fn parses_prevout_script_and_exact_value() {
        let vins = vec![json!({"prevout":{"value":0.00000001,"scriptPubKey":{"hex":"51"}}})];
        let outputs = parse_prevouts(&vins).unwrap();
        assert_eq!(outputs[0].value.to_sat(), 1);
        assert_eq!(outputs[0].script_pubkey.as_bytes(), &[0x51]);
    }
    #[test]
    fn missing_undo_data_is_not_accepted() {
        assert!(parse_prevouts(&[json!({"txid":"x"})]).is_err());
    }
}
