use serde::Serialize;
use thiserror::Error;
use crate::bitcoin::scan_raw_transaction_hex;

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("HTTP error: {0}")] Http(#[from] reqwest::Error),
    #[error("API status: {0}")] Status(reqwest::StatusCode),
    #[error("JSON error: {0}")] Json(#[from] serde_json::Error),
    #[error("transaction parse error: {0}")] Parse(String),
    #[error("invalid range: maximum 100 inclusive blocks")] Range,
}
#[derive(Debug, Serialize)]
pub struct ChainReport {
    pub provider: String, pub start_height: u32, pub end_height: u32,
    pub blocks_scanned: u32, pub transactions_scanned: usize,
    pub transactions_with_taproot_candidates: usize, pub candidates_total: usize,
    pub candidates: Vec<crate::bitcoin::ExtractedTaprootSignature>,
    pub caveats: Vec<&'static str>,
}
#[derive(serde::Deserialize)]
struct Block { tx_count: usize }
#[derive(serde::Deserialize)]
struct Tx { txid: String }

fn json<T: for<'a> serde::Deserialize<'a>>(c: &reqwest::blocking::Client, u: &str) -> Result<T, ChainError> {
    let r = c.get(u).send()?;
    if !r.status().is_success() { return Err(ChainError::Status(r.status())); }
    Ok(r.json()?)
}

/// Fetch and scan an inclusive Bitcoin mainnet block range from Esplora.
/// The API supplies all transaction bytes; no user-provided signature file is needed.
pub fn scan_range(base: &str, start: u32, end: u32) -> Result<ChainReport, ChainError> {
    if end < start || end - start >= 100 { return Err(ChainError::Range); }
    let base = base.trim_end_matches('/');
    let c = reqwest::blocking::Client::builder()
        .user_agent("NonceWatch/0.1 defensive research")
        .timeout(std::time::Duration::from_secs(30)).build()?;
    let mut out = ChainReport {
        provider: base.into(), start_height: start, end_height: end, blocks_scanned: 0,
        transactions_scanned: 0, transactions_with_taproot_candidates: 0, candidates_total: 0,
        candidates: Vec::new(),
        caveats: vec![
            "Provider completeness and availability are external dependencies.",
            "Witness extraction is candidate discovery only; signatures are not verified.",
            "Prevout resolution and BIP341/BIP342 sighash reconstruction are not yet implemented.",
            "On-chain data alone cannot attribute a signature to Ledger or another vendor.",
            "BIP340 r is public nonce-point data, not the secret nonce scalar.",
        ],
    };
    for h in start..=end {
        let r = c.get(format!("{base}/block-height/{h}")).send()?;
        if !r.status().is_success() { return Err(ChainError::Status(r.status())); }
        let hash = r.text()?.trim().to_string();
        let block: Block = json(&c, &format!("{base}/block/{hash}"))?;
        out.blocks_scanned += 1;
        let mut offset = 0usize;
        while offset < block.tx_count {
            let page: Vec<Tx> = json(&c, &format!("{base}/block/{hash}/txs/{offset}"))?;
            if page.is_empty() { break; }
            for tx in &page {
                out.transactions_scanned += 1;
                let r = c.get(format!("{base}/tx/{}/raw", tx.txid)).send()?;
                if !r.status().is_success() { return Err(ChainError::Status(r.status())); }
                let raw = hex::encode(r.bytes()?);
                let scan = scan_raw_transaction_hex(&raw).map_err(|e| ChainError::Parse(e.to_string()))?;
                if !scan.taproot_signature_candidates.is_empty() {
                    out.transactions_with_taproot_candidates += 1;
                    out.candidates_total += scan.taproot_signature_candidates.len();
                    out.candidates.extend(scan.taproot_signature_candidates);
                }
            }
            offset += page.len();
        }
    }
    Ok(out)
}
