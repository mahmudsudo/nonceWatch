use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use noncewatch_core::{analyze, analyze_cohorts, read_jsonl};
use std::{fs, path::PathBuf};

#[derive(Parser)]
#[command(name="noncewatch",version,about="Defensive public-signature nonce research scanner")]
struct Args { #[command(subcommand)] command: Command }

#[derive(Subcommand)]
enum Command {
    /// Scan normalized JSONL observations for repeated nonce-commitment candidates.
    Scan { #[arg(short,long)] input: PathBuf, #[arg(short,long)] output: PathBuf },
    /// Produce signer-grouped cohort statistics without emitting signer identifiers.
    Cohort { #[arg(short,long)] input: PathBuf, #[arg(short,long)] output: PathBuf },
    /// Fetch Bitcoin transactions directly from a public Esplora API and extract Taproot candidates.
    BitcoinRange {
        #[arg(long)] start_height: u32,
        #[arg(long)] end_height: u32,
        #[arg(short,long)] output: PathBuf,
        #[arg(long, default_value="https://blockstream.info/api")] api_base: String,
    },
    /// Scan a local Bitcoin Core node using RPC and block undo data.
    BitcoinCoreRange {
        #[arg(long)] start_height: u32,
        #[arg(long)] end_height: u32,
        #[arg(short,long)] output: PathBuf,
        #[arg(long, default_value="http://127.0.0.1:8332")] rpc_url: String,
        #[arg(long)] cookie: Option<PathBuf>,
    },
    /// Validate normalized observations without running detection.
    Validate { #[arg(short,long)] input: PathBuf },
    /// Extract Taproot-sized signature candidates from one raw Bitcoin transaction hex file.
    BitcoinTx { #[arg(short,long)] input: PathBuf, #[arg(short,long)] output: PathBuf },
}

fn main() -> Result<()> {
    match Args::parse().command {
        Command::Scan { input, output } => {
            let items=read_jsonl(&input).with_context(||format!("reading {}",input.display()))?;
            let summary=analyze(&items);
            noncewatch_core::report::write_json(&summary,&output)
                .with_context(||format!("writing {}",output.display()))?;
            println!("observations={} findings={} report={}",summary.observations_total,summary.findings_total,output.display());
        }
        Command::Cohort { input, output } => {
            let items=read_jsonl(&input).with_context(||format!("reading {}",input.display()))?;
            let summary=analyze_cohorts(&items);
            noncewatch_core::report::write_json(&summary,&output)
                .with_context(||format!("writing {}",output.display()))?;
            println!("observations={} signer_groups={} repeated_commitment_groups={} report={}",
                summary.observations_total,summary.signer_groups_total,
                summary.groups_with_repeated_public_commitments,output.display());
        }
        Command::BitcoinRange { start_height, end_height, output, api_base } => {
            let report=noncewatch_core::scan_range(&api_base,start_height,end_height)?;
            noncewatch_core::report::write_json(&report,&output)
                .with_context(||format!("writing {}",output.display()))?;
            println!("blocks={} transactions={} keypath_candidates={} verified={} invalid={} multi_witness_skipped={} prevout_failures={} signer_groups={} repeated_commitment_groups={} report={}",
                report.blocks_scanned, report.transactions_scanned,
                report.keypath_candidates_total, report.verified_keypath_signatures,
                report.invalid_keypath_signatures, report.multi_element_witness_inputs_skipped,
                report.prevout_resolution_failures, report.signer_groups_total,
                report.signer_groups_with_repeated_public_commitments, output.display());
        }
        Command::BitcoinCoreRange { start_height, end_height, output, rpc_url, cookie } => {
            let rpc = noncewatch_core::chain::core_rpc::RpcClient::new(&rpc_url, cookie.as_deref())?;
            let report = noncewatch_core::chain::core_rpc::scan_core_range(&rpc, start_height, end_height)?;
            noncewatch_core::report::write_json(&report, &output)
                .with_context(|| format!("writing {}", output.display()))?;
            println!("blocks={} transactions={} verified={} invalid={} prevout_failures={} signer_groups={} report={}",
                report.blocks_scanned, report.transactions_scanned, report.verified_keypath_signatures,
                report.invalid_keypath_signatures, report.prevout_resolution_failures,
                report.signer_groups_total, output.display());
        }
        Command::Validate { input } => {
            let items=read_jsonl(&input).with_context(||format!("reading {}",input.display()))?;
            println!("valid observations={}",items.len());
        }
        Command::BitcoinTx { input, output } => {
            let raw=fs::read_to_string(&input).with_context(||format!("reading {}",input.display()))?;
            let result=noncewatch_core::bitcoin::scan_raw_transaction_hex(&raw)?;
            fs::write(&output,serde_json::to_vec_pretty(&result)?)
                .with_context(||format!("writing {}",output.display()))?;
            println!("txid={} inputs={} outputs={} signature_candidates={} report={}",
                result.txid,result.input_count,result.output_count,
                result.taproot_signature_candidates.len(),output.display());
        }
    }
    Ok(())
}
