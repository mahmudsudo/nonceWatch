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
    /// Resolve a UTC YYYY-MM-DDTHH:MM:SSZ window to approximate Bitcoin heights using block MTP.
    BitcoinPlanWindow {
        #[arg(long)] start_utc: String,
        #[arg(long)] end_utc: String,
        #[arg(short, long)] output: Option<PathBuf>,
        #[arg(long, default_value="https://blockstream.info/api")] api_base: String,
    },
    /// Resolve UTC dates and immediately run a resumable historical scan.
    BitcoinScanWindow {
        #[arg(long)] start_utc: String,
        #[arg(long)] end_utc: String,
        #[arg(long, default_value_t=25)] batch_size: u32,
        #[arg(long)] checkpoint: PathBuf,
        #[arg(long)] output_dir: PathBuf,
        #[arg(long, default_value="https://blockstream.info/api")] api_base: String,
    },
    /// Resume a public Esplora historical scan in checkpointed batches (max 100 blocks each).
    BitcoinResume {
        #[arg(long)] start_height: u32,
        #[arg(long)] end_height: u32,
        #[arg(long, default_value_t=100)] batch_size: u32,
        #[arg(long)] checkpoint: PathBuf,
        #[arg(long)] output_dir: PathBuf,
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
        Command::BitcoinPlanWindow { start_utc, end_utc, output, api_base } => {
            let start = parse_utc_timestamp(&start_utc)?;
            let end = parse_utc_timestamp(&end_utc)?;
            let plan = noncewatch_core::chain::resolve_date_window(&api_base, start, end)?;
            let bytes = serde_json::to_vec_pretty(&plan)?;
            if let Some(path) = output {
                fs::write(&path, &bytes).with_context(|| format!("writing {}", path.display()))?;
                println!("heights={}..={} MTP={}..={} plan={}",
                    plan.start_height, plan.end_height, plan.start_block_mediantime,
                    plan.end_block_mediantime, path.display());
            } else {
                println!("{}", String::from_utf8(bytes)?);
            }
        }
        Command::BitcoinScanWindow { start_utc, end_utc, batch_size, checkpoint, output_dir, api_base } => {
            let start = parse_utc_timestamp(&start_utc)?;
            let end = parse_utc_timestamp(&end_utc)?;
            let plan = noncewatch_core::chain::resolve_date_window(&api_base, start, end)?;
            fs::create_dir_all(&output_dir)?;
            let plan_path = output_dir.join("window-plan.json");
            let temp_plan = plan_path.with_extension("json.tmp");
            fs::write(&temp_plan, serde_json::to_vec_pretty(&plan)?)?;
            fs::rename(&temp_plan, &plan_path)?;
            println!("resolved UTC window to heights {}..={} (MTP {}..={}); plan={}",
                plan.start_height, plan.end_height, plan.start_block_mediantime,
                plan.end_block_mediantime, plan_path.display());
            if plan.end_clamped_to_tip {
                eprintln!("warning: requested end is beyond the current chain tip; scan ends at the observed tip");
            }
            run_resumable_scan(plan.start_height, plan.end_height, batch_size,
                &checkpoint, &output_dir, &api_base)?;
        }
        Command::BitcoinResume { start_height, end_height, batch_size, checkpoint, output_dir, api_base } => {
            run_resumable_scan(start_height, end_height, batch_size, &checkpoint, &output_dir, &api_base)?;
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

fn run_resumable_scan(
    start_height: u32,
    end_height: u32,
    batch_size: u32,
    checkpoint_path: &std::path::Path,
    output_dir: &std::path::Path,
    api_base: &str,
) -> Result<()> {
    anyhow::ensure!(end_height >= start_height, "end height must be >= start height");
    anyhow::ensure!((1..=100).contains(&batch_size), "batch size must be between 1 and 100");
    fs::create_dir_all(output_dir)?;
    if let Some(parent) = checkpoint_path.parent() {
        if !parent.as_os_str().is_empty() { fs::create_dir_all(parent)?; }
    }

    let output_dir_id = output_dir.to_string_lossy().to_string();
    let mut checkpoint = if checkpoint_path.exists() {
        let mut value: serde_json::Value = serde_json::from_slice(&fs::read(checkpoint_path)?)?;
        let checkpoint_schema = value["schema_version"].as_u64()
            .context("checkpoint is missing a schema_version")?;
        anyhow::ensure!((1..=2).contains(&checkpoint_schema), "unsupported checkpoint schema");
        anyhow::ensure!(value["provider"] == api_base, "checkpoint provider differs; use the original provider or a new checkpoint");
        anyhow::ensure!(value["start_height"] == start_height, "checkpoint start height differs");
        anyhow::ensure!(value["end_height"] == end_height, "checkpoint end height differs");
        anyhow::ensure!(value["batch_size"] == batch_size, "checkpoint batch size differs");
        if checkpoint_schema == 2 {
            anyhow::ensure!(value["output_dir"] == output_dir_id,
                "checkpoint output directory differs; use the original output directory or a new checkpoint");
        } else {
            let batches = value["batches"].as_array_mut()
                .context("checkpoint batches must be an array")?;
            for batch in batches {
                let file_name = batch["report_file"].as_str()
                    .context("legacy checkpoint batch is missing report_file")?;
                let report_path = output_dir.join(file_name);
                anyhow::ensure!(report_path.is_file(),
                    "legacy checkpoint report {} is missing; restore the original output directory or start a new checkpoint",
                    report_path.display());
                let report: serde_json::Value = serde_json::from_slice(&fs::read(report_path)?)?;
                batch["invalid_signatures"] = report["invalid_keypath_signatures"].clone();
                batch["multi_element_witness_inputs_skipped"] = report["multi_element_witness_inputs_skipped"].clone();
                batch["non_taproot_or_unclassified_inputs"] = report["non_taproot_or_unclassified_inputs"].clone();
            }
            value["schema_version"] = serde_json::json!(2);
            value["output_dir"] = serde_json::json!(output_dir_id);
        }
        value
    } else {
        serde_json::json!({
            "schema_version": 2,
            "provider": api_base,
            "start_height": start_height,
            "end_height": end_height,
            "batch_size": batch_size,
            "output_dir": output_dir_id,
            "next_height": start_height,
            "complete": false,
            "batches": []
        })
    };

    let mut next = checkpoint["next_height"].as_u64()
        .context("checkpoint is missing a valid next_height")?;
    anyhow::ensure!(next >= u64::from(start_height) && next <= u64::from(end_height) + 1,
        "checkpoint next_height is outside the requested range");

    while next <= u64::from(end_height) {
        let batch_start = u32::try_from(next)?;
        let batch_end = u32::try_from((next + u64::from(batch_size) - 1).min(u64::from(end_height)))?;
        println!("scanning heights {}..={}", batch_start, batch_end);
        let report = noncewatch_core::scan_range(api_base, batch_start, batch_end)?;
        let file_name = format!("batch-{}-{}.json", batch_start, batch_end);
        let report_path = output_dir.join(&file_name);
        let report_bytes = serde_json::to_vec_pretty(&report)?;
        let temp_report = report_path.with_extension("json.tmp");
        fs::write(&temp_report, report_bytes)?;
        fs::rename(&temp_report, &report_path)?;

        checkpoint["batches"].as_array_mut()
            .context("checkpoint batches must be an array")?
            .push(serde_json::json!({
                "start_height": batch_start,
                "end_height": batch_end,
                "report_file": file_name,
                "blocks_scanned": report.blocks_scanned,
                "transactions_scanned": report.transactions_scanned,
                "keypath_candidates": report.keypath_candidates_total,
                "verified_signatures": report.verified_keypath_signatures,
                "invalid_signatures": report.invalid_keypath_signatures,
                "multi_element_witness_inputs_skipped": report.multi_element_witness_inputs_skipped,
                "non_taproot_or_unclassified_inputs": report.non_taproot_or_unclassified_inputs,
                "prevout_failures": report.prevout_resolution_failures
            }));
        next = u64::from(batch_end) + 1;
        checkpoint["next_height"] = serde_json::json!(next);
        checkpoint["complete"] = serde_json::json!(next > u64::from(end_height));
        let bytes = serde_json::to_vec_pretty(&checkpoint)?;
        let temp_checkpoint = checkpoint_path.with_extension("json.tmp");
        fs::write(&temp_checkpoint, bytes)?;
        fs::rename(&temp_checkpoint, checkpoint_path)?;
    }

    let batches = checkpoint["batches"].as_array()
        .context("checkpoint batches must be an array")?;
    let sum = |field: &str| -> u64 {
        batches.iter().filter_map(|batch| batch[field].as_u64())
            .fold(0u64, u64::saturating_add)
    };
    let totals = serde_json::json!({
        "blocks_scanned": sum("blocks_scanned"),
        "transactions_scanned": sum("transactions_scanned"),
        "keypath_candidates": sum("keypath_candidates"),
        "verified_signatures": sum("verified_signatures"),
        "invalid_signatures": sum("invalid_signatures"),
        "multi_element_witness_inputs_skipped": sum("multi_element_witness_inputs_skipped"),
        "non_taproot_or_unclassified_inputs": sum("non_taproot_or_unclassified_inputs"),
        "prevout_failures": sum("prevout_failures")
    });
    let manifest = serde_json::json!({
        "schema_version": 2,
        "provider": api_base,
        "start_height": start_height,
        "end_height": end_height,
        "batch_size": batch_size,
        "complete": true,
        "totals": totals,
        "batches": checkpoint["batches"],
        "interpretation": "Totals sum transaction and verification counters across completed batches. Signer-group and repeated-commitment counts remain batch-local and are not summed as globally unique signers."
    });
    fs::write(output_dir.join("manifest.json"), serde_json::to_vec_pretty(&manifest)?)?;
    println!("scan complete; batches={} manifest={}",
        checkpoint["batches"].as_array().map_or(0, Vec::len),
        output_dir.join("manifest.json").display());
    Ok(())
}


/// Parse an explicit UTC timestamp in YYYY-MM-DDTHH:MM:SSZ form.
fn parse_utc_timestamp(value: &str) -> Result<u64> {
    anyhow::ensure!(value.len() == 20, "timestamp must use YYYY-MM-DDTHH:MM:SSZ");
    let bytes = value.as_bytes();
    anyhow::ensure!(bytes[4] == b'-' && bytes[7] == b'-' && bytes[10] == b'T'
        && bytes[13] == b':' && bytes[16] == b':' && bytes[19] == b'Z',
        "timestamp must use YYYY-MM-DDTHH:MM:SSZ");
    let number = |range: std::ops::Range<usize>| -> Result<i64> {
        let part = std::str::from_utf8(&bytes[range])?;
        anyhow::ensure!(part.bytes().all(|b| b.is_ascii_digit()), "timestamp contains a non-numeric field");
        Ok(part.parse()?)
    };
    let year = number(0..4)?;
    let month = number(5..7)?;
    let day = number(8..10)?;
    let hour = number(11..13)?;
    let minute = number(14..16)?;
    let second = number(17..19)?;
    anyhow::ensure!((1..=12).contains(&month), "month must be 01..12");
    anyhow::ensure!((0..=23).contains(&hour), "hour must be 00..23");
    anyhow::ensure!((0..=59).contains(&minute), "minute must be 00..59");
    anyhow::ensure!((0..=59).contains(&second), "second must be 00..59");
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    anyhow::ensure!((1..=month_days[(month - 1) as usize]).contains(&day), "day is invalid for the selected month");
    let adjusted_year = year - if month <= 2 { 1 } else { 0 };
    let era = if adjusted_year >= 0 { adjusted_year } else { adjusted_year - 399 } / 400;
    let year_of_era = adjusted_year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days_since_epoch = era * 146_097 + day_of_era - 719_468;
    let unix = days_since_epoch * 86_400 + hour * 3_600 + minute * 60 + second;
    anyhow::ensure!(unix >= 0, "timestamp must be on or after the Unix epoch");
    Ok(unix as u64)
}

#[cfg(test)]
mod utc_timestamp_tests {
    use super::parse_utc_timestamp;
    #[test]
    fn parses_utc_timestamp() {
        assert_eq!(parse_utc_timestamp("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(parse_utc_timestamp("2026-11-12T00:00:00Z").unwrap(), 1_794_441_600);
    }
    #[test]
    fn rejects_invalid_utc_dates_and_offsets() {
        assert!(parse_utc_timestamp("2026-02-30T00:00:00Z").is_err());
        assert!(parse_utc_timestamp("2026-11-12T00:00:00+01:00").is_err());
    }
}
