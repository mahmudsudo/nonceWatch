use anyhow::{Context,Result};
use clap::{Parser,Subcommand};
use noncewatch_core::{analyze,read_jsonl};
use std::path::PathBuf;
#[derive(Parser)]
#[command(name="noncewatch",version,about="Defensive public-signature nonce research scanner")]
struct Args{#[command(subcommand)] command:Command}
#[derive(Subcommand)]
enum Command{
 /// Scan normalized JSONL observations for exact nonce-commitment reuse candidates.
 Scan{#[arg(short,long)]input:PathBuf,#[arg(short,long)]output:PathBuf},
 /// Validate normalized observations without running detection.
 Validate{#[arg(short,long)]input:PathBuf},
}
fn main()->Result<()>{
 match Args::parse().command{
  Command::Scan{input,output}=>{
   let items=read_jsonl(&input).with_context(||format!("reading {}",input.display()))?;
   let summary=analyze(&items);noncewatch_core::report::write_json(&summary,&output)
    .with_context(||format!("writing {}",output.display()))?;
   println!("observations={} findings={} report={}",summary.observations_total,summary.findings_total,output.display());
  }
  Command::Validate{input}=>{
   let items=read_jsonl(&input).with_context(||format!("reading {}",input.display()))?;
   println!("valid observations={}",items.len());
  }
 } Ok(())
}
