use crate::Observation;
use std::{fs::File,io::{BufRead,BufReader},path::Path};
use thiserror::Error;

#[derive(Debug,Error)]
pub enum IngestError {
    #[error("could not open input: {0}")] Io(#[from] std::io::Error),
    #[error("invalid JSON on line {line}: {source}")] Json { line:usize, source:serde_json::Error },
    #[error("invalid observation on line {line}: {reason}")] Invalid { line:usize, reason:String },
}
pub fn read_jsonl(path:impl AsRef<Path>)->Result<Vec<Observation>,IngestError>{
    let reader=BufReader::new(File::open(path)?);
    let mut out=Vec::new();
    for (idx,line) in reader.lines().enumerate(){
        let n=idx+1; let line=line?;
        if line.trim().is_empty(){continue}
        if line.len()>16*1024{return Err(IngestError::Invalid{line:n,reason:"line exceeds 16 KiB".into()})}
        let item:Observation=serde_json::from_str(&line).map_err(|source|IngestError::Json{line:n,source})?;
        item.validate().map_err(|reason|IngestError::Invalid{line:n,reason})?;
        out.push(item);
    } Ok(out)
}
#[cfg(test)] mod tests{
 use super::*;
 #[test] fn rejects_empty_required_fields(){
  let j=r#"{"chain":"","scheme":"bip340","public_key":"p","nonce_commitment":"r","message_digest":"m","signature":"s"}"#;
  let x:Observation=serde_json::from_str(j).unwrap(); assert!(x.validate().is_err());
 }
}
