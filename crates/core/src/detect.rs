use crate::{Observation,SignatureScheme};
use serde::Serialize;
use std::collections::HashMap;
#[derive(Debug,Clone,Serialize)] #[serde(rename_all="snake_case")]
pub enum FindingKind{RepeatedNonceCommitment}
#[derive(Debug,Clone,Serialize)]
pub struct Finding{
 pub kind:FindingKind,pub severity:&'static str,pub chain:String,pub scheme:SignatureScheme,
 pub public_key_fingerprint:String,pub nonce_commitment_fingerprint:String,
 pub observation_count:usize,pub distinct_message_count:usize,
 pub block_height_min:Option<u64>,pub block_height_max:Option<u64>,
 pub confidence:&'static str,pub caveat:&'static str,
}
#[derive(Debug,Clone,Serialize)]
pub struct ScanSummary{pub schema_version:u32,pub observations_total:usize,pub findings_total:usize,
 pub findings:Vec<Finding>,pub limitations:Vec<&'static str>}
fn fingerprint(s:&str)->String{
 use sha2::{Digest,Sha256}; Sha256::digest(s.as_bytes()).iter().take(12).map(|b|format!("{b:02x}")).collect()
}
/// Exact repeated public commitments for a given public key and scheme.
/// No private-key recovery or nonce-scalar inference is performed.
pub fn analyze(items:&[Observation])->ScanSummary{
 let mut groups:HashMap<(String,SignatureScheme,String,String),Vec<&Observation>>=HashMap::new();
 for o in items{groups.entry((o.chain.to_lowercase(),o.scheme.clone(),o.public_key.to_lowercase(),
  o.nonce_commitment.to_lowercase())).or_default().push(o);}
 let mut findings=Vec::new();
 for ((chain,scheme,key,nonce),group) in groups{
  let mut messages:Vec<&str>=group.iter().map(|o|o.message_digest.as_str()).collect();
  messages.sort_unstable();messages.dedup();
  if group.len()<2||messages.len()<2{continue}
  let heights:Vec<u64>=group.iter().filter_map(|o|o.block_height).collect();
  findings.push(Finding{kind:FindingKind::RepeatedNonceCommitment,severity:"high",chain,scheme,
   public_key_fingerprint:fingerprint(&key),nonce_commitment_fingerprint:fingerprint(&nonce),
   observation_count:group.len(),distinct_message_count:messages.len(),
   block_height_min:heights.iter().min().copied(),block_height_max:heights.iter().max().copied(),
   confidence:"candidate_unverified",
   caveat:"Independently verify signatures, message construction and scheme semantics; chain data alone cannot attribute a vendor."});
 }
 findings.sort_by(|a,b|a.public_key_fingerprint.cmp(&b.public_key_fingerprint));
 ScanSummary{schema_version:1,observations_total:items.len(),findings_total:findings.len(),findings,
 limitations:vec!["Input signatures are not cryptographically verified by this initial scanner.",
 "A repeated commitment is a candidate, not proof of exploitable key compromise.",
 "BIP340 r is the public x-coordinate of R, not secret nonce scalar k.",
 "No wallet, device, application or vendor attribution is inferred.",
 "No full-chain coverage claim: native chain extraction is not implemented."]}
}
#[cfg(test)] mod tests{
 use super::*;
 fn obs(m:&str)->Observation{Observation{chain:"bitcoin".into(),scheme:SignatureScheme::Bip340,
 public_key:"pub".into(),nonce_commitment:"r".into(),message_digest:m.into(),signature:"sig".into(),
 txid:None,block_height:None,source:None}}
 #[test]fn detects_distinct_messages(){let r=analyze(&[obs("m1"),obs("m2")]);assert_eq!(r.findings_total,1);}
 #[test]fn ignores_same_message_duplicates(){assert_eq!(analyze(&[obs("m"),obs("m")]).findings_total,0);}
}
