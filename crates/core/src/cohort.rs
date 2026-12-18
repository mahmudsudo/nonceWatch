use crate::{Observation, SignatureScheme};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

type BucketCounts = HashMap<(String, SignatureScheme), BTreeMap<&'static str, (usize, usize)>>;

/// A deliberately aggregate-only view of signer cohorts. Individual signer
/// identifiers are used only as in-memory grouping keys and are never serialized.
#[derive(Debug, Clone, Serialize)]
pub struct CohortBucket {
    pub signature_count_bucket: &'static str,
    pub signer_count: usize,
    pub observation_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CohortSummary {
    pub schema_version: u32,
    pub observations_total: usize,
    pub signer_groups_total: usize,
    pub groups_with_repeated_public_commitments: usize,
    pub cohorts: Vec<CohortAggregate>,
    pub limitations: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CohortAggregate {
    pub chain: String,
    pub scheme: SignatureScheme,
    pub signer_groups: usize,
    pub observations: usize,
    pub distinct_messages: usize,
    pub distinct_public_commitments: usize,
    pub signer_groups_with_reuse: usize,
    pub signature_volume: Vec<CohortBucket>,
}

#[derive(Default)]
struct GroupStats {
    observations: usize,
    messages: HashSet<String>,
    commitments: HashSet<String>,
    commitment_messages: HashMap<String, HashSet<String>>,
}

fn bucket(n: usize) -> &'static str {
    match n {
        0..=1 => "1",
        2..=4 => "2-4",
        5..=9 => "5-9",
        _ => "10+",
    }
}

/// Group internally by chain, scheme and public key; serialize only aggregates.
/// Repeated commitments are counted only when associated with distinct messages.
/// This is descriptive cohort analysis, not a test for secret nonce bias.
pub fn analyze_cohorts(items: &[Observation]) -> CohortSummary {
    let mut signers: HashMap<(String, SignatureScheme, String), GroupStats> = HashMap::new();
    for item in items {
        let key = (item.chain.to_lowercase(), item.scheme.clone(), item.public_key.to_lowercase());
        let group = signers.entry(key).or_default();
        let message = item.message_digest.to_lowercase();
        let commitment = item.nonce_commitment.to_lowercase();
        group.observations += 1;
        group.messages.insert(message.clone());
        group.commitments.insert(commitment.clone());
        group.commitment_messages.entry(commitment).or_default().insert(message);
    }

    let mut cohorts: BTreeMap<(String, SignatureScheme), CohortAggregate> = BTreeMap::new();
    let mut buckets: BucketCounts = HashMap::new();
    let mut repeated_total = 0usize;

    for ((chain, scheme, _signer), stats) in &signers {
        let cohort_key = (chain.clone(), scheme.clone());
        let aggregate = cohorts.entry(cohort_key.clone()).or_insert_with(|| CohortAggregate {
            chain: chain.clone(), scheme: scheme.clone(), signer_groups: 0, observations: 0,
            distinct_messages: 0, distinct_public_commitments: 0, signer_groups_with_reuse: 0,
            signature_volume: Vec::new(),
        });
        aggregate.signer_groups += 1;
        aggregate.observations += stats.observations;
        aggregate.distinct_messages += stats.messages.len();
        aggregate.distinct_public_commitments += stats.commitments.len();
        let has_reuse = stats.commitment_messages.values().any(|messages| messages.len() > 1);
        if has_reuse {
            aggregate.signer_groups_with_reuse += 1;
            repeated_total += 1;
        }
        let entry = buckets.entry(cohort_key).or_default().entry(bucket(stats.observations)).or_default();
        entry.0 += 1;
        entry.1 += stats.observations;
    }

    for (key, aggregate) in cohorts.iter_mut() {
        if let Some(counts) = buckets.get(key) {
            for label in ["1", "2-4", "5-9", "10+"] {
                if let Some((signers, observations)) = counts.get(label) {
                    aggregate.signature_volume.push(CohortBucket {
                        signature_count_bucket: label, signer_count: *signers, observation_count: *observations,
                    });
                }
            }
        }
    }

    CohortSummary {
        schema_version: 1,
        observations_total: items.len(),
        signer_groups_total: signers.len(),
        groups_with_repeated_public_commitments: repeated_total,
        cohorts: cohorts.into_values().collect(),
        limitations: vec![
            "Signer grouping is internal; no signer identifiers or fingerprints are emitted.",
            "A repeated public commitment is not evidence that secret nonce bits are biased.",
            "For BIP340, r is the public x-coordinate of R, not secret nonce scalar k.",
            "Input signatures and message digests must be independently verified before inference.",
            "Chain observations alone do not establish device, wallet, application or vendor attribution.",
            "These descriptive counts do not recover keys or establish exploitability.",
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn obs(key: &str, msg: &str, commitment: &str) -> Observation {
        Observation {
            chain: "bitcoin".into(), scheme: SignatureScheme::Bip340,
            public_key: key.into(), nonce_commitment: commitment.into(),
            message_digest: msg.into(), signature: "sig".into(),
            txid: None, block_height: None, source: None,
        }
    }

    #[test]
    fn groups_signers_and_emits_only_aggregate_counts() {
        let input = vec![
            obs("sensitive-public-key-A", "m1", "r1"),
            obs("sensitive-public-key-A", "m2", "r1"),
            obs("sensitive-public-key-B", "m3", "r2"),
        ];
        let report = analyze_cohorts(&input);
        assert_eq!(report.signer_groups_total, 2);
        assert_eq!(report.groups_with_repeated_public_commitments, 1);
        assert_eq!(report.cohorts[0].signer_groups, 2);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("sensitive-public-key"));
        assert!(!json.contains("r1"));
    }

    #[test]
    fn signature_volume_buckets_are_aggregated() {
        let mut input = Vec::new();
        for i in 0..5 { input.push(obs("one", &format!("m{i}"), &format!("r{i}"))); }
        input.push(obs("two", "x", "rx"));
        let report = analyze_cohorts(&input);
        let bins = &report.cohorts[0].signature_volume;
        assert!(bins.iter().any(|b| b.signature_count_bucket == "5-9" && b.signer_count == 1));
        assert!(bins.iter().any(|b| b.signature_count_bucket == "1" && b.signer_count == 1));
    }
}
