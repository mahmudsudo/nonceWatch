//! Core types and defensive analysis for NonceWatch.
pub mod detect;
pub mod cohort;
pub mod ingest;
pub mod model;
pub mod report;
pub mod chain;
pub use chain::{scan_range, ChainError, ChainReport};
pub use cohort::{analyze_cohorts, CohortAggregate, CohortBucket, CohortSummary};
pub use detect::{analyze, Finding, FindingKind, ScanSummary};
pub use ingest::{read_jsonl, IngestError};
pub use model::{Observation, SignatureScheme};
pub mod bitcoin;
