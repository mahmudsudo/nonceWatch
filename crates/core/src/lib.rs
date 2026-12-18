//! Core types and defensive analysis for NonceWatch.
pub mod detect;
pub mod ingest;
pub mod model;
pub mod report;
pub use detect::{analyze, Finding, FindingKind, ScanSummary};
pub use ingest::{read_jsonl, IngestError};
pub use model::{Observation, SignatureScheme};
pub mod bitcoin;
