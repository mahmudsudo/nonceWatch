# NonceWatch

NonceWatch is a Rust-first, defensive research scanner for studying nonce behavior in publicly observable digital signatures. It ingests normalized signature observations, validates their structure, identifies exact public nonce-commitment reuse candidates, and emits reproducible JSON reports.

> **Scope:** detection and statistical validation only. NonceWatch does not recover private keys, construct transactions, or publish exploitable wallet target lists. A statistical anomaly is not proof of a vendor defect or device attribution.

## Current implementation

- Cargo workspace with a reusable core library and CLI.
- Bounded JSONL ingestion and required-field validation.
- Exact repeated nonce-commitment candidate detection, scoped by chain, signature scheme, and public key.
- Aggregate-only signer cohort analysis with signature-volume buckets; signer identifiers are used only in memory and are not serialized by the cohort command.
- Synthetic fixture, unit tests, and GitHub Actions CI.
- Public Esplora raw-block ingestion with local witness filtering, selective prevout resolution, BIP341 key-path sighash reconstruction (including annex and supported sighash types), BIP340 Schnorr verification, and aggregate-only repeated-public-commitment statistics. Long historical ranges can be scanned in resumable, checkpointed batches.

The blockchain ingestion path fetches binary raw blocks from a public Esplora endpoint, decodes transactions locally, and requests prevout transactions only for key-path-shaped candidates and verifies Taproot **key-path** BIP340 signatures after resolving all prevouts and reconstructing the BIP341 message. Script-path spends are explicitly counted as skipped because correct validation requires tapscript execution and executed code-separator context. The scanner emits aggregate signer/reuse counts only. It does not establish nonce-scalar bias or vendor attribution, and it does not claim complete Bitcoin Script consensus validation or complete historical chain coverage. See [docs/BITCOIN_CHAIN_INGESTION.md](docs/BITCOIN_CHAIN_INGESTION.md) and [docs/BITCOIN_EXTRACTION.md](docs/BITCOIN_EXTRACTION.md).

## Quick start

Requires stable Rust (edition 2021).

```bash
cargo test --workspace
cargo run -p noncewatch-cli -- --help
cargo run -p noncewatch-cli -- validate --input examples/sample-signatures.jsonl
cargo run -p noncewatch-cli -- scan --input examples/sample-signatures.jsonl --output report.json
cargo run -p noncewatch-cli -- cohort --input examples/sample-signatures.jsonl --output cohort-report.json
# Fetch Bitcoin mainnet through the public API (rate limited)
cargo run -p noncewatch-cli -- bitcoin-range --start-height 900000 --end-height 900001 --output chain-candidates.json
cargo run -p noncewatch-cli -- bitcoin-tx --input transaction.hex --output extracted.json
```

### Bitcoin Core RPC (recommended for full-block scans)

Start a synced Bitcoin Core node with RPC enabled and available block undo data. On Linux, using the default data directory:

```bash
bitcoind -server=1 -daemon
bitcoin-cli getblockchaininfo
cargo run -p noncewatch-cli -- bitcoin-core-range \
  --start-height 900000 --end-height 900001 \
  --cookie "$HOME/.bitcoin/.cookie" --output core-report.json
```

For a custom RPC endpoint use `--rpc-url http://127.0.0.1:8332`. Instead of a cookie, set `BITCOIN_RPC_USER` and `BITCOIN_RPC_PASSWORD` in the environment. Keep RPC bound to localhost; do not expose it to the internet.

The node must have the requested blocks and undo data available. Pruned nodes may not retain them. Initial synchronization and historical block storage can require substantial disk space and time. See [Core RPC setup](docs/BITCOIN_CORE_RPC.md).

Input schema: [docs/INPUT_FORMAT.md](docs/INPUT_FORMAT.md).

## Targeted Ledger investigation

NonceWatch includes a machine-readable scope registry at [`data/affected-ledger-scope.json`](data/affected-ledger-scope.json). It records the Ledger-disclosed affected Schnorr applications, known Bitcoin Taproot version boundary, mitigation dates, and attribution limitations. For Bitcoin, Taproot transactions before app 2.6.0 (released 12 November 2026) are a **historical scope prefilter only** for most devices. Ledger Nano S had a separate mitigation version, 2.2.10, released 11 December 2026; its possible pre-mitigation window is longer. Chain data cannot distinguish device cohorts or identify app versions, so these windows are not vendor attribution. The reported `000001` suffix belongs to the secret nonce scalar and is not a filter on the public BIP340 `r` field. The chain scanner does not claim to test that secret-scalar property.

## Date-window planning

Use `bitcoin-plan-window` to convert an explicit UTC interval into approximate block heights using Esplora's monotonic `mediantime` field. It avoids binary-searching non-monotonic individual block timestamps. The plan JSON records the requested time bounds, resolved heights, MTP values, provider, and tip height. This is a reproducible consensus-time proxy, not proof of the exact wall-clock inclusion time or Ledger app version. The example cutoff on 11 November 2026 is for most devices; Nano S had a separate app mitigation on 11 December 2026, so its broader pre-mitigation window should be scanned separately through 10 December. See [date-window planning](docs/BITCOIN_CHAIN_INGESTION.md#resolve-calendar-dates-to-block-heights).

## Run the historical pilot

A manually triggered GitHub Actions workflow resolves both historical date windows and samples the final five blocks before each mitigation cutoff. It stores aggregate-only reports and checkpoints for retries. This is a bounded pipeline pilot, not a full historical census. Follow [the historical pilot guide](docs/HISTORICAL_PILOT.md) to launch it and retrieve its artifacts. Choose the start date from documented affected-app history; the sample date is not a claim about the vulnerability's first affected block.

## Cohort analysis and scientific interpretation

The `cohort` command groups observations internally by chain, scheme, and public key, then emits only chain/scheme aggregates: signer-group counts, observation counts, distinct-message and public-commitment totals, repeated-commitment group counts, and signature-volume buckets (1, 2–4, 5–9, 10+). No public key, address, signer fingerprint, or per-signer row is included in that report.

These are descriptive statistics, not proof of nonce-scalar bias. For BIP340, `r` is the x-coordinate of the public nonce point `R`, not the secret nonce scalar `k`; its low bits cannot be used as a direct test for the reported six-bit secret-scalar pattern. A repeated public commitment across distinct messages is a separate anomaly that must be independently verified. Statistical claims require verified signatures and correctly reconstructed message digests, a pre-registered null hypothesis, appropriate controls, confidence intervals, and correction for multiple testing. Chain data alone cannot attribute a signature to Ledger hardware, firmware, or an app version.

## Roadmap

1. **Bitcoin correctness:** tapscript execution for script-path signature verification, full consensus-validation integration, BIP341/BIP342 known-answer fixtures, and cross-checks against Bitcoin Core. The current implementation verifies key-path signatures only.
2. **Scale:** resumable batches, checkpoints, retry/backoff, and provider/range provenance are implemented. Remaining work is bounded concurrency, multi-provider resilience, and deterministic cross-batch aggregation without double-counting signer groups.
3. **Research:** controlled synthetic experiments, pre-registered statistical tests, multiple-testing correction, confidence intervals, and independent replication. Public BIP340 signatures do not expose the secret nonce scalar, so these tests must not pretend that public `r` bits measure the Ledger bias.
4. **More ecosystems:** adapter interfaces for ECDSA, Ed25519, and other chains after scheme-specific validation is implemented.
5. **Delivery:** reproducible datasets/manifests, privacy-preserving reports, dashboard, and deployment.

## Security and responsible disclosure

Do not submit seed phrases, private keys, secret nonce scalars, or lists of exploitable wallets. Report security issues privately to the repository owner. Findings should be responsibly disclosed and independently verified before public attribution.

## License

MIT. See [LICENSE](LICENSE).
