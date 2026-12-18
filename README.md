# NonceWatch

NonceWatch is a Rust-first, defensive research scanner for studying nonce behavior in publicly observable digital signatures. It ingests normalized signature observations, validates their structure, identifies exact public nonce-commitment reuse candidates, and emits deterministic, privacy-conscious JSON reports.

> **Scope:** detection and reproducible research only. NonceWatch does not recover private keys, construct transactions, or publish exploitable wallet target lists. A statistical anomaly is not proof of a vendor defect or device attribution.

## Current implementation

- Cargo workspace with a reusable core library and CLI.
- Bounded JSONL ingestion and required-field validation.
- Exact repeated nonce-commitment candidate detection, scoped by chain, signature scheme, and public key.
- Fingerprinted public-key and nonce-commitment identifiers in reports.
- Synthetic fixture, unit tests, and GitHub Actions CI.

This is an initial foundation, not yet a full-chain scanner. It does **not** currently extract Bitcoin transactions, reconstruct BIP341 sighashes, cryptographically verify signatures, or claim historical chain coverage.

## Quick start

Requires stable Rust (edition 2021).

```bash
cargo test --workspace
cargo run -p noncewatch-cli -- --help
cargo run -p noncewatch-cli -- validate --input examples/sample-signatures.jsonl
cargo run -p noncewatch-cli -- scan --input examples/sample-signatures.jsonl --output report.json
```

Input schema: [docs/INPUT_FORMAT.md](docs/INPUT_FORMAT.md).

## Scientific guardrails

- BIP340's signature field `r` is the x-coordinate of the public nonce point `R`; it is **not** the secret nonce scalar `k`.
- Do not infer nonce-scalar bit bias from the bits of `r`.
- A repeated commitment is a candidate until signatures, message digests, and scheme-specific semantics are independently verified.
- Chain data alone generally cannot identify the wallet, device, application, firmware, or vendor that produced a signature.
- Reports use fingerprints rather than raw public-key/address target lists.

## Roadmap

1. **Bitcoin correctness:** transaction/witness parser, key-path versus script-path handling, annex and sighash handling, BIP340 verification, BIP341/BIP342 message reconstruction, and known-answer fixtures.
2. **Scale:** resumable block-range ingestion, checkpoints, bounded concurrency, retry/backoff, provenance, and deterministic deduplication.
3. **Research:** statistical tests with explicit null hypotheses, multiple-testing correction, confidence intervals, synthetic controls, and independent replication.
4. **More ecosystems:** adapter interfaces for ECDSA, Ed25519, and other chains after scheme-specific validation is implemented.
5. **Delivery:** reproducible datasets/manifests, privacy-preserving reports, dashboard, and deployment.

## Security and responsible disclosure

Do not submit seed phrases, private keys, secret nonce scalars, or lists of exploitable wallets. Report security issues privately to the repository owner. Findings should be responsibly disclosed and independently verified before public attribution.

## License

MIT. See [LICENSE](LICENSE).
