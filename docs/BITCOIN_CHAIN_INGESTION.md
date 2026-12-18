# Bitcoin blockchain ingestion

NonceWatch can fetch Bitcoin mainnet data directly from a public Esplora-compatible API. It does not require the researcher to supply a transaction list or signature file.

```bash
cargo run -p noncewatch-cli -- bitcoin-range \
  --start-height 900000 \
  --end-height 900001 \
  --output chain-candidates.json
```

The default provider is Blockstream's public Esplora API. An alternative compatible endpoint can be supplied with `--api-base`. Each run is capped at 100 inclusive blocks to limit accidental provider load; scan larger historical windows in explicit bounded batches. Provider rate limits and availability apply.

The scanner resolves block hashes, paginates block transaction IDs, downloads each raw transaction, and extracts 64/65-byte witness elements as Taproot signature-shaped candidates. The report records block-range and transaction totals plus candidate transaction provenance. No manually prepared signature input is needed for this path.

## Current correctness boundary

This is blockchain ingestion plus candidate extraction, **not yet verified signature analysis**. It does not yet fetch and associate every input's prevout amount and scriptPubKey, handle annex and script-path semantics, reconstruct BIP341/BIP342 sighashes, or verify BIP340 signatures. Candidate counts must not be used as evidence of secret nonce bias.

The next correctness stage is to fetch each input's referenced previous transaction/output, preserve complete spend context, reconstruct the exact signature message, and verify signatures against the correct x-only signing key. Statistical tests should only consume verified observations. Blockchain data alone cannot identify Ledger hardware, firmware, or app version.
