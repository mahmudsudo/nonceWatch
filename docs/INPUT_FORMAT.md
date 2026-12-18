# Normalized input format

UTF-8 JSON Lines, one object per line:

```json
{"chain":"bitcoin","scheme":"bip340","public_key":"x-only-pubkey-hex","nonce_commitment":"r-coordinate-hex","message_digest":"verified-message-digest-hex","signature":"signature-hex","txid":"optional","block_height":800000,"source":"dataset-or-provider"}
```

Required fields: chain, scheme, public_key, nonce_commitment, message_digest, signature. Scheme labels: bip340, ecdsa, ed25519, or a custom Other variant.

For BIP340, nonce_commitment stores the 32-byte x-coordinate r from the signature. This is public data, not secret nonce scalar k. Do not run bit-frequency tests on r and call them nonce-scalar bias.

This first version validates structure and detects exact repeated commitment candidates. It does not verify signatures or reconstruct chain-specific sighashes. Document how each message digest was produced; findings remain unverified until independent verification exists.
