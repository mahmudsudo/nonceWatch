# Bitcoin transaction extraction (initial)

The `bitcoin-tx` CLI command accepts a file containing one raw serialized Bitcoin transaction as hexadecimal:

```bash
noncewatch bitcoin-tx --input raw-transaction.hex --output extracted.json
```

The parser uses the Rust Bitcoin consensus transaction decoder, computes the transaction ID, walks input witness elements, and records elements whose lengths match a BIP340 Taproot signature encoding (64 bytes, or 65 bytes with an explicit sighash byte).

## Important limits

This is a **candidate extractor**, not a verifier.

- Witness element length alone does not prove that an element is a valid Schnorr signature.
- The extractor does not yet classify key-path versus script-path spends.
- It does not resolve previous outputs, amounts, scriptPubKeys, annexes, or Taproot control blocks.
- It does not reconstruct the BIP341/BIP342 signature message and does not verify BIP340 signatures.
- The extracted first 32 bytes are the public signature field `r` (the x-coordinate of the nonce point), not the secret nonce scalar `k`.
- A signature's signing public key cannot safely be inferred from the transaction alone in all spend paths.

Do not feed these candidates into statistical tests as verified signatures. The next correctness milestone is prevout resolution plus exact sighash reconstruction and signature verification, backed by Bitcoin Core/BIP test vectors.
