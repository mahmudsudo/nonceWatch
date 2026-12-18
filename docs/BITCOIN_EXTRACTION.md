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

## Why filtering for a suffix such as `000001` is not a vulnerability detector

A proposed rule such as “transactions whose last six nonce bits are `000001` are vulnerable” is **not valid when applied to the public BIP340 signature field `r`**.

BIP340 defines `r` as the x-coordinate of the public curve point `R = kG`. The secret scalar `k) is not published in the signature or transaction. The low bits of `r` are therefore not the low bits of `k`, and observing a particular suffix in `r` does not establish that a wallet's random-number generator emitted that suffix in `k`.

NonceWatch must not label a transaction or key vulnerable based only on the low bits of `r`. A distribution study of public `r` values could be implemented as a separately named exploratory statistic, but it must not be described as secret-nonce bias or used as a vulnerability verdict without a rigorously justified cryptographic model and independent validation.

A defensible investigation needs verified signatures, correctly reconstructed message digests, signing-key and spend-path context, a stated statistical null hypothesis, adequate sample sizes, multiple-testing controls, and independent replication. Vendor/device attribution requires evidence beyond ordinary on-chain transaction data.

Do not feed these candidates into statistical tests as verified signatures. The next correctness milestone is prevout resolution plus exact sighash reconstruction and signature verification, backed by Bitcoin Core/BIP test vectors.
