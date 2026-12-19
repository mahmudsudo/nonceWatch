# Bitcoin Core RPC setup

Use a locally controlled, fully synchronized Bitcoin Core node with historical block and undo data available. This backend uses `getblockhash` and `getblock` with verbosity 3. Bitcoin Core must support verbosity 3; undo data is available for blocks on the current best chain. No txindex is required. Pruning can remove the required data.

## Linux / WSL

Install Bitcoin Core from its official distribution and verify the release before running it. Start the node:

```bash
bitcoind -server=1 -daemon
bitcoin-cli getblockchaininfo
```

Wait for initial synchronization to finish. Check `initialblockdownload`, `blocks`, `headers`, and `pruned` in the output. The default mainnet RPC port is 8332. A default Linux node stores its cookie at `~/.bitcoin/.cookie`; use your actual data directory if different.

```bash
cargo run -p noncewatch-cli -- bitcoin-core-range \
  --start-height 900000 --end-height 900001 \
  --cookie "$HOME/.bitcoin/.cookie" --output core-report.json
```

Alternatively set `BITCOIN_RPC_USER` and `BITCOIN_RPC_PASSWORD` in the environment and omit `--cookie`. These must match your node's RPC configuration. Do not commit credentials. Use `--rpc-url` for a different local endpoint. Never expose the RPC port publicly.

## Interpretation

The inclusive range is limited to 100 blocks per invocation. The report verifies key-path signatures using the node's prevout data; script-path verification is not implemented. Missing prevouts are counted as failures. A node is trusted for block and undo data. The report does not establish nonce-scalar bias, Ledger origin, or private-key exposure.

If Core reports missing block or undo data, check pruning and whether the block is on the active chain. A fully synced unpruned node is recommended for historical scans. Initial sync can take substantial time and disk space.
