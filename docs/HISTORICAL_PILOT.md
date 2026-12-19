# Running the historical Bitcoin pilot

The repository includes a manually triggered GitHub Actions workflow at [Historical Bitcoin pilot](../.github/workflows/historical-pilot.yml). It runs two independent aggregate-only scans in parallel:

- `most-devices`: ends before the 12 November 2026 Bitcoin app 2.6.0 boundary.
- `nano-s`: ends before the 11 December 2026 Nano S Bitcoin app 2.2.10 boundary.

These are **time-window cohorts, not identified device cohorts**. On-chain data does not reveal the signer hardware or app version.

## Launch

1. Open the repository's **Actions** tab.
2. Select **Historical Bitcoin pilot**.
3. Select **Run workflow**.
4. Enter `start_utc` as the earliest date justified by the affected-app/version evidence, in exact `YYYY-MM-DDTHH:MM:SSZ` form. The default end dates are inclusive final seconds before the mitigation boundaries.
5. Keep `batch_size` at 5 for the initial public-provider run. Larger batches do not reduce the one-second HTTP request pacing; they only change checkpoint granularity.
6. Start the workflow. The two matrix jobs run independently so one cohort can finish even if the other encounters provider throttling.

Each job has a 350-minute ceiling. It uses Blockstream Esplora, resolves the UTC interval to MTP-based heights, and saves a date-window plan, per-batch reports, a checkpoint, and a final manifest. Artifacts are uploaded even when a scan step fails, when the runner remains available to execute the upload step. Workflow artifacts are retained for 30 days.

## Resume and retrieve results

Use the same start date, end date, and batch size when re-running a cohort. The workflow uses a cohort/range-specific Actions cache to restore prior checkpoints and report batches when available. Do not change those inputs when resuming. If a job stops due to provider throttling or its time limit, inspect its `scan.log` and checkpoint artifact before deciding whether to retry. If the cache is unavailable, restore the checkpoint and its matching batch-report directory to the runner before resuming; never reuse a checkpoint without its corresponding batch reports.

Download both `noncewatch-pilot-most-devices-<run-id>` and `noncewatch-pilot-nano-s-<run-id>` artifacts. Preserve `window-plan.json`, `manifest.json`, `scan.log`, checkpoint JSON, and every batch report together. A manifest is complete only when its `complete` field is true. Do not combine signer-group counts across batches: those counts are batch-local. Cross-batch transaction and signature-verification counters can be summed as recorded in the manifest.

## What a pilot can establish

The scan verifies supported Taproot **key-path** signatures after resolving prevouts and reconstructing BIP341 sighashes. It does not verify script-path signatures, establish complete Bitcoin Script consensus validity, identify Ledger devices, or directly observe the secret nonce scalar. In particular, the reported six-bit pattern applies to the secret scalar; low bits of public BIP340 `r` are not a valid test for it. A repeated public nonce point is a separate anomaly, not proof of this Ledger issue.

A failed or partial run is not a completed historical dataset. Report the exact provider, requested UTC bounds, resolved heights, completed batches, skipped/unresolved counts, and manifest completion status. Public-provider results should be independently replicated before drawing research conclusions.
