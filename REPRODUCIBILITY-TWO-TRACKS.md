# Two-Track Reviewer Reproducibility Guide (TraceGate R39)

This guide separates **Track A (Keyless Third-Party Reviewer without QNX SDP or Raw Captures)** from **Track B (Reviewer with Authorized QNX SDP 8.0 & QNX 8.0 Guest)**. Synthetic demo outputs in Track A are never counted as QNX guest measurements or live recordings.

## Track A — Keyless Third-Party Reviewer (No QNX SDK · No License Key · No Raw Captures)

- **Required Environment**: Node.js `>= 18` on Windows, macOS, or Linux (`0` `npm` installs, `0` QNX SDK files, `0` `.kev`/`.original` files).
- **Commands**:
  ```powershell
  node .\r39-preflight-and-repro.mjs --preflight
  node .\r39-preflight-and-repro.mjs --verify-repro-parity
  node .\r39-preflight-and-repro.mjs --keyless-synthetic-demo
  powershell -NoProfile -ExecutionPolicy Bypass -File .\run-windows-demo.ps1 -KeylessSyntheticDemo
  ```
- **Expected Results**:
  1. `--preflight` exits `0` (`PREFLIGHT_PASS`, `bundledThirdPartyPackagesCount: 0`, `denylistViolationsCount: 0`, `nativeGateSha256: "7765b10d78f3876484be09bde3188539d25dc42b0e737a9d6789d49ea165a35f"`).
  2. `--keyless-synthetic-demo` exits `0`, badges all outputs `[BADGE: SYNTHETIC DEMO FIXTURE — NO QNX SDK OR RAW CAPTURE]`, and verifies 7 synthetic scenarios:
     - `S1`: Normal 64-bit rollover (`PASS`, `8/8 <= 50ms`) with fresh ordered `1..5` visible display card (`RUN_ID` + `EPHEMERAL_RANDOM_VALUE`) excluded from `receiptPayloadSha256`.
     - `S2`: `100ms` delayed start (`FAIL`, exit `1`, `0` false passes).
     - `S3`: Windows zeroed upper 32 bits (`ERROR_FAIL_CLOSED`, `upperBitsEstimatedOrFilled: false`).
     - `S4`: 1-digit non-workload `KER_CALL` payload edit (`CROSS_FORMAT_EVENT_PAYLOAD_MISMATCH`).
     - `S5`: Positive separated Layer V (`1..5` ordered visible display) + Layer C (`raw.kev`/receipt cryptographic linkage) audit (`SAME_RUN_VISIBLE_AND_CRYPTO_CONTINUITY_VERIFIED`).
     - `S6`: Negative synthetic check with different `RUN_ID` rejected (`VISIBLE_DISPLAY_RUN_ID_MISMATCH`).
     - `S7`: Negative synthetic check with missing visible display rejected (`VISIBLE_DISPLAY_MISSING`).

## Track B — QNX-Equipped Reviewer (Authorized QNX SDP 8.0 + Single-vCPU QNX 8.0 Guest)

1. **Cross-Compile Workload with Reviewer's QNX SDP 8.0**:
   ```bash
   qcc -Vgcc_ntox86_64 -Wall -Wextra -O2 qnx-target-repro/tracegate-workload.c -o tracegate-workload
   ```
2. **Execute Single Private Run on Single-vCPU QNX 8.0 Guest**:
   ```sh
   sh ./v9-qnx-single-camera-run.sh cam_run1 /proc/boot/traceprinter
   ```
3. **Verify on Windows Host (Read-Only Outputs in `%TEMP%\tracegate-r39-demo`)**:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\run-windows-demo.ps1 -SingleCaseDir "D:\captures\cam_run1" -RequireVisibleDisplay -OpenReport
   powershell -NoProfile -ExecutionPolicy Bypass -File .\run-windows-demo.ps1 -VerifyLiveContinuity -SingleCaseDir "D:\captures\cam_run1" -OpenReport
   ```
