# TraceGate R44 — Uncut 4-Stage Target Demo Runbook & Independent 4-Axis Review

## 1. Scope & Non-Claim Disclosure

- **Immutable 50ms Baseline Preserved**: `native-gate.mjs` (`10,062` B, `SHA-256: 7765b10d78f3876484be09bde3188539d25dc42b0e737a9d6789d49ea165a35f`) and canonical target capture scripts remain byte-identical.
- **No Prior Files Deleted (`Do not delete prior files`)**: Neither the QNX guest script (`v9-qnx-r44-single-camera-run.sh`) nor the Windows inspection tools (`r44-measurement-verdict-demo.mjs`, `run-windows-demo.ps1`, `run-windows-demo.cmd`) delete or overwrite existing capture directories or prior report files. Default outputs write to a new timestamped `%TEMP%\tracegate-r44-demo-<timestamp>` directory.
- **Provenance Separation**:
  - Bundled automated tests and preview HTML/JSON files in `reports/r44-synthetic-*` are **synthetic fixtures** (`[BADGE: SYNTHETIC TEST FIXTURE — NOT REAL QNX EXECUTION / NOT PHYSICAL HARDWARE]`). No private raw capture data is requested or bundled.
  - A single normal QNX 8.0 1-vCPU virtual guest run proves **1 normal VM execution only** — abnormal/fault conditions (`FAIL_NOT_VERIFIED_ON_SINGLE_NORMAL_VM_RUN`), physical embedded hardware WCET (`FAIL_NOT_VERIFIED_PHYSICAL_HARDWARE`), and official hackathon scores/submissions (`FAIL_NOT_OFFICIAL_SCORE_OR_SUBMISSION`) render explicit red non-claim/fail badges.

## 2. Local Staging for One Uncut Single-Take Demo (`Queue release → scheduling → completion → Windows verification`)

Arrange a single side-by-side desktop frame before recording (no mid-take cuts, trims, or file deletions):
- **Left Half of Screen**: QNX 8.0 1-vCPU QEMU guest console (`root`, inside the directory holding `./tracegate-workload-r43-candidate`, `./v9-qnx-r44-single-camera-run.sh`, and `../print-guest-screen-badge.sh`).
- **Right Half of Screen**: Windows PowerShell or `cmd.exe` inside the extracted R44 kit folder plus one browser window ready to open the generated `r44-live-target-demo-screen.html`.

### Continuous 70-Second Single-Take Sequence

1. **`0:00 – 0:25` (Stages 1–3 on QNX 8.0 Guest: Queue Release → Kernel Schedule → Normal Completion)**
   Run on QNX 8.0 guest with a brand-new folder name (refuses if folder already exists; never deletes prior folders):
   ```sh
   sh ./v9-qnx-r44-single-camera-run.sh cam_r44_run1 /proc/boot/traceprinter 80000000 3000
   ```
   - Captures `8` normal jobs under `tracelogger` (`raw.kev`), recording user ledger timestamps (`ledger.r43.original`) and kernel events (`EVENT:161` release, `THREADY -> THRUNNING`, `EVENT:162` work start, `EVENT:165` normal completion) on the same 64-bit `ClockCycles()` domain.
   - Exports dual `traceprinter` dumps (`trace.original` and `format-z.nowrap`) from the same `raw.kev`, writes `manifest.sha256` (`5` files), and prints `[R39 VISIBLE DEMO CARD]` Rows `1..5` (`1_RUN_ID`, `2_EPHEMERAL_RANDOM_VALUE`, `3_SESSION_HEX`, `4_RAW_KEV_SHA256_12_4`, `5_TRACE_ORIG_SHA256_12_4`).

2. **`0:25 – 0:50` (Stage 4 Read-Only Copy & Windows Inspection)**
   Copy `cam_r44_run1` read-only to Windows (keeping prior capture folders untouched) and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\run-windows-demo.ps1 -R44LiveDemo -SingleCaseDir "D:\qnx-captures\cam_r44_run1" -OpenReport
   ```
   (or `run-windows-demo.cmd --r44-demo "D:\qnx-captures\cam_r44_run1" --open`).
   - Windows terminal prints the matching `[R39 VISIBLE DEMO CARD]` Rows `1..5`, `5/5` guest↔host SHA-256 verification, `1:1` dual-dump reconstructed event & wrapped continuation line count, and exact `ms` / `ns` / `cycles` measurements (`tempFilesCreated=0, filesDeleted=0`).

3. **`0:50 – 1:10` (Split-Pane HTML Screen: Measurement vs. Verdict Separation)**
   - **Left Pane (Measurement Layer)**: Shows `TRACE_CYCLES_PER_SEC`, dual-dump `1:1` parity, max kernel start (`rel -> THRUNNING`), max execution (`THRUNNING -> M165`), max completion (`rel -> M165`), and per-job + max Ledger↔Kernel differences ($\delta_{161}, \delta_{162}, \delta_{165}$) in `0.000000 ms`, `ns`, and `cycles` alongside `start + exec == comp`.
   - **Right Pane (Verdict & Unverified Fail-Display Layer)**: Keeps the official locked `50.000000 ms` (`50,000,000 ns`) dispatch-start verdict (`native-gate.mjs` `7765b10d..a35f`) separate from the dashed amber `80.000000 ms` experimental completion display reference (`isOfficialVerdict = false`), and displays explicit `FAIL_NOT_VERIFIED_*` badges for fault/abnormal conditions, physical hardware WCET, and official judging scores.

## 3. Independent 4-Axis Review (`https://qnx.devpost.com/rules` §4 & §6, Not Official Scores)

| Criterion (Max 25) | R42/R43 Baseline | R44 Candidate | R44 Improvement vs. Remaining Deductions |
| :--- | :---: | :---: | :--- |
| **Technological Implementation** | `22.5 / 25` | `23.0 / 25` | **Improvement (`+0.5`)**: Evaluates dual-format `traceprinter` parity, `start + exec == comp` cycle identity, all 3 Ledger↔Kernel marker skews ($\delta_{161}, \delta_{162}, \delta_{165}$), and exact `BigInt` `cycles -> ns -> 0.000000 ms` conversions in memory (`0` temp files created, `0` files deleted) while keeping `native-gate.mjs` (`50ms`) untouched. **Remaining Deductions (`-2.0`)**: Only 1 normal 1-vCPU QNX 8.0 QEMU TCG run is verified for the completion candidate (no real-target fault/stress matrix yet; no physical hardware board/WCET). |
| **Design** | `22.5 / 25` | `23.5 / 25` | **Improvement (`+1.0`)**: Uncut 4-stage pipeline rail (`Queue release → scheduling → completion → Windows verification`) and strict two-pane visual separation prevent viewers from mistaking raw monotonic measurements or the `80ms` experimental marker for the locked `50ms` start verdict, while rendering `FAIL_UNVERIFIED` on any missing/corrupted/unit-mismatched value. **Remaining Deductions (`-1.5`)**: Uncut camera video recording (< 3 min YouTube per §4) has not been filmed/published yet. |
| **Potential Impact** | `18.5 / 25` | `19.0 / 25` | **Improvement (`+0.5`)**: Non-destructive zero-delete read-only inspection and explicit Ledger↔Kernel overhead bounds make QNX 8.0 trace audits safer on storage-constrained workstations. **Remaining Deductions (`-6.0`)**: Single-process synthetic worker workload on QEMU TCG rather than a multi-driver production RTOS control loop on physical hardware; public repo + root OSI `LICENSE` remain `REVIEW_PENDING`. |
| **Innovation & AI Creativity** | `18.5 / 25` | `19.0 / 25` | **Improvement (`+0.5`)**: Fail-closed separation between cryptographic/monotonic measurement facts, locked baseline start adjudication, experimental display references, and explicit unverified scope badges curbs overclaiming in AI-assisted systems engineering. **Remaining Deductions (`-6.0`)**: Core mechanism is deterministic trace auditing rather than a novel kernel or AI runtime model. |
| **Mock Total (Non-Official)** | **`82.0 / 100`** | **`84.5 / 100`** | **§4 Eligibility Status**: **`HOLD`** until author reviews/adds root OSI `LICENSE`, publishes public repo, and records `< 3 min` public demo video. |
