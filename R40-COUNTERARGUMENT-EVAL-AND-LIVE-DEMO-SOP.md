# TraceGate R40 — Independent Counterargument, 4-Axis R39 vs. R40 Evaluation & Single-Run Submission Recording SOP

> **Private Pre-Release Review Notice**: No external publication, repository push, root `LICENSE` creation, OS/permission change, or Devpost submission has been performed. Root `LICENSE` selection and public repository / YouTube release remain explicitly in **`REVIEW_PENDING` (`Review pending`)** status under the author's control. All bundled test fixtures and pre-rendered screen cards are **synthetic fixtures** (`[BADGE: SYNTHETIC DEMO FIXTURE — NO QNX SDK OR RAW CAPTURE]`); no live video recording or physical hardware execution is claimed here.

## 1. Strongest Independent Counterargument Against R40 (Stated First)

**Core Critique — Operator-Controlled Post-Hoc Card Minting, Common-Mode `traceprinter 1.02` Trust, and Virtual-Only Scope**:
1. **Local Screen Card Is Not Cryptographic Hardware or Live-Time Attestation**: R40 closes the internal split-session loophole inside `ephemeral-display-card.txt` (`1_RUN_ID` embedded session must now equal `3_SESSION_HEX` and `plan.json` session), preventing mixed-session card spoofing. However, because `ephemeral-display-card.txt` is intentionally excluded from `receiptPayloadSha256` (`includedInReceiptPayloadSha256: false`) and both Guest and Host environments belong to the demonstrator, an offline script (`--mint-display-card-to` or post-capture shell output) could still generate a fresh, internally consistent `(1_RUN_ID, 2_EPHEMERAL_RANDOM_VALUE)` card for an already-captured (non-archived) `raw.kev` folder—or replay a re-encoded terminal video (`F09` checks exact file-byte SHA-256 duplicates only and cannot detect re-encoded video). Therefore, the 5-row card **only** proves live single-run continuity when a human reviewer watches **one continuous, uncut split-screen camera take** where `v9-qnx-single-camera-run.sh` runs `tracelogger` (3-second live wait), mints Rows `1..5` on the QNX 8.0 Guest terminal, and immediately verifies the transferred read-only folder on Windows in the same shot.
2. **Shared QNX `traceprinter 1.02` Text Decoder**: Both `trace.original` (`%-18z`) and `format-z.nowrap` (`-n %z`) are formatted by QNX `traceprinter 1.02`. Matching `179,836` / `3,616` reconstructed events 1:1 eliminates post-export text tampering and wrapped-parser drift, not a hypothetical common-mode bug inside `traceprinter` itself (mitigated—not replaced—by the independent userspace `ClockCycles()` stdout ledger sandwich).
3. **Virtual QEMU TCG Dispatch-Start vs. Physical Hardware WCET**: The locked `native-gate.mjs` (`7765b10d…a35f`) measures single-vCPU QEMU TCG `release -> first THRUNNING` dispatch-start latency against a `50ms` (`50,000,000 ns`) threshold, not end-to-end job completion time and not physical Arm/x86 hardware WCET.

## 2. Official 4-Axis (`25 × 4 = 100`) Independent Evaluation: R39 vs. R40

Evaluated strictly under `https://qnx.devpost.com/rules` §4 (Project & Submission Requirements) and §6 (Judging Criteria, `25` points each), using only verified evidence without inventing unmeasured scores:

| Official Axis (`https://qnx.devpost.com/rules` §6) | R39 Score | R40 Score | R40 Improvement Over R39 | Remaining Deductions (Unresolved Until Author Action / Out of Scope) |
| :--- | :---: | :---: | :--- | :--- |
| **1. Technological Implementation (`/25`)** | `21.0` | `21.5` (`+0.5`) | Closes internal split-session spoofing (`1_RUN_ID` embedded session vs. `3_SESSION_HEX`) across producer, parser, saved-receipt verifier, continuity verifier, and POSIX guest shell while preserving `native-gate.mjs` (`7765b10d…`), `50ms`, and R39 `receiptPayloadSha256` bit-for-bit | `-2.0` QEMU TCG virtual target only (no physical QNX board); `-1.0` shared `traceprinter 1.02` text-export dependency; `-0.5` dispatch-start only (completion duration unmeasured) |
| **2. Design (`/25`)** | `20.0` | `20.5` (`+0.5`) | Cleanly separates existing 20 regression tests from 6 new R40 mismatch tests and defines strict 3-tier evidence boundaries (Synthetic vs. Replay vs. Live Filmed Run) without altering Layer V / Layer C separation | `-3.0` `< 3 min` live functioning YouTube demo video not yet filmed/uploaded; `-1.5` root OSI `LICENSE` & public GitHub/GitLab/Bitbucket repository held in `REVIEW_PENDING` |
| **3. Potential Impact (`/25`)** | `18.5` | `18.5` (`0.0`) | Preserves keyless third-party reproducibility (`0` SDK/key leaks) and deterministic CI fail-closed receipt auditing for QNX 8.0 host pipelines | `-3.5` single-vCPU synthetic periodic workload (`8` jobs, `50ms`), not a multi-core driver/IPC production stack; `-3.0` virtual jitter prevents physical safety/WCET certification claims |
| **4. Innovation & AI Creativity (`/25`)** | `18.5` | `18.5` (`0.0`) | Strengthens adversarial self-audit discipline (catching unhashed-layer split-session edits inside saved receipts and observation JSONs) without overclaiming anti-reencode proof | `-4.0` core mechanism is deterministic trace/ledger forensic verification rather than novel QNX kernel/AI runtime capability; `-2.5` visible card still relies on human uncut-take inspection for live-time proof |
| **Total (`/100`) & §4 Gate Status** | **`78.0 / 100`** (`§4 HOLD`) | **`79.0 / 100`** (`+1.0`, `§4 HOLD`) | `+1.0` defensive integrity gain with zero oracle/hash drift | **§4 Eligibility Gate remains `HOLD` (`REVIEW_PENDING`)** until author adds root OSI `LICENSE`, pushes public allowlisted repo, and uploads `< 3 min` live YouTube video |

## 3. Strict Separation of Three Evidence Classes

| Evidence Class | What It Uses | What It Proves | What Must NEVER Be Claimed From It |
| :--- | :--- | :--- | :--- |
| **1. Synthetic Fixture (`Synthetic test data`)** | `--keyless-synthetic-demo`, `tests/*.test.mjs`, `reports/r40-synthetic-*` (`SYNTHETIC_KEV_*`) | Parser, 64-bit upper-bit fail-closed guard, `1..5` ordered card check, `RUN_ID`↔`3_SESSION_HEX` defensive rejection, and `native-gate.mjs` logic without QNX SDP | Not a real QNX 8.0 kernel execution, not target performance, not a filmed demo |
| **2. Offline Replay / Archive Re-Verification (`Replay / verification after capture`)** | Pre-existing local QNX 8.0 capture folders (`50` captures in Waves 3–4, or saved pilot folder) re-evaluated on Windows | Guest-to-Host SHA-256 continuity, `179,836` / `3,616` dual-format event parity, `ClockCycles()` sandwich, and deterministic `50ms` verdicts | Does **not** prove live real-time filming; `F09` file-SHA checks do **not** detect re-encoded video replays |
| **3. Live Single-Run Filmed Execution (`Single-run recording evidence — not recorded in this package`)** | One continuous, unedited local screen recording (`60–90s`, `< 3 min`) of QNX 8.0 QEMU Guest (Left) + Windows Host (Right) executing a brand-new run | Visual human proof of live QNX guest command entry, real-time `tracelogger` wait, fresh per-run `1_RUN_ID` + `2_EPHEMERAL_RANDOM_VALUE` generation, and matching `1..5` order on Windows | Still virtual QEMU TCG dispatch-start (`<= 50ms`), **not** physical hardware WCET; **not yet filmed in this R40 package** |

## 4. Procedure & Pass Conditions to Produce Submission-Grade Single-Run Recording Locally

### Pre-Recording Readiness (Offline Local Setup, Zero Public Exposure)
1. **Left Pane (`50%` width, 1080p `>= 16pt` monospace)**: Authenticated root shell inside single-vCPU QNX 8.0.0 x86_64 QEMU guest at working folder containing compiled `tracegate-workload`, `v9-qnx-single-camera-run.sh`, and `print-guest-screen-badge.sh`. Ensure `cam_sub1` does **not** exist yet.
2. **Right Pane (`50%` width)**: Windows PowerShell at unpacked R40 kit directory + clean `%TEMP%\tracegate-r40-live` output folder. Confirm `node r39-preflight-and-repro.mjs --preflight` passed (`exit 0`) beforehand.

### Unedited Single-Take Recording Sequence (Target `60–90s`, Devpost Limit `< 180s`)
1. **`0:00–0:28` — Live QNX 8.0 Guest Execution & Ordered `1..5` Card Minting (Left Pane)**:
   - Run:
     ```sh
     sh ./v9-qnx-single-camera-run.sh cam_sub1 /proc/boot/traceprinter
     ```
   - Keep camera rolling continuously across the ~3-second live `tracelogger` capture, dual `traceprinter` exports, `manifest.sha256`, and console printout of `[BADGE: QNX 8.0 GUEST TARGET (QEMU VIRTUAL)]` + `[R39 VISIBLE DEMO CARD]` Rows `1..5` (`1. RUN_ID`, `2. EPHEMERAL_RANDOM_VALUE`, `3. SESSION_HEX`, `4. RAW_KEV_SHA256_12_4`, `5. TRACE_ORIG_SHA256_12_4`). Leave Left Pane visible for the rest of the video.
2. **`0:28–0:52` — Read-Only Copy & Windows Host Verification Screen (Right Pane)**:
   - Copy `cam_sub1` read-only to Windows (`D:\qnx-private\cam_sub1`) and run:
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File .\run-windows-demo.ps1 -SingleCaseDir "D:\qnx-private\cam_sub1" -OutDir "$env:TEMP\tracegate-r40-live" -RequireVisibleDisplay -OpenReport
     ```
   - Both panes now visibly show the **exact same Rows `1..5` in `1 → 5` order**, followed by `Layer C` (`5/5 Guest == Host [MATCH]`, `PASS_FULL_WIDTH_64BIT_INTACT`, `qnx-default: PASS (exit 0)`, `strict-z: PASS (exit 0)`).
3. **`0:52–1:15` — Post-Run Continuity Audit & Scope Boundary Hold (Right Browser)**:
   - Run:
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File .\run-windows-demo.ps1 -VerifyLiveContinuity -SingleCaseDir "D:\qnx-private\cam_sub1" -OutDir "$env:TEMP\tracegate-r40-live" -OpenReport
     ```
   - Hold 5 seconds on `r39-continuity-audit.html` showing **Layer V (Ordered `1..5` Visible Display Matched)** separated from **Layer C (`raw.kev` & Receipt Cryptographic Byte Linkage, `0/200` historical archive collisions)** and the explicit `VIRTUAL TARGET ONLY / NO PHYSICAL HW TEST` badge.

### Mandatory Pass Conditions (Fail Any One = Reject Take & Re-Record)
- **Pass Gate P1 (Uncut Single-Take Causality)**: Zero video cuts between typing `v9-qnx-single-camera-run.sh cam_sub1 ...` on QNX Guest and opening `r39-judge-compare.html` + `r39-continuity-audit.html` on Windows.
- **Pass Gate P2 (Ordered `1..5` Visible Display & Internal Session Consistency)**: Rows `#1 → #5` appear in identical top-to-bottom order on both QNX Guest and Windows screens; `1_RUN_ID` embeds the exact 8-hex `3_SESSION_HEX` (`VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH` = `0`); `2_EPHEMERAL_RANDOM_VALUE` is non-zero and freshly generated.
- **Pass Gate P3 (Cryptographic Byte Linkage & Zero Capture Mutation)**: `5/5` Guest manifest SHA-256 digests (`raw.kev`, `plan.json`, `ledger.original`, `trace.original`, `format-z.nowrap`) match Windows read-only recomputation; `0/200` collisions against `measured-reference.json`; `D:\qnx-private\cam_sub1` has zero modified or added files.
- **Pass Gate P4 (Locked 50ms Oracle & Fail-Closed Guards)**: `native-gate.mjs` SHA-256 = `7765b10d78f3876484be09bde3188539d25dc42b0e737a9d6789d49ea165a35f`, `PASS` (`8/8 ON_TIME_START <= 50,000,000 ns`), `upperBitsEstimatedOrFilled = false`, full-event name + payload `N/N` matched across `trace.original` and `format-z.nowrap`, `%TEMP%` truncated/missing-ledger contrasts `NOT_EVALUATED (exit 2)`.
- **Pass Gate P5 (Zero Leak & Pending Release Gate)**: Video frame shows zero license keys, personal account secrets, or NDA paths; root `LICENSE` and public GitHub/YouTube release remain held until explicit author sign-off (`REVIEW_PENDING`).
