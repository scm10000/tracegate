# Private Single-Run Ordered Visible Screen Display Guide (TraceGate R39)

> **Honesty & Non-Overclaim Boundary**: This guide provides runnable private demo scripts and screen display materials for your local environment. Providing these scripts does **not** claim that filming or physical hardware testing has been performed, and file hashes (`F09`) do **not** detect re-encoded video playback or prove live filming.

## 1. Exact 5-Row Screen Order Checked Across Both Screens

Both the QNX 8.0 Guest terminal card and the Windows Verification terminal / HTML card render the exact same 5 rows in strict top-to-bottom order (`#1 → #5`):

| Order | Key | Meaning | Failure Code on Mismatch / Absence |
| :---: | :--- | :--- | :--- |
| `#1` | `1_RUN_ID` | Per-run execution ID (`TG39-RUN-<session>-<rand4>`) | `VISIBLE_DISPLAY_RUN_ID_MISMATCH` / `VISIBLE_DISPLAY_MISSING` |
| `#2` | `2_EPHEMERAL_RANDOM_VALUE` | Per-run 64-bit temporary random display value (`XXXX-XXXX-XXXX-XXXX`) | `VISIBLE_DISPLAY_EPHEMERAL_VALUE_MISMATCH` / `VISIBLE_DISPLAY_MISSING` |
| `#3` | `3_SESSION_HEX` | 8-hex workload session identifier | `VISIBLE_DISPLAY_SESSION_MISMATCH` |
| `#4` | `4_RAW_KEV_SHA256_12_4` | `raw.kev` SHA-256 `12..4` summary | `VISIBLE_DISPLAY_SHA_SUMMARY_MISMATCH` |
| `#5` | `5_TRACE_ORIG_SHA256_12_4` | `trace.original` SHA-256 `12..4` summary | `VISIBLE_DISPLAY_SHA_SUMMARY_MISMATCH` |

Any swapped row order (for example `#2` placed before `#1`) fails closed with `VISIBLE_DISPLAY_ORDER_MISMATCH`, and any mismatch between the 8-hex session embedded inside `1_RUN_ID` and `3_SESSION_HEX` fails closed with `VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH`.

## 2. Three-Command Private Demo Execution Sequence

### Step A — QNX 8.0 Guest Screen (Mints Per-Run `RUN_ID` + `EPHEMERAL_RANDOM_VALUE`)
Run inside your authorized single-vCPU QNX 8.0 QEMU guest directory containing compiled `tracegate-workload`:
```sh
sh ./v9-qnx-single-camera-run.sh cam_run1 /proc/boot/traceprinter
```
- Captures untouched `raw.kev`, `plan.json` (`50ms`), `ledger.original`, `trace.original`, `format-z.nowrap`, and `manifest.sha256`.
- Writes `cam_run1/ephemeral-display-card.txt` and prints `[R39 VISIBLE DEMO CARD — QNX 8.0 GUEST SCREEN]` with Rows `1..5` in exact order.

### Step B — Windows Host Screen (Read-Only Receipt & Split Compare HTML)
Copy `cam_run1` to a read-only folder on Windows (e.g., `D:\qnx-private\cam_run1`) and run:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\run-windows-demo.ps1 -SingleCaseDir "D:\qnx-private\cam_run1" -RequireVisibleDisplay -OpenReport
```
- Prints `[R39 VISIBLE DEMO CARD — WINDOWS HOST VERIFICATION SCREEN]` in Rows `1..5` order on PowerShell and opens `%TEMP%\tracegate-r39-demo\r39-judge-compare.html` with the identical `#1 → #5` top card, visually and cryptographically separated from `receiptPayloadSha256`.

### Step C — Read-Only Post-Run Continuity Check (Layer V + Layer C Separated)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\run-windows-demo.ps1 -VerifyLiveContinuity -SingleCaseDir "D:\qnx-private\cam_run1" -OpenReport
```
- Verifies **Layer V** (`1..5` ordered `RUN_ID` + `EPHEMERAL_RANDOM_VALUE` match) separately from **Layer C** (`raw.kev` ↔ `manifest.sha256` ↔ dual traces ↔ `ledger.original` ↔ `receiptPayloadSha256` + `0/200` archive collisions) and opens `%TEMP%\tracegate-r39-demo\r39-continuity-audit.html`.

## 3. Pre-Rendered Synthetic Screen Previews Included in `reports/`
To inspect the exact terminal and HTML screen layouts offline without QNX hardware or raw logs:
- `reports/r39-synthetic-guest-screen-card.txt` (QNX Guest 5-row ASCII screen preview, marked synthetic)
- `reports/r39-synthetic-windows-screen-card.txt` (Windows Host terminal receipt with Layer V + Layer C separation, marked synthetic)
- `reports/r39-synthetic-single-case-compare.html` (Windows Host Compare HTML with `#1 → #5` Visible Demo Card)
- `reports/r39-synthetic-continuity-audit.html` (Two-box Layer V vs. Layer C Continuity Audit HTML)
