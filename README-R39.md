# TraceGate R47.5 private candidate

## Start here: Windows, keyless, source-only

1. Extract this 39-file source ZIP to a new writable directory, outside any Git checkout, and open PowerShell in that directory.
2. Check Node with `node --version`. The preflight requires Node 18 or later. This exact quick start was verified on Windows with Node 24.24.0, using only Node and Windows system folders on the process PATH.
3. Run these commands in order; stop if either exits nonzero:

```powershell
node r39-preflight-and-repro.mjs --preflight
node r39-preflight-and-repro.mjs --keyless-synthetic-demo
```

Look for `PREFLIGHT_PASS`, then `KEYLESS_SYNTHETIC_DEMO_PASS`. The second command exercises synthetic fixtures only and writes its outputs to temporary storage, not the source tree. This quick start needs no installation beyond Node, no Git or POSIX shell, no QNX SDK/account/VM, and no archived or native capture files.

Do not run `--verify-repro-parity` expecting this ZIP alone to suffice. Preflight labels it `UNAVAILABLE_IN_SOURCE_ONLY_ARCHIVE`; it requires the separately verified archived Linux receipt. Source-only regression intentionally covers 41 applicable cases; the full 53-case suite needs the separate private evidence overlay. Neither the overlay nor any QNX raw trace or SDK asset is included. See REPRODUCIBILITY-TWO-TRACKS.md for authorized QNX target reproduction.

The QNX-specific runtime, locked 50 ms dispatch-start criterion and separate 80 ms experimental completion reference are unchanged. A synthetic result is not a native, physical-hardware, or official competition result. No public release or license is granted by this package.

---

## Historical context from R39

Linked reports and archived measurements mentioned below are optional artifacts of broader historical kits; they are not bundled in this source-only package.

# TraceGate R39 — Ordered Per-Run Visible Display Card & Separated KEV/Receipt Cryptographic Verification Kit

## 1. Scoped Single Pre-Release Visual Enhancement
- **Forensic Clarification on `F09`**: Exact file-byte SHA-256 comparison (`F09`) detects byte-identical `.mp4` duplicate reuse **only**. It **cannot** detect re-encoded video playback and is **never** framed as proof of live filming or system performance.
- **Single R39 Mechanism**: On each single run executed by the demonstrator, a temporary random display value (`EPHEMERAL_RANDOM_VALUE`) and execution ID (`RUN_ID`) are minted and displayed in the **exact same `1 → 2 → 3 → 4 → 5` row order** on both the **QNX 8.0 Guest screen** and the **Windows Verification screen**:
  1. `1_RUN_ID` (`TG39-RUN-<8hex_session>-<4hex_rand>`)
  2. `2_EPHEMERAL_RANDOM_VALUE` (`XXXX-XXXX-XXXX-XXXX`)
  3. `3_SESSION_HEX` (`<8hex_session>`)
  4. `4_RAW_KEV_SHA256_12_4` (`<first12>..<last4>`)
  5. `5_TRACE_ORIG_SHA256_12_4` (`<first12>..<last4>`)

## 2. Strict Separation of Layer V vs. Layer C
- **Layer V (`visibleScreenDisplayVerification`)**: Ordered `1..5` visible screen display check of `RUN_ID` and `EPHEMERAL_RANDOM_VALUE` across the QNX Guest terminal (`print-guest-screen-badge.sh`) and Windows Host terminal/HTML (`r39-host-verify-wrapper.mjs`, `r39-live-run-continuity-verifier.mjs`). Excluded from `receiptPayloadSha256` (`includedInReceiptPayloadSha256: false`).
- **Layer C (`cryptographicByteLinkage`)**: Deterministic cryptographic byte linkage across `raw.kev` (bytes + embedded header), `manifest.sha256`, `trace.original`, `format-z.nowrap` (`1:1` event name + payload), `ledger.original` (64-bit `ClockCycles()` causal sandwich, `upperBitsEstimatedOrFilled: false`), and `receiptPayloadSha256` under untouched `native-gate.mjs` (`7765b10d78f3876484be09bde3188539d25dc42b0e737a9d6789d49ea165a35f`, `50,000,000 ns` = `50ms`).

## 3. Immutable Core & Strict Non-Claims
- `native-gate.mjs` (`10,062` B, `7765b10d…a35f`), `50ms` dispatch-start rule, `tracegate-workload.c`, `v9-qnx-capture.sh`, `capture-export.sh`, `compare.mjs`, and `measured-reference.json` are **100% byte-identical**.
- All bundled test inputs and pre-rendered screen previews in `reports/` are **synthetic fixtures** (`[BADGE: SYNTHETIC DEMO FIXTURE — NO QNX SDK OR RAW CAPTURE]`). No physical hardware testing, actual video filming, external publication, OS/permission changes, or Devpost submissions are performed or claimed.
