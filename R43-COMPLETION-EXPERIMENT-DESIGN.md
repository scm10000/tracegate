# TraceGate R43 Candidate — Monotonic Start, Execution Duration & Normal Completion Experiment Design

> **Candidate Isolation & Provenance Notice**:
> - The R42 baseline (`native-gate.mjs` `7765b10d…a35f`, `50,000,000 ns` = `50ms` start oracle, canonical `qnx-target-repro/tracegate-workload.c` `c6e74e27…194ae`, pure POSIX shell scripts, archived receipts, and all `38` R33–R42 tests) is preserved **100% byte-identical**.
> - This R43 addition is an **isolated experimental candidate** (`qnx-target-repro/r43-completion-candidate/` + `r43-completion-latency-candidate.mjs`).
> - **All bundled R43 executions and reports in this ZIP are SYNTHETIC TEST FIXTURES** (`realQnxTargetExecutedInThisRun = false`, `physicalHardwareTested = false`). Real QNX 8.0 virtual-target execution of the R43 candidate is prepared for local runs only and is **not** claimed to have occurred here; physical hardware execution is neither performed nor claimed.

## 1. Experimental Design on the Existing QNX 8.0 Monotonic Clock

To measure start latency, execution duration, and normal completion latency without clock-domain skew, `qnx-target-repro/r43-completion-candidate/tracegate-workload-r43-candidate.c` uses the **exact same single-vCPU QNX 8.0 monotonic hardware counter** as the canonical workload:
- **Userspace Ledger Clock**: `ClockCycles()` (`uint64_t`, 64-bit full-width lowercase 16-hex digits in `ledger.r43.original`).
- **Kernel Trace Clock**: `tracelogger -s 4 -F1 -F2 -F6 -F7` (`c:0x%016c`, `TRACE_CYCLES_PER_SEC`) + `TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, code, session, (int)job)`.

### Lifecycle Marker Assignment & 8-Point Monotonic Causal Chain
- `EVENT:160` (`BEGIN`): Session open (`d0 = session`, `d1 = count`).
- `EVENT:161` (`RELEASE`): Releaser thread dispatches job `j` immediately after `t_release_ledger = ClockCycles()`.
- `THREAD :THREADY` -> `THREAD :THRUNNING`: QNX Neutrino scheduler transitions `worker_tid` (`t_ready <= t_run`).
- `EVENT:162` (`START_WORK`): Worker enters job `j` immediately after `t_work_start_ledger = ClockCycles()`, before executing the work body.
- `EVENT:165` (`COMPLETE_OK`): Emitted **only** if job `j`'s bounded work body completes normally with `failure == 0`, immediately followed by `t_complete_ledger = ClockCycles()`. (Code `165` lies outside `native-gate.mjs`'s `160..164` filter, allowing untouched `native-gate.mjs` `50ms` start verification to corroborate the exact same trace side-by-side!)
- `EVENT:164` (`SKIP`): Emitted only on deliberately withheld jobs (mutually exclusive with `162` and `165`).
- `EVENT:163` (`END`): Session close (`d0 = session`, `d1 = count`).

For every normally completed job $j$, all 8 timestamps on the single `ClockCycles()` counter must satisfy:
$$t_{\text{prev}} \le t_{\text{rel,ledger}} \le t_{161} \le t_{\text{THREADY}} \le t_{\text{THRUNNING}} \le t_{\text{start,ledger}} \le t_{162} < t_{165} \le t_{\text{done,ledger}} \le t_{163}$$

## 2. Exact 64-Bit `BigInt` Calculations (Start + Execution = Completion)

Given `rate` = `BigInt(TRACE_CYCLES_PER_SEC)`:
1. **Start Latency (`Start latency`)** — anchored identically to the locked `50ms` (`50,000,000 ns`) start oracle:
   - $\Delta_{\text{start,kernel}} = t_{\text{THRUNNING}} - t_{\text{rel,ledger}}$ (`kernelReleaseToRunCycles`)
   - Corroborated by $\Delta_{\text{start,work}} = t_{\text{start,ledger}} - t_{\text{rel,ledger}}$ and $\Delta_{\text{start,marker}} = t_{162} - t_{\text{rel,ledger}}$.
   - Start threshold check (zero float rounding): $\Delta_{\text{start,kernel}} \times 10^9 > \text{startBudgetNs} \times \text{rate}$ (`startBudgetNs = 50,000,000`).
2. **Execution Duration (`Execution duration`)**:
   - $\Delta_{\text{exec,kernel}} = t_{165} - t_{\text{THRUNNING}}$ (`kernelRunToMarker165Cycles`)
   - Work-body marker interval: $\Delta_{\text{exec,marker}} = t_{165} - t_{162}$ (`marker162ToMarker165Cycles`)
   - Userspace ledger interval: $\Delta_{\text{exec,ledger}} = t_{\text{done,ledger}} - t_{\text{start,ledger}}$
3. **Completion Latency (`Completion latency`)**:
   - $\Delta_{\text{complete,kernel}} = t_{165} - t_{\text{rel,ledger}}$ (`kernelReleaseToMarker165Cycles`)
   - Userspace upper bound: $\Delta_{\text{complete,ledger}} = t_{\text{done,ledger}} - t_{\text{rel,ledger}}$
   - Completion threshold check: $\Delta_{\text{complete,kernel}} \times 10^9 > \text{completionBudgetNs} \times \text{rate}$.
   - **Exact Cycle-Level Additive Identity**:
     $$\Delta_{\text{start,kernel}} + \Delta_{\text{exec,kernel}} = (t_{\text{THRUNNING}} - t_{\text{rel,ledger}}) + (t_{165} - t_{\text{THRUNNING}}) \equiv t_{165} - t_{\text{rel,ledger}} = \Delta_{\text{complete,kernel}}$$

## 3. Fail-Safe `NOT_EVALUATED` (`No verdict`) Decision Policy

`r43-completion-latency-candidate.mjs` never guesses when evidence is incomplete or inconsistent:

| Condition | Verdict & Exit Code | Representative Diagnostic Codes |
| :--- | :--- | :--- |
| **Missing (`Missing evidence`)** | `NOT_EVALUATED` (`exit 2`) | `MISSING_COMPLETION_MARKER_165`, `MISSING_START_MARKER_162`, `MISSING_RELEASE_MARKER_161`, `MISSING_SESSION_BEGIN_MARKER_160`, `MISSING_SESSION_END_MARKER_163`, `MISSING_READY_TO_RUNNING_TRANSITION`, `MISSING_BLOCKED_WORKER_THSEM_BOUNDARY`, `MISSING_ZEROED_TRACE_UPPER_32_BITS` |
| **Duplicate (`Duplicate evidence`)** | `NOT_EVALUATED` (`exit 2`) | `DUPLICATE_COMPLETION_MARKER_165`, `DUPLICATE_START_MARKER_162`, `DUPLICATE_RELEASE_MARKER_161`, `DUPLICATE_SESSION_BEGIN_MARKER_160`, `DUPLICATE_CONFLICTING_SKIP_AND_WORK_MARKERS`, `DUPLICATE_LEDGER_JOB` |
| **Order Inversion (`Out-of-order evidence`)** | `NOT_EVALUATED` (`exit 2`) | `ORDER_INVERSION_INTRAJOB_MARKER_SEQUENCE` (`165` before `162`, `162` before `161`), `ORDER_INVERSION_INTERJOB_MARKER_SEQUENCE`, `ORDER_INVERSION_MARKER_AFTER_END_163_OR_INVERTED_BOOKENDS`, `ORDER_INVERSION_MONOTONIC_CLOCK_SANDWICH` ($t_{165} \le t_{162}$, $t_{\text{done,ledger}} < t_{165}$) |
| **Provenance Mismatch (`Provenance mismatch`)** | `NOT_EVALUATED` (`exit 2`) | `PROVENANCE_SYNTHETIC_LEDGER_REJECTED_IN_QNX_CAPTURE_MODE`, `PROVENANCE_UNSUPPORTED_PHYSICAL_HARDWARE_SCOPE` |
| **Complete Evidence Exceeding Budget / Skip** | `FAIL` (`exit 1`) | `ON_TIME_START_LATE_COMPLETION` (start `<= 50ms`, completion `> completionBudgetNs`), `LATE_START`, `CONFIRMED_NO_START` |
| **Complete Evidence Within Both Budgets** | `PASS` (`exit 0`) | All `N` jobs `ON_TIME_START_AND_COMPLETION` |

## 4. Strict 2×2 Separation: Real vs. Synthetic & Virtual vs. Physical

| Provenance Tier | `scope` Flag & Required Evidence | Hardware Classification | Status in This R43 Package |
| :--- | :--- | :--- | :--- |
| **1. Synthetic Fixture (`Synthetic test data`)** | `--scope synthetic-fixture` (`TG43 LINUX_SYNTHETIC_FIXTURE` + `TRACE_SYSNAME:: LINUX_FIXTURE`) | `SYNTHETIC_HOST_MEMORY_FIXTURE` (`isRealTargetExecution = false`, `isPhysicalHardware = false`) | **Executed & verified (`12/12` matrix + `8/8` unit tests)** |
| **2. Local QNX 8.0 Virtual Target (`Virtual-target measurement candidate`)** | `--scope qnx-virtual-capture` (`TG43 QNX8` + `TRACE_SYSNAME:: QNX` from `v9-qnx-r43-candidate-capture.sh` on single-vCPU QEMU TCG) | `QNX8_VIRTUAL_GUEST_QEMU_TCG__NOT_PHYSICAL_HARDWARE` (`isVirtualTarget = true`, `isPhysicalHardware = false`) | **Prepared for local target run; NOT executed in this offline package** |
| **3. Physical QNX Hardware (`Physical hardware`)** | Barred from software-only flags (`PROVENANCE_UNSUPPORTED_PHYSICAL_HARDWARE_SCOPE`) | `PHYSICAL_HARDWARE_UNVERIFIED` (`physicalHardwareWcetClaimed = false`) | **Not tested and strictly not claimed** |

## 5. Local Reproducible Commands (Offline Only — Zero External Calls)

1. **Keyless Synthetic Matrix & Candidate Unit Tests (Any Host with Node.js `>= 18`)**:
   ```powershell
   node .\r43-completion-latency-candidate.mjs --synthetic-matrix
   node --test tests/r43-completion-latency-candidate.test.mjs
   ```
2. **Optional Local QNX 8.0 Virtual Target Experiment (Reviewer with Authorized QNX SDP 8.0 & QEMU Guest)**:
   ```sh
   # Cross-compile candidate on host (leaves canonical tracegate-workload untouched)
   qcc -Vgcc_ntox86_64 -Wall -Wextra -O2 qnx-target-repro/r43-completion-candidate/tracegate-workload-r43-candidate.c -o tracegate-workload-r43-candidate

   # Capture on single-vCPU QNX 8.0 virtual guest
   sh ./v9-qnx-r43-candidate-capture.sh r43_trial1 /proc/boot/traceprinter normal 80000000

   # Evaluate read-only on Windows/Linux host
   node r43-completion-latency-candidate.mjs --evaluate --scope qnx-virtual-capture --plan r43_trial1/plan.r43.json --ledger r43_trial1/ledger.r43.original --trace r43_trial1/trace.original --nowrap-trace r43_trial1/format-z.nowrap
   ```
