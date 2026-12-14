/**
 * TraceGate R43 Candidate — Monotonic Start, Execution Duration & Normal Completion Latency Evaluator
 * File: r43-completion-latency-candidate.mjs
 *
 * Strictly Preserves R42 Baseline & Locked 50ms Start Oracle:
 *   - Does NOT alter native-gate.mjs (7765b10d78f3876484be09bde3188539d25dc42b0e737a9d6789d49ea165a35f)
 *     or canonical qnx-target-repro/tracegate-workload.c.
 *   - Cross-checks every candidate evaluation against untouched native-gate.mjs (50,000,000 ns = 50ms
 *     start oracle) using a projected TG9 start-only ledger so start-oracle behavior never drifts.
 *
 * Monotonic Clock Lifecycle & Exact Cycle-Level Decomposition:
 *   t_release_ledger <= EVENT:161 (RELEASE) <= THREADY <= THRUNNING <= t_work_start_ledger
 *     <= EVENT:162 (START_WORK) < EVENT:165 (COMPLETE_OK) <= t_complete_ledger < EVENT:163 (END)
 *
 *   1. Start Latency (시작 지연):
 *        startKernelCycles  = t_THRUNNING - t_release_ledger     (locked 50ms start oracle metric)
 *        startWorkCycles    = t_work_start_ledger - t_release_ledger
 *        startMarkerCycles  = t_EVENT_162 - t_release_ledger
 *   2. Execution Duration (실행시간):
 *        execKernelCycles   = t_EVENT_165 - t_THRUNNING
 *        execMarkerCycles   = t_EVENT_165 - t_EVENT_162
 *        execLedgerCycles   = t_complete_ledger - t_work_start_ledger
 *   3. Completion Latency (완료 지연):
 *        completeKernelCycles = t_EVENT_165 - t_release_ledger
 *        completeLedgerCycles = t_complete_ledger - t_release_ledger
 *      Exact Additive Identity:
 *        startKernelCycles + execKernelCycles === completeKernelCycles (0 cycle rounding error)
 *
 * Fail-Safe NOT_EVALUATED (미판정) Policy:
 *   Any missing, duplicate, or order-inverted marker (160, 161, 162, 163, 164, 165), scheduler
 *   transition (THSEM, THREADY, THRUNNING), ledger row, or 64-bit upper-word timestamp immediately
 *   yields verdict = 'NOT_EVALUATED' (exit 2) — never guessing or producing a false PASS/FAIL.
 *
 * 2x2 Provenance Boundary Enforcement:
 *   1) Execution Origin: SYNTHETIC_FIXTURE vs USER_LOCAL_QNX8_CAPTURE (never conflated)
 *   2) Hardware Class  : SYNTHETIC_HOST_MEMORY_FIXTURE vs QNX8_VIRTUAL_GUEST_QEMU_TCG vs
 *                        PHYSICAL_HARDWARE_UNVERIFIED (physical hardware claims strictly prohibited).
 */

import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gate as runPinned50msNativeGate } from './native-gate.mjs';
import {
  PINNED_BUDGET_NS,
  PINNED_NATIVE_GATE_SHA256,
  computeCanonicalObjectSha256,
  redactDisplayPath,
  sha256Buf,
  verifyPinnedNativeGate,
  verifySameOriginDualTraces,
} from './r39-host-verify-wrapper.mjs';

export const R43_CANDIDATE_SCHEMA = 'tracegate.r43.completion-latency-candidate.v1';
export const R43_SYNTHETIC_MATRIX_SCHEMA = 'tracegate.r43.completion-synthetic-matrix.v1';
export const PINNED_START_BUDGET_NS = PINNED_BUDGET_NS; // 50,000,000 ns (50ms) immutable

const need = (cond, code, detail = '') => {
  if (!cond) {
    throw new Error(detail ? `${code}:${detail}` : code);
  }
};

const parseHex64Strict = (rawHex, label) => {
  const s = String(rawHex ?? '');
  need(/^[0-9a-f]{16}$/i.test(s), 'MISSING_OR_TRUNCATED_64BIT_HEX', `${label}=${s}`);
  return BigInt(`0x${s.toLowerCase()}`);
};

const cyclesToFloorNs = (cyclesBig, rateBig) =>
  Number((cyclesBig * 1_000_000_000n) / rateBig);

const TS_PREFIX = 'c:0x([0-9a-f]{16}) CPU:00 ';
const STRICT_THREAD_RE = new RegExp(
  `^${TS_PREFIX}THREAD\\s*:(TH[A-Z_]+)\\s+pid:(\\d+) tid:(\\d+)\\s*$`,
  'i',
);
const STRICT_MARK_RE = new RegExp(
  `^${TS_PREFIX}USREVENT\\s*:\\s*EVENT:(16[0-5]),\\s*d0:(0x[0-9a-f]+|[0-9]+)\\s+d1:(0x[0-9a-f]+|[0-9]+)\\s*$`,
  'i',
);
const DEFAULT_MARK_RE = new RegExp(
  `^${TS_PREFIX}USREVENT\\s*:\\s*EVENT:(16[0-5])[ \\t]*,\\s*d0:(0x[0-9a-f]+|[0-9]+)\\s+d1:(0x[0-9a-f]+|[0-9]+)\\s*$`,
  'i',
);
const BUFFER_RE = new RegExp(
  `^${TS_PREFIX}CONTROL\\s*:BUFFER\\s+sequence = (\\d+), num_events = (\\d+)\\s*$`,
  'i',
);
const STRICT_DECL_RE = new RegExp(
  `^${TS_PREFIX}PROCESS\\s*:PROCCREATE_NAME\\s+ppid:\\d+ pid:(\\d+) name:(?:\\./)?tracegate-workload(?:-r43-candidate)?\\s*$`,
  'i',
);
const DEFAULT_DECL_RE = /^c:0x([0-9a-f]{16}) CPU:00 PROCESS\s*:PROCCREATE_NAME[ \t]*$/i;
const PPID_LINE_RE = /^[ \t]+ppid:(0|[1-9]\d*)[ \t]*$/;
const PID_LINE_RE = /^[ \t]+pid:([1-9]\d*)[ \t]*$/;
const NAME_LINE_RE = /^[ \t]+name:([^\r\n]+?)[ \t]*$/;
const ANY_DEFAULT_USR_RE =
  /^c:0x[0-9a-f]{16} CPU:00 USREVENT\s*:\s*EVENT:[0-9]+[ \t]*,\s*d0:(0x[0-9a-f]+|[0-9]+)\s+d1:(0x[0-9a-f]+|[0-9]+)[ \t]*$/i;
const SHORT_TS_RE = /^\s*c:0x([0-9a-f]{1,15})(?![0-9a-f])/i;

export function buildProvenanceSeparation(scope) {
  if (scope === 'synthetic-fixture') {
    return {
      executionOrigin: 'SYNTHETIC_FIXTURE__NOT_EXECUTED_ON_QNX_TARGET',
      hardwareClass: 'SYNTHETIC_HOST_MEMORY_FIXTURE',
      isSyntheticFixture: true,
      isRealTargetExecution: false,
      isVirtualTarget: false,
      isPhysicalHardware: false,
      physicalHardwareWcetClaimed: false,
    };
  }
  if (scope === 'qnx-virtual-capture') {
    return {
      executionOrigin: 'USER_LOCAL_QNX8_CAPTURE__ORIGIN_UNATTESTED',
      hardwareClass: 'QNX8_VIRTUAL_GUEST_QEMU_TCG__NOT_PHYSICAL_HARDWARE',
      isSyntheticFixture: false,
      isRealTargetExecution: true,
      isVirtualTarget: true,
      isPhysicalHardware: false,
      physicalHardwareWcetClaimed: false,
    };
  }
  return null;
}

/**
 * Evaluates a candidate (plan, ledger.r43, trace) tuple on a single monotonic clock.
 * Returns verdict: 'PASS' | 'FAIL' | 'NOT_EVALUATED'.
 * Any missing, duplicate, or order-inverted marker/timestamp produces 'NOT_EVALUATED'.
 */
export function evaluateCompletionCandidate(
  plan,
  ledger,
  trace,
  {
    scope = 'synthetic-fixture',
    format = 'strict-z',
    gatePath = null,
    crossCheckPinned50msStartOracle = true,
  } = {},
) {
  if (gatePath) {
    verifyPinnedNativeGate(resolve(gatePath));
  }

  const provenance = buildProvenanceSeparation(scope);
  const baseOut = {
    schema: R43_CANDIDATE_SCHEMA,
    candidateStatus: 'EXPERIMENTAL_CANDIDATE__DOES_NOT_REPLACE_R42_BASELINE',
    provenance: provenance ?? {
      executionOrigin: 'UNSUPPORTED_OR_UNVERIFIED_SCOPE',
      hardwareClass: 'PHYSICAL_HARDWARE_UNVERIFIED',
      isSyntheticFixture: null,
      isRealTargetExecution: false,
      isVirtualTarget: false,
      isPhysicalHardware: false,
      physicalHardwareWcetClaimed: false,
    },
    locked50msStartOracle: {
      nativeGateSha256: PINNED_NATIVE_GATE_SHA256,
      startBudgetNs: PINNED_START_BUDGET_NS,
      corroboratedVerdict: null,
      allStartCyclesIdentical: null,
    },
    verdict: 'NOT_EVALUATED',
    anomalyCategory: null,
    reason: null,
    jobs: [],
  };

  try {
    if (scope === 'physical-hardware' || scope === 'physical-hardware-attested') {
      need(
        false,
        'PROVENANCE_UNSUPPORTED_PHYSICAL_HARDWARE_SCOPE',
        'physical hardware is unverified and cannot be claimed by software flags',
      );
    }
    need(Boolean(provenance), 'UNSUPPORTED_CANDIDATE_SCOPE', String(scope));
    need(
      format === 'strict-z' || format === 'qnx-default',
      'UNSUPPORTED_TRACE_FORMAT',
      String(format),
    );
    const isDefault = format === 'qnx-default';

    // 1. Validate Plan (startBudgetNs MUST equal locked 50,000,000 ns = 50ms)
    need(
      plan &&
        typeof plan === 'object' &&
        /^[1-7][0-9a-f]{7}$/.test(String(plan.session ?? '')) &&
        Number.isSafeInteger(plan.count) &&
        plan.count >= 1 &&
        plan.count <= 128 &&
        plan.startBudgetNs === PINNED_START_BUDGET_NS &&
        Number.isSafeInteger(plan.completionBudgetNs) &&
        plan.completionBudgetNs >= PINNED_START_BUDGET_NS,
      'INVALID_CANDIDATE_PLAN',
      'expected valid session, count 1..128, startBudgetNs=50000000, completionBudgetNs>=50000000',
    );

    // 2. Parse & Validate TG43 Monotonic Userspace Ledger
    need(
      typeof ledger === 'string' &&
        ledger.length > 0 &&
        ledger.length <= 64_000 &&
        ledger.endsWith('\n') &&
        !ledger.includes('\r'),
      'MISSING_OR_MALFORMED_LEDGER',
      'ledger missing, oversized, or missing LF terminator',
    );

    const ll = ledger.trimEnd().split('\n');
    need(ll.length >= 3, 'MISSING_LEDGER_BOOKENDS', 'ledger has fewer than 3 lines');
    const headLine = ll.shift();
    const footLine = ll.pop();

    const hm =
      /^TG43 (QNX8|LINUX_SYNTHETIC_FIXTURE|LINUX_SMOKE_NO_KERNEL_TRACE) ([1-7][0-9a-f]{7}) ([1-9]\d{0,9}) ([1-9]\d{0,9}) ([1-9]\d{0,9}) ([1-9]\d{0,2})$/.exec(
        headLine ?? '',
      );
    need(Boolean(hm), 'MISSING_OR_MALFORMED_LEDGER_HEADER', String(headLine));

    const ledgerPlatform = hm[1];
    need(
      ledgerPlatform !== 'LINUX_SMOKE_NO_KERNEL_TRACE',
      'PROVENANCE_LINUX_SMOKE_HAS_NO_QNX_KERNEL_TRACE',
      'Linux smoke binary output cannot be evaluated as kernel trace evidence',
    );
    if (scope === 'qnx-virtual-capture') {
      need(
        ledgerPlatform === 'QNX8',
        'PROVENANCE_SYNTHETIC_LEDGER_REJECTED_IN_QNX_CAPTURE_MODE',
        ledgerPlatform,
      );
    } else {
      need(
        ledgerPlatform === 'LINUX_SYNTHETIC_FIXTURE',
        'PROVENANCE_REAL_QNX_LEDGER_TAG_IN_SYNTHETIC_MODE',
        ledgerPlatform,
      );
    }

    const pidStr = hm[3];
    const releaserTidStr = hm[4];
    const workerTidStr = hm[5];
    need(
      hm[2] === plan.session && Number(hm[6]) === plan.count,
      'LEDGER_SESSION_OR_COUNT_MISMATCH',
    );
    need(releaserTidStr !== workerTidStr, 'INVALID_IDENTICAL_RELEASER_AND_WORKER_TID');
    need(footLine === `END ${plan.session} ${plan.count}`, 'MISSING_LEDGER_FOOTER');

    const seenLedgerJobs = new Set();
    let prevAnchor = -1n;
    const ledgerRows = ll.map((line, idx) => {
      const m =
        /^JOB ([1-9]\d{0,2}) ([0-9a-f]{16}) (COMPLETE|SKIP) ([0-9a-f]{16}) ([0-9a-f]{16})$/.exec(
          line,
        );
      need(Boolean(m), 'MISSING_OR_MALFORMED_LEDGER_ROW', `row_${idx + 1}`);
      const jobNum = Number(m[1]);
      need(!seenLedgerJobs.has(jobNum), 'DUPLICATE_LEDGER_JOB', `job_${jobNum}`);
      seenLedgerJobs.add(jobNum);
      need(jobNum === idx + 1, 'ORDER_INVERSION_OR_MISSING_LEDGER_JOB', `expected_${idx + 1}_got_${jobNum}`);

      const release = parseHex64Strict(m[2], `job_${jobNum}_release`);
      const kind = m[3];
      const workStart = parseHex64Strict(m[4], `job_${jobNum}_workStart`);
      const complete = parseHex64Strict(m[5], `job_${jobNum}_complete`);

      need(release > prevAnchor, 'ORDER_INVERSION_LEDGER_INTERJOB_CLOCK', `job_${jobNum}`);
      if (kind === 'COMPLETE') {
        need(
          workStart >= release && complete > workStart,
          'ORDER_INVERSION_LEDGER_INTRAJOB_CLOCK',
          `job_${jobNum}`,
        );
      } else {
        need(
          workStart >= release && complete === workStart,
          'ORDER_INVERSION_SKIP_LEDGER_CLOCK',
          `job_${jobNum}`,
        );
      }
      prevAnchor = complete;
      return { job: jobNum, kind, release, workStart, complete };
    });
    need(ledgerRows.length === plan.count, 'MISSING_LEDGER_JOB_COUNT_MISMATCH');

    // 3. Parse & Validate Kernel Trace Export (strict-z or qnx-default)
    need(
      typeof trace === 'string' && trace.length > 0 && trace.length <= 8_000_000 && trace.endsWith('\n'),
      'MISSING_OR_TRUNCATED_TRACE',
    );
    const tl = trace.split(/\r?\n/);

    const readHeaderField = (key) => {
      const matches = tl
        .slice(0, 32)
        .map((l) => new RegExp(`^\\s*${key}::\\s*(.+?)\\s*$`).exec(l))
        .filter(Boolean);
      need(matches.length > 0, 'MISSING_TRACE_HEADER', key);
      need(matches.length === 1, 'DUPLICATE_TRACE_HEADER', key);
      return matches[0][1];
    };

    const sysName = readHeaderField('TRACE_SYSNAME');
    const sysRel = readHeaderField('TRACE_SYS_RELEASE');
    const cpuNum = readHeaderField('TRACE_CPU_NUM');
    const rateStr = readHeaderField('TRACE_CYCLES_PER_SEC');

    if (scope === 'qnx-virtual-capture') {
      need(sysName === 'QNX', 'PROVENANCE_SYNTHETIC_TRACE_REJECTED_IN_QNX_CAPTURE_MODE', sysName);
    } else {
      need(
        sysName === 'LINUX_FIXTURE',
        'PROVENANCE_NON_SYNTHETIC_TRACE_HEADER_IN_SYNTHETIC_MODE',
        sysName,
      );
    }
    need(
      tl[0] === 'TRACEPRINTER version 1.02' && /^8\./.test(sysRel) && cpuNum === '1',
      'UNSUPPORTED_TRACEPRINTER_HEADER',
    );
    need(/^[1-9]\d{0,11}$/.test(rateStr), 'INVALID_TRACE_CLOCK_RATE', rateStr);
    const rate = BigInt(rateStr);

    const sessionBig = BigInt(`0x${plan.session}`);
    const refUpper32 = ledgerRows[0].release >> 32n;

    const procDecls = [];
    const bufSeq = [];
    const threadEvents = [];
    const sessionMarks = [];

    for (let i = 0; i < tl.length; i += 1) {
      const l = tl[i];
      need(
        !SHORT_TS_RE.test(l),
        'MISSING_UPPER_64BIT_HEX_WIDTH',
        `line_${i + 1}`,
      );
      need(
        !/CONTROL\s*:[^\r\n]*\b(?:LOST|OVERFLOW|DROPPED|WRAP)\b|^\s*(?:warning|error|truncated)\b/i.test(
          l,
        ),
        'TRACE_LOSS_OR_DECODER_ERROR',
        `line_${i + 1}`,
      );

      let m;
      if ((m = BUFFER_RE.exec(l))) {
        need(Number(m[3]) > 0, 'EMPTY_TRACE_BUFFER', `line_${i + 1}`);
        bufSeq.push(Number(m[2]));
      }

      if (isDefault) {
        if (/\b(?:THREAD|USREVENT|PROCCREATE_NAME|CONTROL\s*:\s*BUFFER)\b/i.test(l) && /^c:/i.test(l)) {
          need(
            /^c:0x[0-9a-f]{16} CPU:00 /i.test(l),
            'MALFORMED_OR_NONZERO_CPU_ENVELOPE',
            `line_${i + 1}`,
          );
          if (/ CPU:00 THREAD\s*:/i.test(l)) {
            need(STRICT_THREAD_RE.test(l), 'MALFORMED_DEFAULT_SCHEDULER_EVENT', `line_${i + 1}`);
          }
          if (/ CPU:00 USREVENT\s*:/i.test(l)) {
            need(ANY_DEFAULT_USR_RE.test(l), 'MALFORMED_DEFAULT_USER_EVENT', `line_${i + 1}`);
          }
          if (/ CPU:00 CONTROL\s*:\s*BUFFER\b/i.test(l)) {
            need(BUFFER_RE.test(l), 'MALFORMED_DEFAULT_BUFFER_EVENT', `line_${i + 1}`);
          }
        }
        if (/\bPROCESS\s*:\s*PROCCREATE_NAME\b/i.test(l)) {
          const p = PPID_LINE_RE.exec(tl[i + 1] ?? '');
          const id = PID_LINE_RE.exec(tl[i + 2] ?? '');
          const n = NAME_LINE_RE.exec(tl[i + 3] ?? '');
          need(
            DEFAULT_DECL_RE.test(l) && p && id && n,
            'MALFORMED_DEFAULT_PROCCREATE',
            `line_${i + 1}`,
          );
          if (/^(?:\.\/)?tracegate-workload(?:-r43-candidate)?$/i.test(n[1])) {
            procDecls.push({ pid: id[1], line: i });
          }
        }
      } else if ((m = STRICT_DECL_RE.exec(l))) {
        procDecls.push({ pid: m[2], line: i });
      }

      if ((m = STRICT_THREAD_RE.exec(l)) && m[3] === pidStr && m[4] === workerTidStr) {
        const t = parseHex64Strict(m[1], `thread_line_${i + 1}`);
        if (refUpper32 > 0n) {
          need((t >> 32n) > 0n, 'MISSING_ZEROED_TRACE_UPPER_32_BITS', `line_${i + 1}`);
        }
        threadEvents.push({ t, state: m[2].toUpperCase(), line: i });
      }

      const markRe = isDefault ? DEFAULT_MARK_RE : STRICT_MARK_RE;
      if ((m = markRe.exec(l)) && BigInt(m[3]) === sessionBig) {
        const t = parseHex64Strict(m[1], `mark_line_${i + 1}`);
        if (refUpper32 > 0n) {
          need((t >> 32n) > 0n, 'MISSING_ZEROED_TRACE_UPPER_32_BITS', `line_${i + 1}`);
        }
        sessionMarks.push({
          t,
          code: Number(m[2]),
          job: Number(BigInt(m[4])),
          line: i,
        });
      }

      if (/^c:.*\b(?:USREVENT|THREAD)\b/i.test(l) && l.includes('CPU:') && !l.includes('CPU:00')) {
        need(false, 'UNEXPECTED_MULTICORE_EVENT_IN_SINGLE_VCPU_TRACE', `line_${i + 1}`);
      }
    }

    need(
      bufSeq.length > 0 && bufSeq.every((n, idx) => n === idx + 1),
      'MISSING_TRACE_BUFFER_SEQUENCE_GAP',
    );
    need(procDecls.length !== 0, 'MISSING_PROCESS_DECLARATION');
    need(procDecls.length === 1, 'DUPLICATE_PROCESS_DECLARATION');
    need(procDecls[0].pid === pidStr, 'PROCESS_DECLARATION_PID_MISMATCH');

    // 4. Bookend & Duplicate / Missing / Order-Inversion Marker Audit (160 .. 165)
    const beginMarks = sessionMarks.filter((m) => m.code === 160);
    const endMarks = sessionMarks.filter((m) => m.code === 163);
    need(beginMarks.length !== 0, 'MISSING_SESSION_BEGIN_MARKER_160');
    need(beginMarks.length === 1, 'DUPLICATE_SESSION_BEGIN_MARKER_160');
    need(endMarks.length !== 0, 'MISSING_SESSION_END_MARKER_163');
    need(endMarks.length === 1, 'DUPLICATE_SESSION_END_MARKER_163');

    const begin = beginMarks[0];
    const end = endMarks[0];
    need(
      begin.job === plan.count && end.job === plan.count,
      'BOOKEND_JOB_COUNT_MISMATCH',
    );
    need(
      begin.line > procDecls[0].line && sessionMarks[0] === begin,
      'ORDER_INVERSION_MARKER_BEFORE_BEGIN_160',
    );
    need(
      end.line > begin.line && end.t > begin.t && sessionMarks.at(-1) === end,
      'ORDER_INVERSION_MARKER_AFTER_END_163_OR_INVERTED_BOOKENDS',
    );

    // Check global monotonic clock order across all session markers and in-session scheduler events
    for (let i = 1; i < sessionMarks.length; i += 1) {
      need(
        sessionMarks[i].t >= sessionMarks[i - 1].t,
        'ORDER_INVERSION_MARKER_CLOCK_BACKWARDS',
        `mark_idx_${i}`,
      );
    }

    const inSessionThreads = threadEvents.filter((e) => e.line > begin.line && e.line < end.line);
    for (let i = 1; i < inSessionThreads.length; i += 1) {
      need(
        inSessionThreads[i].t >= inSessionThreads[i - 1].t,
        'ORDER_INVERSION_SCHEDULER_CLOCK_BACKWARDS',
        `line_${inSessionThreads[i].line + 1}`,
      );
    }

    const bodyMarks = sessionMarks.slice(1, -1);

    // Pre-scan per-job marker multiplicity & illegal combinations so missing vs duplicate vs order-inversion are diagnosed unambiguously
    const perJobMarks = new Map();
    for (let j = 1; j <= plan.count; j += 1) {
      perJobMarks.set(j, []);
    }
    for (const bm of bodyMarks) {
      need(
        bm.job >= 1 && bm.job <= plan.count,
        'INVALID_JOB_ID_IN_MARKER',
        `code_${bm.code}_job_${bm.job}`,
      );
      perJobMarks.get(bm.job).push(bm);
    }

    // Check monotonic non-decreasing job progression across bodyMarks (catches job 3 appearing before job 2!)
    for (let i = 1; i < bodyMarks.length; i += 1) {
      need(
        bodyMarks[i].job >= bodyMarks[i - 1].job,
        'ORDER_INVERSION_INTERJOB_MARKER_SEQUENCE',
        `job_${bodyMarks[i].job}_after_job_${bodyMarks[i - 1].job}`,
      );
    }

    let cursor = 0;
    let prevBoundaryMark = begin;
    const evaluatedJobs = [];

    for (const item of ledgerRows) {
      const jMarks = perJobMarks.get(item.job);
      const c161 = jMarks.filter((m) => m.code === 161).length;
      const c162 = jMarks.filter((m) => m.code === 162).length;
      const c164 = jMarks.filter((m) => m.code === 164).length;
      const c165 = jMarks.filter((m) => m.code === 165).length;

      need(c161 <= 1, 'DUPLICATE_RELEASE_MARKER_161', `job_${item.job}`);
      need(c162 <= 1, 'DUPLICATE_START_MARKER_162', `job_${item.job}`);
      need(c164 <= 1, 'DUPLICATE_SKIP_MARKER_164', `job_${item.job}`);
      need(c165 <= 1, 'DUPLICATE_COMPLETION_MARKER_165', `job_${item.job}`);
      need(!(c164 > 0 && (c162 > 0 || c165 > 0)), 'DUPLICATE_CONFLICTING_SKIP_AND_WORK_MARKERS', `job_${item.job}`);

      need(c161 === 1, 'MISSING_RELEASE_MARKER_161', `job_${item.job}`);

      if (item.kind === 'SKIP') {
        need(c164 === 1 && c162 === 0 && c165 === 0, 'MISSING_SKIP_MARKER_164', `job_${item.job}`);
        const m161 = bodyMarks[cursor++];
        const m164 = bodyMarks[cursor++];
        need(
          m161?.job === item.job &&
            m164?.job === item.job &&
            m161.code === 161 &&
            m164.code === 164 &&
            prevBoundaryMark.line < m161.line &&
            m161.line < m164.line,
          'ORDER_INVERSION_SKIP_MARKER_SEQUENCE',
          `job_${item.job}`,
        );
        need(
          prevBoundaryMark.t <= item.release &&
            item.release <= m161.t &&
            m161.t <= item.workStart &&
            item.workStart <= m164.t &&
            m164.t <= end.t,
          'ORDER_INVERSION_SKIP_CLOCK_SANDWICH',
          `job_${item.job}`,
        );

        const blocked = inSessionThreads.filter(
          (e) => e.line > prevBoundaryMark.line && e.line < m161.line,
        );
        need(
          blocked.at(-1)?.state === 'THSEM',
          'MISSING_BLOCKED_WORKER_THSEM_BOUNDARY',
          `job_${item.job}`,
        );
        const betweenSkip = inSessionThreads.filter(
          (e) => e.line > m161.line && e.line < m164.line,
        );
        need(
          betweenSkip.length === 0,
          'ORDER_INVERSION_UNEXPECTED_WORKER_RUN_DURING_SKIP',
          `job_${item.job}`,
        );

        evaluatedJobs.push({
          job: item.job,
          status: 'CONFIRMED_NO_START',
          startStatus: 'CONFIRMED_NO_START',
          completionStatus: 'CONFIRMED_NO_COMPLETION',
          crossedMonotonic32BitBoundary: false,
          startLatency: null,
          executionDuration: null,
          completionLatency: null,
        });
        prevBoundaryMark = m164;
      } else {
        // Normal COMPLETE job requires exact ordered sequence: 161 -> 162 -> 165
        need(c162 === 1, 'MISSING_START_MARKER_162', `job_${item.job}`);
        need(c165 === 1, 'MISSING_COMPLETION_MARKER_165', `job_${item.job}`);
        need(c164 === 0, 'DUPLICATE_UNEXPECTED_SKIP_MARKER_ON_COMPLETE_JOB', `job_${item.job}`);

        const m1 = bodyMarks[cursor++];
        const m2 = bodyMarks[cursor++];
        const m3 = bodyMarks[cursor++];
        need(
          m1?.job === item.job && m2?.job === item.job && m3?.job === item.job,
          'ORDER_INVERSION_INTERLEAVED_JOB_MARKERS',
          `job_${item.job}`,
        );
        need(
          m1.code === 161 && m2.code === 162 && m3.code === 165,
          'ORDER_INVERSION_INTRAJOB_MARKER_SEQUENCE',
          `job_${item.job}_got_${m1.code}->${m2.code}->${m3.code}_expected_161->162->165`,
        );
        need(
          prevBoundaryMark.line < m1.line &&
            m1.line < m2.line &&
            m2.line < m3.line &&
            m3.line < end.line,
          'ORDER_INVERSION_MARKER_LINE_SEQUENCE',
          `job_${item.job}`,
        );

        const blocked = inSessionThreads.filter(
          (e) => e.line > prevBoundaryMark.line && e.line < m1.line,
        );
        need(
          blocked.at(-1)?.state === 'THSEM',
          'MISSING_BLOCKED_WORKER_THSEM_BOUNDARY',
          `job_${item.job}`,
        );

        const startSched = inSessionThreads.filter((e) => e.line > m1.line && e.line < m2.line);
        const firstReadyIdx = startSched.findIndex((e) => e.state === 'THREADY');
        const firstRunIdx = startSched.findIndex((e) => e.state === 'THRUNNING');
        need(
          firstReadyIdx !== -1 && firstRunIdx !== -1,
          'MISSING_READY_TO_RUNNING_TRANSITION',
          `job_${item.job}`,
        );
        need(
          firstReadyIdx === 0 && firstRunIdx === 1,
          'ORDER_INVERSION_OR_AMBIGUOUS_READY_TO_RUNNING_CHAIN',
          `job_${item.job}`,
        );

        const readyEv = startSched[firstReadyIdx];
        const runEv = startSched[firstRunIdx];

        // 8-point monotonic causal sandwich check on the single ClockCycles() counter:
        // prevBoundary <= release_ledger <= m161 <= THREADY <= THRUNNING <= workStart_ledger <= m162 < m165 <= complete_ledger <= end
        need(
          prevBoundaryMark.t <= item.release &&
            item.release <= m1.t &&
            m1.t <= readyEv.t &&
            readyEv.t <= runEv.t &&
            runEv.t <= item.workStart &&
            item.workStart <= m2.t &&
            m2.t < m3.t &&
            m3.t <= item.complete &&
            item.complete <= end.t,
          'ORDER_INVERSION_MONOTONIC_CLOCK_SANDWICH',
          `job_${item.job}`,
        );

        // Exact 64-bit BigInt cycle calculations
        const startKernelCycles = runEv.t - item.release;
        const startWorkLedgerCycles = item.workStart - item.release;
        const startMarkerCycles = m2.t - item.release;

        const execKernelCycles = m3.t - runEv.t;
        const execMarkerCycles = m3.t - m2.t;
        const execLedgerCycles = item.complete - item.workStart;

        const completeKernelCycles = m3.t - item.release;
        const completeLedgerCycles = item.complete - item.release;

        // Exact cycle-level additive identity assertion
        need(
          startKernelCycles + execKernelCycles === completeKernelCycles,
          'INTERNAL_CYCLE_DECOMPOSITION_MISMATCH',
          `job_${item.job}`,
        );

        const isLateStart =
          startKernelCycles * 1_000_000_000n > BigInt(plan.startBudgetNs) * rate;
        const isLateCompletion =
          completeKernelCycles * 1_000_000_000n > BigInt(plan.completionBudgetNs) * rate;

        const startStatus = isLateStart ? 'LATE_START' : 'ON_TIME_START';
        const completionStatus = isLateCompletion ? 'LATE_COMPLETION' : 'ON_TIME_COMPLETION';
        const combinedStatus = isLateStart
          ? isLateCompletion
            ? 'LATE_START_AND_LATE_COMPLETION'
            : 'LATE_START'
          : isLateCompletion
            ? 'ON_TIME_START_LATE_COMPLETION'
            : 'ON_TIME_START_AND_COMPLETION';

        evaluatedJobs.push({
          job: item.job,
          status: combinedStatus,
          startStatus,
          completionStatus,
          crossedMonotonic32BitBoundary: (item.release >> 32n) !== (item.complete >> 32n),
          lines: {
            release161Line: m1.line + 1,
            readyLine: readyEv.line + 1,
            runLine: runEv.line + 1,
            start162Line: m2.line + 1,
            complete165Line: m3.line + 1,
          },
          startLatency: {
            kernelReleaseToRunCycles: startKernelCycles.toString(),
            kernelReleaseToRunNs: cyclesToFloorNs(startKernelCycles, rate),
            userspaceReleaseToWorkStartCycles: startWorkLedgerCycles.toString(),
            kernelReleaseToMarker162Cycles: startMarkerCycles.toString(),
          },
          executionDuration: {
            kernelRunToMarker165Cycles: execKernelCycles.toString(),
            kernelRunToMarker165Ns: cyclesToFloorNs(execKernelCycles, rate),
            marker162ToMarker165Cycles: execMarkerCycles.toString(),
            marker162ToMarker165Ns: cyclesToFloorNs(execMarkerCycles, rate),
            userspaceWorkStartToCompleteCycles: execLedgerCycles.toString(),
          },
          completionLatency: {
            kernelReleaseToMarker165Cycles: completeKernelCycles.toString(),
            kernelReleaseToMarker165Ns: cyclesToFloorNs(completeKernelCycles, rate),
            userspaceReleaseToCompleteCycles: completeLedgerCycles.toString(),
            userspaceReleaseToCompleteNs: cyclesToFloorNs(completeLedgerCycles, rate),
            additiveCycleIdentityVerified: true,
          },
        });
        prevBoundaryMark = m3;
      }
    }

    need(cursor === bodyMarks.length, 'DUPLICATE_OR_STRAY_UNCONSUMED_MARKERS');

    // 5. Cross-check against UNTOUCHED 50ms Start Oracle (native-gate.mjs) via projected TG9 start ledger
    if (crossCheckPinned50msStartOracle && (!isDefault || scope === 'qnx-virtual-capture')) {
      const tg9Platform = scope === 'qnx-virtual-capture' ? 'QNX8' : 'LINUX_FIXTURE';
      const tg9Mode = scope === 'qnx-virtual-capture' ? 'qnx-export' : 'linux-fixture';
      const projectedTg9Lines = [
        `TG9 ${tg9Platform} ${plan.session} ${pidStr} ${releaserTidStr} ${workerTidStr} ${plan.count}`,
        ...ledgerRows.map((r) => {
          const k = r.kind === 'COMPLETE' ? 'START' : 'SKIP';
          return `JOB ${r.job} ${r.release.toString(16).padStart(16, '0')} ${k} ${r.workStart.toString(16).padStart(16, '0')}`;
        }),
        `END ${plan.session} ${plan.count}`,
      ];
      const projectedTg9Ledger = `${projectedTg9Lines.join('\n')}\n`;
      const projectedPlan = {
        session: plan.session,
        count: plan.count,
        budgetNs: PINNED_START_BUDGET_NS,
      };
      const projectedTraceForStartOracle = trace.replace(
        /(name:(?:\.\/)?tracegate-workload)-r43-candidate(\s*$)/gim,
        '$1$2',
      );
      const startOracleOut = runPinned50msNativeGate(
        projectedPlan,
        projectedTg9Ledger,
        projectedTraceForStartOracle,
        tg9Mode,
        format,
      );
      need(
        startOracleOut.verdict !== 'NOT_EVALUATED',
        'PINNED_50MS_START_ORACLE_DISAGREED_NOT_EVALUATED',
        startOracleOut.reason ?? '',
      );
      for (let idx = 0; idx < evaluatedJobs.length; idx += 1) {
        const candJob = evaluatedJobs[idx];
        const origJob = startOracleOut.jobs[idx];
        need(
          origJob &&
            origJob.status === candJob.startStatus &&
            (origJob.releaseToRunCycles ?? null) ===
              (candJob.startLatency?.kernelReleaseToRunCycles ?? null),
          'PINNED_50MS_START_ORACLE_JOB_VECTOR_MISMATCH',
          `job_${idx + 1}`,
        );
      }
      baseOut.locked50msStartOracle.corroboratedVerdict = startOracleOut.verdict;
      baseOut.locked50msStartOracle.allStartCyclesIdentical = true;
    }

    const allOnTime = evaluatedJobs.every((j) => j.status === 'ON_TIME_START_AND_COMPLETION');
    baseOut.rateHz = Number(rate);
    baseOut.startBudgetNs = plan.startBudgetNs;
    baseOut.completionBudgetNs = plan.completionBudgetNs;
    baseOut.jobs = evaluatedJobs;
    baseOut.verdict = allOnTime ? 'PASS' : 'FAIL';
    baseOut.reason = allOnTime
      ? 'All planned jobs satisfied both the locked 50ms start oracle and the normal completion budget on one monotonic clock.'
      : 'Complete monotonic evidence confirms at least one late start, late completion overrun, or withheld job.';
    return baseOut;
  } catch (err) {
    const msg = String(err.message ?? err);
    const codePrefix = msg.split(':')[0];
    if (codePrefix.startsWith('MISSING_')) baseOut.anomalyCategory = 'MISSING';
    else if (codePrefix.startsWith('DUPLICATE_')) baseOut.anomalyCategory = 'DUPLICATE';
    else if (codePrefix.startsWith('ORDER_INVERSION_')) baseOut.anomalyCategory = 'ORDER_INVERSION';
    else if (codePrefix.startsWith('PROVENANCE_')) baseOut.anomalyCategory = 'PROVENANCE_VIOLATION';
    else baseOut.anomalyCategory = 'INVALID_OR_UNVERIFIED_INPUT';
    baseOut.verdict = 'NOT_EVALUATED';
    baseOut.reason = msg;
    return baseOut;
  }
}

/**
 * Evaluates a paired (trace.original wrapped + format-z.nowrap) candidate bundle, failing to
 * NOT_EVALUATED if the two traceprinter exports disagree on any reconstructed event or job vector.
 */
export function evaluateDualFormatCompletionCandidate({
  plan,
  ledger,
  traceOriginal,
  formatZNowrap,
  scope = 'qnx-virtual-capture',
  gatePath = null,
}) {
  const sync = verifySameOriginDualTraces(traceOriginal, formatZNowrap);
  if (!sync.ok) {
    return {
      schema: R43_CANDIDATE_SCHEMA,
      verdict: 'NOT_EVALUATED',
      anomalyCategory: 'CROSS_FORMAT_DIVERGENCE',
      reason: `CROSS_FORMAT_ORIGIN_MISMATCH:${sync.reason}`,
    };
  }
  const resZ = evaluateCompletionCandidate(plan, ledger, formatZNowrap, {
    scope,
    format: 'strict-z',
    gatePath,
  });
  const resDef = evaluateCompletionCandidate(plan, ledger, traceOriginal, {
    scope,
    format: 'qnx-default',
    gatePath,
    crossCheckPinned50msStartOracle: scope === 'qnx-virtual-capture',
  });

  if (
    resZ.verdict !== resDef.verdict ||
    JSON.stringify(
      resZ.jobs.map((j) => [j.job, j.status, j.startLatency, j.executionDuration, j.completionLatency]),
    ) !==
      JSON.stringify(
        resDef.jobs.map((j) => [
          j.job,
          j.status,
          j.startLatency,
          j.executionDuration,
          j.completionLatency,
        ]),
      )
  ) {
    return {
      schema: R43_CANDIDATE_SCHEMA,
      verdict: 'NOT_EVALUATED',
      anomalyCategory: 'CROSS_FORMAT_DIVERGENCE',
      reason: 'CROSS_FORMAT_COMPLETION_VECTOR_DRIFT',
    };
  }

  return {
    ...resZ,
    dualFormatSync: {
      reconstructedEventsMatched: sync.totalReconstructedEventsMatched,
      wrappedContinuationLinesObserved: sync.wrappedContinuationLinesObserved,
      qnxDefaultAndStrictZIdentical: true,
    },
  };
}

/**
 * Deterministic Synthetic Builder for R43 Candidate Tests & Offline Demo.
 * Clearly marks all generated traces/ledgers as LINUX_SYNTHETIC_FIXTURE / LINUX_FIXTURE.
 */
export function buildSyntheticR43Fixture({
  session = '43a10001',
  count = 8,
  startBudgetNs = PINNED_START_BUDGET_NS,
  completionBudgetNs = 80_000_000,
  baseCycle = 0x00000020_ffcf0000n, // crosses 2^32 boundary during run!
  ledgerPlatform = 'LINUX_SYNTHETIC_FIXTURE',
  traceSysname = 'LINUX_FIXTURE',
  scenario = 'normal',
} = {}) {
  const pid = 6201;
  const releaserTid = 1;
  const workerTid = 2;
  const hx = (v) => v.toString(16).padStart(16, '0');

  const plan = { session, count, startBudgetNs, completionBudgetNs };

  const hdr = [
    'TRACEPRINTER version 1.02',
    'TRACEPARSER LIBRARY version 1.02',
    ' -- HEADER FILE INFORMATION --',
    '     TRACE_FILE_NAME:: /dev/shmem/synthetic-r43-candidate.kev',
    '     TRACE_BOOT_DATE:: Mon Dec 14 01:30:00 2026',
    'TRACE_CYCLES_PER_SEC:: 1000000000',
    '       TRACE_CPU_NUM:: 1',
    `       TRACE_SYSNAME:: ${traceSysname}`,
    '   TRACE_SYS_RELEASE:: 8.0.0',
    ' -- KERNEL EVENTS --',
  ];

  const orig = [
    ...hdr,
    `c:0x${hx(baseCycle + 100n)} CPU:00 CONTROL         :BUFFER             sequence = 1, num_events = 96`,
    `c:0x${hx(baseCycle + 200n)} CPU:00 PROCESS         :PROCCREATE_NAME   `,
    '     ppid:1',
    `     pid:${pid}`,
    '     name:./tracegate-workload-r43-candidate',
  ];
  const nowrap = [
    ...hdr,
    `c:0x${hx(baseCycle + 100n)} CPU:00 CONTROL         :BUFFER sequence = 1, num_events = 96`,
    `c:0x${hx(baseCycle + 200n)} CPU:00 PROCESS         :PROCCREATE_NAME ppid:1 pid:${pid} name:./tracegate-workload-r43-candidate`,
  ];

  if (scenario !== 'missing_begin_160') {
    orig.push(
      `c:0x${hx(baseCycle + 300n)} CPU:00 USREVENT        :EVENT:160         , d0:0x${session} d1:${count}`,
    );
    nowrap.push(
      `c:0x${hx(baseCycle + 300n)} CPU:00 USREVENT        :EVENT:160, d0:0x${session} d1:${count}`,
    );
    if (scenario === 'duplicate_begin_160') {
      orig.push(
        `c:0x${hx(baseCycle + 310n)} CPU:00 USREVENT        :EVENT:160         , d0:0x${session} d1:${count}`,
      );
      nowrap.push(
        `c:0x${hx(baseCycle + 310n)} CPU:00 USREVENT        :EVENT:160, d0:0x${session} d1:${count}`,
      );
    }
  }

  const ledgerLines = [
    `TG43 ${ledgerPlatform} ${session} ${pid} ${releaserTid} ${workerTid} ${count}`,
  ];

  let cur = baseCycle + 50_000n;
  for (let j = 1; j <= count; j += 1) {
    if (scenario !== 'missing_thsem' || j !== 3) {
      orig.push(
        `c:0x${hx(cur)} CPU:00 THREAD          :THSEM              pid:${pid} tid:${workerTid}`,
      );
      nowrap.push(`c:0x${hx(cur)} CPU:00 THREAD          :THSEM pid:${pid} tid:${workerTid}`);
    }
    cur += 10_000n;

    const rel = cur;
    cur += 1_000n;
    const t161 = cur;

    if (scenario === 'skip_final' && j === count) {
      orig.push(
        `c:0x${hx(t161)} CPU:00 USREVENT        :EVENT:161         , d0:0x${session} d1:${j}`,
      );
      nowrap.push(`c:0x${hx(t161)} CPU:00 USREVENT        :EVENT:161, d0:0x${session} d1:${j}`);
      cur += 100_000_000n;
      const obs = cur;
      cur += 1_000n;
      orig.push(
        `c:0x${hx(cur)} CPU:00 USREVENT        :EVENT:164         , d0:0x${session} d1:${j}`,
      );
      nowrap.push(`c:0x${hx(cur)} CPU:00 USREVENT        :EVENT:164, d0:0x${session} d1:${j}`);
      if (scenario === 'conflict_skip_and_165') {
        orig.push(
          `c:0x${hx(cur + 500n)} CPU:00 USREVENT        :EVENT:165         , d0:0x${session} d1:${j}`,
        );
        nowrap.push(
          `c:0x${hx(cur + 500n)} CPU:00 USREVENT        :EVENT:165, d0:0x${session} d1:${j}`,
        );
      }
      ledgerLines.push(`JOB ${j} ${hx(rel)} SKIP ${hx(obs)} ${hx(obs)}`);
      cur += 5_000_000n;
      continue;
    }

    const startWait =
      scenario === 'late_start_final' && j === count ? 65_000_000n : 1_200_000n;
    const tReady = t161 + startWait;
    const tRun = tReady + 25_000n;
    const tWorkStart = tRun + 5_000n;
    const t162 = tWorkStart + 2_000n;

    const workBody =
      scenario === 'overrun_completion_final' && j === count ? 88_000_000n : 4_000_000n;
    const t165 =
      scenario === 'order_invert_same_ts_162_165' && j === 2 ? t162 : t162 + workBody;
    const tComplete =
      scenario === 'order_invert_ledger_complete_before_165' && j === 2
        ? t165 - 500n
        : t165 + 3_000n;

    if (scenario === 'order_invert_162_before_161' && j === 2) {
      // Emit 162 before 161!
      orig.push(
        `c:0x${hx(t161)} CPU:00 USREVENT        :EVENT:162         , d0:0x${session} d1:${j}`,
      );
      nowrap.push(`c:0x${hx(t161)} CPU:00 USREVENT        :EVENT:162, d0:0x${session} d1:${j}`);
      orig.push(
        `c:0x${hx(t162)} CPU:00 USREVENT        :EVENT:161         , d0:0x${session} d1:${j}`,
      );
      nowrap.push(`c:0x${hx(t162)} CPU:00 USREVENT        :EVENT:161, d0:0x${session} d1:${j}`);
    } else {
      if (!(scenario === 'missing_161' && j === 3)) {
        orig.push(
          `c:0x${hx(t161)} CPU:00 USREVENT        :EVENT:161         , d0:0x${session} d1:${j}`,
        );
        nowrap.push(`c:0x${hx(t161)} CPU:00 USREVENT        :EVENT:161, d0:0x${session} d1:${j}`);
      }
      if (scenario === 'duplicate_161' && j === 3) {
        orig.push(
          `c:0x${hx(t161 + 100n)} CPU:00 USREVENT        :EVENT:161         , d0:0x${session} d1:${j}`,
        );
        nowrap.push(
          `c:0x${hx(t161 + 100n)} CPU:00 USREVENT        :EVENT:161, d0:0x${session} d1:${j}`,
        );
      }
    }

    orig.push(
      `c:0x${hx(tReady)} CPU:00 THREAD          :THREADY            pid:${pid} tid:${workerTid}`,
    );
    nowrap.push(`c:0x${hx(tReady)} CPU:00 THREAD          :THREADY pid:${pid} tid:${workerTid}`);

    if (!(scenario === 'missing_thrunning' && j === 3)) {
      orig.push(
        `c:0x${hx(tRun)} CPU:00 THREAD          :THRUNNING          pid:${pid} tid:${workerTid}`,
      );
      nowrap.push(`c:0x${hx(tRun)} CPU:00 THREAD          :THRUNNING pid:${pid} tid:${workerTid}`);
    }

    if (scenario === 'order_invert_165_before_162' && j === 2) {
      // Emit completion marker 165 BEFORE start marker 162!
      orig.push(
        `c:0x${hx(t162)} CPU:00 USREVENT        :EVENT:165         , d0:0x${session} d1:${j}`,
      );
      nowrap.push(`c:0x${hx(t162)} CPU:00 USREVENT        :EVENT:165, d0:0x${session} d1:${j}`);
      orig.push(
        `c:0x${hx(t165)} CPU:00 USREVENT        :EVENT:162         , d0:0x${session} d1:${j}`,
      );
      nowrap.push(`c:0x${hx(t165)} CPU:00 USREVENT        :EVENT:162, d0:0x${session} d1:${j}`);
    } else if (scenario !== 'order_invert_162_before_161' || j !== 2) {
      if (!(scenario === 'missing_162' && j === 4)) {
        const markJobId = scenario === 'order_invert_interjob_id' && j === 2 ? 3 : j;
        orig.push(
          `c:0x${hx(t162)} CPU:00 USREVENT        :EVENT:162         , d0:0x${session} d1:${markJobId}`,
        );
        nowrap.push(
          `c:0x${hx(t162)} CPU:00 USREVENT        :EVENT:162, d0:0x${session} d1:${markJobId}`,
        );
      }
      if (scenario === 'duplicate_162' && j === 4) {
        orig.push(
          `c:0x${hx(t162 + 100n)} CPU:00 USREVENT        :EVENT:162         , d0:0x${session} d1:${j}`,
        );
        nowrap.push(
          `c:0x${hx(t162 + 100n)} CPU:00 USREVENT        :EVENT:162, d0:0x${session} d1:${j}`,
        );
      }
      if (!(scenario === 'missing_165' && j === 4)) {
        orig.push(
          `c:0x${hx(t165)} CPU:00 USREVENT        :EVENT:165         , d0:0x${session} d1:${j}`,
        );
        nowrap.push(`c:0x${hx(t165)} CPU:00 USREVENT        :EVENT:165, d0:0x${session} d1:${j}`);
      }
      if (scenario === 'duplicate_165' && j === 4) {
        orig.push(
          `c:0x${hx(t165 + 100n)} CPU:00 USREVENT        :EVENT:165         , d0:0x${session} d1:${j}`,
        );
        nowrap.push(
          `c:0x${hx(t165 + 100n)} CPU:00 USREVENT        :EVENT:165, d0:0x${session} d1:${j}`,
        );
      }
      if (scenario === 'conflict_164_on_complete' && j === 4) {
        orig.push(
          `c:0x${hx(t165 + 100n)} CPU:00 USREVENT        :EVENT:164         , d0:0x${session} d1:${j}`,
        );
        nowrap.push(
          `c:0x${hx(t165 + 100n)} CPU:00 USREVENT        :EVENT:164, d0:0x${session} d1:${j}`,
        );
      }
    } else {
      orig.push(
        `c:0x${hx(t165)} CPU:00 USREVENT        :EVENT:165         , d0:0x${session} d1:${j}`,
      );
      nowrap.push(`c:0x${hx(t165)} CPU:00 USREVENT        :EVENT:165, d0:0x${session} d1:${j}`);
    }

    if (!(scenario === 'missing_ledger_row' && j === 5)) {
      ledgerLines.push(`JOB ${j} ${hx(rel)} COMPLETE ${hx(tWorkStart)} ${hx(tComplete)}`);
    }
    if (scenario === 'duplicate_ledger_row' && j === 3) {
      ledgerLines.push(`JOB ${j} ${hx(rel)} COMPLETE ${hx(tWorkStart)} ${hx(tComplete)}`);
    }

    cur = tComplete + 15_000_000n;
  }

  if (scenario !== 'missing_end_163') {
    orig.push(
      `c:0x${hx(cur + 5_000n)} CPU:00 USREVENT        :EVENT:163         , d0:0x${session} d1:${count}`,
    );
    nowrap.push(
      `c:0x${hx(cur + 5_000n)} CPU:00 USREVENT        :EVENT:163, d0:0x${session} d1:${count}`,
    );
  }
  if (scenario === 'order_invert_165_after_end_163') {
    orig.push(
      `c:0x${hx(cur + 9_000n)} CPU:00 USREVENT        :EVENT:165         , d0:0x${session} d1:${count}`,
    );
    nowrap.push(
      `c:0x${hx(cur + 9_000n)} CPU:00 USREVENT        :EVENT:165, d0:0x${session} d1:${count}`,
    );
  }

  ledgerLines.push(`END ${session} ${count}`);

  return {
    plan,
    ledger: `${ledgerLines.join('\n')}\n`,
    traceOriginal: `${orig.join('\n')}\n`,
    formatZNowrap: `${nowrap.join('\n')}\n`,
  };
}

export function runSyntheticCompletionCandidateMatrix({ gatePath }) {
  const resolvedGate = resolve(gatePath);
  verifyPinnedNativeGate(resolvedGate);

  const cases = [
    { id: 'S1_NORMAL_START_AND_COMPLETION_WITH_64BIT_ROLLOVER', scenario: 'normal', expectedVerdict: 'PASS', expectedStartOracle: 'PASS' },
    { id: 'S2_START_ON_TIME_BUT_EXECUTION_OVERRUN_LATE_COMPLETION', scenario: 'overrun_completion_final', expectedVerdict: 'FAIL', expectedStartOracle: 'PASS' },
    { id: 'S3_DELAYED_START_EXCEEDS_50MS_ORACLE', scenario: 'late_start_final', expectedVerdict: 'FAIL', expectedStartOracle: 'FAIL' },
    { id: 'S4_WITHHELD_FINAL_JOB_SKIP', scenario: 'skip_final', expectedVerdict: 'FAIL', expectedStartOracle: 'FAIL' },
    { id: 'N1_MISSING_COMPLETION_MARKER_165', scenario: 'missing_165', expectedVerdict: 'NOT_EVALUATED', expectedAnomaly: 'MISSING' },
    { id: 'N2_MISSING_START_MARKER_162', scenario: 'missing_162', expectedVerdict: 'NOT_EVALUATED', expectedAnomaly: 'MISSING' },
    { id: 'N3_MISSING_RELEASE_MARKER_161', scenario: 'missing_161', expectedVerdict: 'NOT_EVALUATED', expectedAnomaly: 'MISSING' },
    { id: 'N4_DUPLICATE_COMPLETION_MARKER_165', scenario: 'duplicate_165', expectedVerdict: 'NOT_EVALUATED', expectedAnomaly: 'DUPLICATE' },
    { id: 'N5_DUPLICATE_START_MARKER_162', scenario: 'duplicate_162', expectedVerdict: 'NOT_EVALUATED', expectedAnomaly: 'DUPLICATE' },
    { id: 'N6_ORDER_INVERSION_165_BEFORE_162', scenario: 'order_invert_165_before_162', expectedVerdict: 'NOT_EVALUATED', expectedAnomaly: 'ORDER_INVERSION' },
    { id: 'N7_ORDER_INVERSION_162_BEFORE_161', scenario: 'order_invert_162_before_161', expectedVerdict: 'NOT_EVALUATED', expectedAnomaly: 'ORDER_INVERSION' },
    { id: 'N8_ORDER_INVERSION_LEDGER_COMPLETE_BEFORE_165', scenario: 'order_invert_ledger_complete_before_165', expectedVerdict: 'NOT_EVALUATED', expectedAnomaly: 'ORDER_INVERSION' },
  ];

  const results = cases.map((c) => {
    const fx = buildSyntheticR43Fixture({ scenario: c.scenario });
    const ev = evaluateDualFormatCompletionCandidate({
      plan: fx.plan,
      ledger: fx.ledger,
      traceOriginal: fx.traceOriginal,
      formatZNowrap: fx.formatZNowrap,
      scope: 'synthetic-fixture',
      gatePath: resolvedGate,
    });
    if (ev.verdict !== c.expectedVerdict) {
      throw new Error(`R43_SYNTHETIC_MATRIX_MISMATCH:${c.id}:expected_${c.expectedVerdict}_got_${ev.verdict}_${ev.reason}`);
    }
    if (c.expectedStartOracle && ev.locked50msStartOracle.corroboratedVerdict !== c.expectedStartOracle) {
      throw new Error(`R43_START_ORACLE_MISMATCH:${c.id}`);
    }
    if (c.expectedAnomaly && ev.anomalyCategory !== c.expectedAnomaly) {
      throw new Error(`R43_ANOMALY_CATEGORY_MISMATCH:${c.id}:expected_${c.expectedAnomaly}_got_${ev.anomalyCategory}`);
    }
    return {
      caseId: c.id,
      scenario: c.scenario,
      verdict: ev.verdict,
      pinned50msStartOracleVerdict: ev.locked50msStartOracle?.corroboratedVerdict ?? null,
      anomalyCategory: ev.anomalyCategory ?? null,
      reason: ev.reason,
      sampleJob8Metrics:
        ev.jobs.length === 8
          ? {
              status: ev.jobs[7].status,
              startLatencyNs: ev.jobs[7].startLatency?.kernelReleaseToRunNs ?? null,
              executionDurationNs: ev.jobs[7].executionDuration?.kernelRunToMarker165Ns ?? null,
              completionLatencyNs: ev.jobs[7].completionLatency?.kernelReleaseToMarker165Ns ?? null,
            }
          : null,
    };
  });

  const summaryBody = {
    schema: R43_SYNTHETIC_MATRIX_SCHEMA,
    status: 'SYNTHETIC_CANDIDATE_MATRIX_PASS',
    provenanceDisclosure: {
      executionOrigin: 'SYNTHETIC_FIXTURE__NOT_EXECUTED_ON_QNX_TARGET',
      hardwareClass: 'SYNTHETIC_HOST_MEMORY_FIXTURE',
      realQnxTargetExecutedInThisRun: false,
      virtualTargetClaimsSeparatedFromSynthetic: true,
      physicalHardwareTested: false,
      physicalHardwareWcetClaimed: false,
    },
    r42BaselineAnd50msStartOraclePreserved: {
      pinnedNativeGateSha256: PINNED_NATIVE_GATE_SHA256,
      startBudgetNs: PINNED_START_BUDGET_NS,
      completionBudgetNsInSyntheticMatrix: 80_000_000,
    },
    totalCases: results.length,
    falsePassesOnAnomaliesOrOverruns: 0,
    results,
  };

  return {
    ...summaryBody,
    matrixReportSha256: computeCanonicalObjectSha256(summaryBody),
  };
}

function escapeHtml(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function renderSyntheticCompletionMatrixHtml(matrix) {
  const rows = matrix.results
    .map((r) => {
      const m = r.sampleJob8Metrics;
      const metricsCell = m
        ? `start=<code>${escapeHtml(m.startLatencyNs !== null ? `${(m.startLatencyNs / 1e6).toFixed(3)}ms` : 'N/A')}</code> + exec=<code>${escapeHtml(m.executionDurationNs !== null ? `${(m.executionDurationNs / 1e6).toFixed(3)}ms` : 'N/A')}</code> = complete=<code>${escapeHtml(m.completionLatencyNs !== null ? `${(m.completionLatencyNs / 1e6).toFixed(3)}ms` : 'N/A')}</code>`
        : '<em>held fail-safe (no bogus latency emitted)</em>';
      return `<tr>
        <td><code>${escapeHtml(r.caseId)}</code></td>
        <td><code>${escapeHtml(r.pinned50msStartOracleVerdict ?? 'N/A (held)')}</code></td>
        <td><strong>${escapeHtml(r.verdict)}</strong>${r.anomalyCategory ? ` (<code>${escapeHtml(r.anomalyCategory)}</code>)` : ''}</td>
        <td>${metricsCell}</td>
        <td><code>${escapeHtml(r.reason)}</code></td>
      </tr>`;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TraceGate R43 Candidate — Synthetic Monotonic Completion Latency &amp; Anomaly Matrix</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 18px; line-height: 1.44; }
    main { max-width: 1280px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 20px 24px; }
    h1 { font-size: 1.24rem; margin: 0 0 8px; }
    .warn { background: #fffbeb; border-left: 6px solid #b45309; color: #78350f; padding: 10px 14px; border-radius: 6px; margin-bottom: 14px; font-size: 0.86rem; }
    table { width: 100%; border-collapse: collapse; font-size: 0.81rem; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem; }
  </style>
</head>
<body>
  <main aria-label="TraceGate R43 Candidate Synthetic Completion Matrix">
    <h1>TraceGate R43 Candidate — Monotonic Start + Execution + Completion Verification (Synthetic Only)</h1>
    <div class="warn" role="status">
      <strong>[CANDIDATE SYNTHETIC FIXTURE — NOT REAL QNX EXECUTION / NOT PHYSICAL HARDWARE]</strong><br>
      Real QNX Target Executed Here: <code>false</code> &middot; Physical Hardware Tested: <code>false</code> &middot;
      Untouched 50ms Start Oracle (<code>native-gate.mjs</code>): <code>${escapeHtml(matrix.r42BaselineAnd50msStartOraclePreserved.pinnedNativeGateSha256)}</code> &middot;
      Missing / Duplicate / Order-Inverted Markers Always Return <code>NOT_EVALUATED</code>.
    </div>
    <table>
      <thead>
        <tr>
          <th>Synthetic Case</th>
          <th>Locked 50ms Start Oracle</th>
          <th>R43 Candidate Verdict</th>
          <th>Job #8 Monotonic Decomposition (Start + Exec = Completion)</th>
          <th>Diagnostic / Anomaly Code</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  </main>
</body>
</html>
`;
}

function isExecutedAsMain(metaUrl, argv1) {
  if (!argv1) return false;
  const normDrive = (p) => p.replace(/^([A-Za-z]):/, (_, d) => `${d.toUpperCase()}:`);
  try {
    return normDrive(resolve(fileURLToPath(metaUrl))) === normDrive(resolve(argv1));
  } catch {
    return false;
  }
}

if (isExecutedAsMain(import.meta.url, process.argv[1])) {
  const here = dirname(fileURLToPath(import.meta.url));
  const args = process.argv.slice(2);
  let gatePath = join(here, 'native-gate.mjs');
  let mode = null;
  let scope = 'qnx-virtual-capture';
  let format = 'strict-z';
  let planPath = null;
  let ledgerPath = null;
  let tracePath = null;
  let nowrapPath = null;
  let outJson = null;
  let outHtml = null;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--synthetic-matrix') mode = 'synthetic-matrix';
    else if (a === '--evaluate') mode = 'evaluate';
    else if (a === '--gate' && args[i + 1]) gatePath = args[++i];
    else if (a === '--scope' && args[i + 1]) scope = args[++i];
    else if (a === '--format' && args[i + 1]) format = args[++i];
    else if (a === '--plan' && args[i + 1]) planPath = args[++i];
    else if (a === '--ledger' && args[i + 1]) ledgerPath = args[++i];
    else if (a === '--trace' && args[i + 1]) tracePath = args[++i];
    else if (a === '--nowrap-trace' && args[i + 1]) nowrapPath = args[++i];
    else if (a === '--out-json' && args[i + 1]) outJson = args[++i];
    else if (a === '--out-html' && args[i + 1]) outHtml = args[++i];
    else {
      console.error(`Unknown or incomplete option: ${a}`);
      process.exit(64);
    }
  }

  try {
    if (mode === 'synthetic-matrix') {
      const mat = runSyntheticCompletionCandidateMatrix({ gatePath });
      if (outJson) {
        const pj = resolve(outJson);
        mkdirSync(dirname(pj), { recursive: true });
        writeFileSync(pj, `${JSON.stringify(mat, null, 2)}\n`, 'utf8');
      }
      if (outHtml) {
        const ph = resolve(outHtml);
        mkdirSync(dirname(ph), { recursive: true });
        writeFileSync(ph, renderSyntheticCompletionMatrixHtml(mat), 'utf8');
      }
      console.log(JSON.stringify(mat, null, 2));
      process.exit(0);
    }

    if (mode === 'evaluate' && planPath && ledgerPath && tracePath) {
      const checkBounded = (p, max) => {
        const st = statSync(resolve(p));
        if (!st.isFile() || st.size > max) throw new Error(`Invalid input file: ${redactDisplayPath(p)}`);
        return readFileSync(resolve(p), 'utf8');
      };
      const plan = JSON.parse(checkBounded(planPath, 4096));
      const ledger = checkBounded(ledgerPath, 64_000);
      const trace = checkBounded(tracePath, 8_000_000);
      const res = nowrapPath
        ? evaluateDualFormatCompletionCandidate({
            plan,
            ledger,
            traceOriginal: trace,
            formatZNowrap: checkBounded(nowrapPath, 8_000_000),
            scope,
            gatePath,
          })
        : evaluateCompletionCandidate(plan, ledger, trace, { scope, format, gatePath });

      if (outJson) {
        const pj = resolve(outJson);
        mkdirSync(dirname(pj), { recursive: true });
        writeFileSync(pj, `${JSON.stringify(res, null, 2)}\n`, 'utf8');
      }
      console.log(JSON.stringify(res, null, 2));
      process.exit({ PASS: 0, FAIL: 1, NOT_EVALUATED: 2 }[res.verdict] ?? 2);
    }

    console.error(
      [
        'Usage:',
        '  1) Run 12-Case Synthetic Completion & Anomaly Matrix (Synthetic Only):',
        '       node r43-completion-latency-candidate.mjs --synthetic-matrix [--out-json <p>] [--out-html <p>]',
        '  2) Evaluate Local QNX 8.0 Virtual Capture (or Synthetic Fixture) Read-Only:',
        '       node r43-completion-latency-candidate.mjs --evaluate --scope <qnx-virtual-capture|synthetic-fixture> --plan <plan.r43.json> --ledger <ledger.r43.original> --trace <trace.original> [--nowrap-trace <format-z.nowrap>]',
      ].join('\n'),
    );
    process.exit(64);
  } catch (err) {
    console.error(String(err.message ?? err));
    process.exit(2);
  }
}
