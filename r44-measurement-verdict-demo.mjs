/**
 * TraceGate R44 — Live Target Demo Screen Separating Monotonic Measurement from Locked 50ms Verdict
 * File: r44-measurement-verdict-demo.mjs
 *
 * Designed for One Uncut Local Demonstration Take:
 *   Stage 1: Queue Release   (t_release_ledger -> Kernel EVENT:161)
 *   Stage 2: Kernel Schedule (THREADY -> THRUNNING -> t_work_start_ledger -> Kernel EVENT:162)
 *   Stage 3: Completion      ([work body] -> Kernel EVENT:165 -> t_complete_ledger)
 *   Stage 4: Windows Audit   (Read-only 5/5 SHA-256, 1:1 dual-dump event+wrap check, 1..5 visible card)
 *
 * Key R44 Guarantees:
 *   1. Strict Measurement vs. Verdict Separation:
 *      - Measurement Layer: Pure monotonic ClockCycles() / c:0x%016c quantities (start, execution,
 *        completion, and all 3 Ledger<->Kernel marker skews) with explicit cycles / ns / 0.000000 ms units.
 *      - Verdict Layer: Locked 50ms (50,000,000 ns) dispatch-start oracle (native-gate.mjs 7765b10d...a35f)
 *        is strictly separated from the 80ms experimental completion display reference (실험 표시 전용).
 *   2. Fail-Closed Display of Unverified Values:
 *      - Any missing, negative/inverted, NaN, unit-mismatched, or unverified quantity is NEVER shown
 *        as 0, blank, or PASS; it renders an explicit FAIL_UNVERIFIED badge.
 *   3. Zero File Deletion Policy (디스크 여유 부족 대비 이전 파일 삭제 금지):
 *      - Evaluates 100% in memory (zero temp scratch files created or deleted) and refuses to delete
 *        or overwrite existing output files by default.
 */

import { existsSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatOrderedVisibleScreenCardAscii,
  formatSha12_4,
  mintEphemeralRunIdentity,
  parseAndValidateOrderedDisplayCard,
  renderOrderedVisibleScreenCardHtml,
  serializeOrderedEphemeralDisplayCard,
} from './r39-ephemeral-display-card.mjs';
import {
  PINNED_BUDGET_NS,
  assertOutputOutsideCaptureRoots,
  computeCanonicalObjectSha256,
  redactDisplayPath,
  sha256Buf,
  verifyPinnedNativeGate,
} from './r39-host-verify-wrapper.mjs';
import {
  buildSyntheticR43Fixture,
  evaluateDualFormatCompletionCandidate,
} from './r43-completion-latency-candidate.mjs';

export const R44_DEMO_REPORT_SCHEMA = 'tracegate.r44.measurement-vs-verdict-demo.v1';

const FLEX_OPENSSL_MANIFEST_RE =
  /(?:^|\n)SHA(?:2?-)?256\s*\(([^)]+)\)=\s*([a-f0-9]{64})(?=\r?\n|$)/gi;

function parseManifestSha256Flexible(manifestPath) {
  const txt = readFileSync(manifestPath, 'utf8');
  const entries = [...txt.matchAll(FLEX_OPENSSL_MANIFEST_RE)].map((m) => [
    m[1].split(/[\\/]/).pop(),
    m[2].toLowerCase(),
  ]);
  const keys = new Set(entries.map((e) => e[0]));
  if (entries.length === 0 || keys.size !== entries.length) {
    throw new Error(`Malformed manifest structure: ${manifestPath.split(/[\\/]/).pop()}`);
  }
  return Object.fromEntries(entries);
}

function escapeHtml(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/**
 * Converts a non-negative 64-bit integer cycle count at an integer clock rate (Hz) into exact
 * cycles, rounded integer nanoseconds (ns), and 6-decimal-place milliseconds (0.000000 ms = 1 ns)
 * using 100% BigInt integer arithmetic (zero IEEE-754 floating-point drift).
 */
export function formatCyclesToTimeUnits(cyclesInput, rateHzInput, fieldLabel = 'metric') {
  if (cyclesInput === null || cyclesInput === undefined || cyclesInput === '') {
    throw new Error(`FAIL_UNVERIFIED_VALUE:${fieldLabel}_is_null_or_missing`);
  }
  if (typeof cyclesInput === 'number' && !Number.isSafeInteger(cyclesInput)) {
    throw new Error(`FAIL_TIME_UNIT_OR_UNVERIFIED_VALUE:${fieldLabel}_unsafe_float_number`);
  }
  const cycStr = typeof cyclesInput === 'bigint' ? cyclesInput.toString(10) : String(cyclesInput).trim();
  if (!/^(?:0|[1-9]\d*)$/.test(cycStr)) {
    throw new Error(`FAIL_UNVERIFIED_VALUE:${fieldLabel}_invalid_non_negative_integer_cycles_${cycStr}`);
  }

  if (rateHzInput === null || rateHzInput === undefined || rateHzInput === '') {
    throw new Error(`FAIL_TIME_UNIT_CLOCK_RATE:missing_rateHz_for_${fieldLabel}`);
  }
  if (typeof rateHzInput === 'number' && !Number.isSafeInteger(rateHzInput)) {
    throw new Error(`FAIL_TIME_UNIT_CLOCK_RATE:non_integer_rateHz_for_${fieldLabel}`);
  }
  const rateStr = typeof rateHzInput === 'bigint' ? rateHzInput.toString(10) : String(rateHzInput).trim();
  if (!/^[1-9]\d{0,11}$/.test(rateStr)) {
    throw new Error(`FAIL_TIME_UNIT_CLOCK_RATE:invalid_rateHz_${rateStr}_for_${fieldLabel}`);
  }

  const cyclesBig = BigInt(cycStr);
  const rateBig = BigInt(rateStr);

  // Nearest-integer nanosecond in pure BigInt arithmetic: round(cycles * 10^9 / rate)
  const nsRoundedBig = (cyclesBig * 1_000_000_000n + rateBig / 2n) / rateBig;
  const nsFloorBig = (cyclesBig * 1_000_000_000n) / rateBig;
  const wholeMs = nsRoundedBig / 1_000_000n;
  const fracNs6 = (nsRoundedBig % 1_000_000n).toString(10).padStart(6, '0');
  const ms6 = `${wholeMs.toString(10)}.${fracNs6}`;

  return {
    verified: true,
    cycles: cycStr,
    rateHz: Number(rateBig),
    ns: Number(nsRoundedBig),
    nsExactStr: nsRoundedBig.toString(10),
    nsFloorStr: nsFloorBig.toString(10),
    ms6,
    cyclesDisplay: `${cycStr} cycles`,
    nsDisplay: `${nsRoundedBig.toString(10)} ns`,
    msDisplay: `${ms6} ms`,
  };
}

/**
 * Formats an integer nanosecond budget/threshold into explicit ns + 6-decimal ms display tokens.
 * Rejects unit-ambiguous values (e.g. passing 50 instead of 50,000,000 ns for a millisecond budget).
 */
export function formatBudgetNsToUnits(budgetNsInput, fieldLabel = 'budgetNs', minValidNs = 1_000) {
  if (typeof budgetNsInput !== 'number' || !Number.isSafeInteger(budgetNsInput) || budgetNsInput < minValidNs) {
    throw new Error(
      `FAIL_TIME_UNIT_BUDGET_AMBIGUOUS_OR_INVALID:${fieldLabel}=${String(budgetNsInput)}_expected_integer_ns_ge_${minValidNs}`,
    );
  }
  const big = BigInt(budgetNsInput);
  const wholeMs = big / 1_000_000n;
  const fracNs6 = (big % 1_000_000n).toString(10).padStart(6, '0');
  return {
    verified: true,
    ns: budgetNsInput,
    ms6: `${wholeMs}.${fracNs6}`,
    nsDisplay: `${budgetNsInput} ns`,
    msDisplay: `${wholeMs}.${fracNs6} ms`,
  };
}

/**
 * Validates that a measurement unit object has intact unit suffixes and exact cycles -> ns -> ms math.
 * Throws FAIL_UNVERIFIED_VALUE / FAIL_TIME_UNIT_* if tampered, unitless, or unverified.
 */
export function validateTimeUnitObject(unitObj, fieldLabel = 'metric') {
  if (!unitObj || unitObj.verified !== true) {
    throw new Error(`FAIL_UNVERIFIED_VALUE:${fieldLabel}_not_marked_verified`);
  }
  if (
    typeof unitObj.cyclesDisplay !== 'string' ||
    !unitObj.cyclesDisplay.endsWith(' cycles') ||
    typeof unitObj.nsDisplay !== 'string' ||
    !unitObj.nsDisplay.endsWith(' ns') ||
    typeof unitObj.msDisplay !== 'string' ||
    !unitObj.msDisplay.endsWith(' ms')
  ) {
    throw new Error(`FAIL_TIME_UNIT_LABEL_MISSING:${fieldLabel}`);
  }
  const expected = formatCyclesToTimeUnits(unitObj.cycles, unitObj.rateHz, fieldLabel);
  if (
    unitObj.nsExactStr !== expected.nsExactStr ||
    unitObj.ms6 !== expected.ms6 ||
    unitObj.cyclesDisplay !== expected.cyclesDisplay ||
    unitObj.nsDisplay !== expected.nsDisplay ||
    unitObj.msDisplay !== expected.msDisplay
  ) {
    throw new Error(`FAIL_TIME_UNIT_CONVERSION_MISMATCH:${fieldLabel}`);
  }
  return true;
}

function makeUnverifiedFailMetric(reasonCode) {
  return {
    verified: false,
    failBadge: 'FAIL_UNVERIFIED_VALUE',
    reasonCode,
    cyclesDisplay: '[FAIL: UNVERIFIED]',
    nsDisplay: '[FAIL: UNVERIFIED]',
    msDisplay: '[FAIL: UNVERIFIED]',
  };
}

function parseLedgerAndTraceLedgerKernelSkews(plan, ledgerTxt, formatZTxt, rateHz) {
  const ll = ledgerTxt.trimEnd().split('\n');
  const head = ll.shift();
  const foot = ll.pop();
  const hm =
    /^TG43 (QNX8|LINUX_SYNTHETIC_FIXTURE) ([1-7][0-9a-f]{7}) ([1-9]\d{0,9}) ([1-9]\d{0,9}) ([1-9]\d{0,9}) ([1-9]\d{0,2})$/.exec(
      head ?? '',
    );
  if (!hm || foot !== `END ${plan.session} ${plan.count}` || ll.length !== plan.count) {
    throw new Error('FAIL_UNVERIFIED_LEDGER_STRUCTURE');
  }
  const pidStr = hm[3];
  const releaserTidStr = hm[4];
  const workerTidStr = hm[5];

  const ledgerJobs = ll.map((line, idx) => {
    const m =
      /^JOB ([1-9]\d{0,2}) ([0-9a-f]{16}) (COMPLETE|SKIP) ([0-9a-f]{16}) ([0-9a-f]{16})$/.exec(
        line,
      );
    if (!m || Number(m[1]) !== idx + 1) {
      throw new Error(`FAIL_UNVERIFIED_LEDGER_ROW:job_${idx + 1}`);
    }
    return {
      job: idx + 1,
      kind: m[3],
      releaseHex: `0x${m[2].toLowerCase()}`,
      workStartHex: `0x${m[4].toLowerCase()}`,
      completeHex: `0x${m[5].toLowerCase()}`,
      release: BigInt(`0x${m[2]}`),
      workStart: BigInt(`0x${m[4]}`),
      complete: BigInt(`0x${m[5]}`),
    };
  });

  const sessionBig = BigInt(`0x${plan.session}`);
  const markRe =
    /^c:0x([0-9a-f]{16}) CPU:00 USREVENT\s*:\s*EVENT:(16[0-5]),\s*d0:(0x[0-9a-f]+|[0-9]+)\s+d1:(0x[0-9a-f]+|[0-9]+)\s*$/i;
  const marksByJob = new Map();
  for (let j = 1; j <= plan.count; j += 1) {
    marksByJob.set(j, {});
  }

  for (const line of formatZTxt.split(/\r?\n/)) {
    const m = markRe.exec(line);
    if (m && BigInt(m[3]) === sessionBig) {
      const code = Number(m[2]);
      const jobNum = Number(BigInt(m[4]));
      if (code !== 160 && code !== 163 && marksByJob.has(jobNum)) {
        marksByJob.get(jobNum)[code] = {
          hex: `0x${m[1].toLowerCase()}`,
          t: BigInt(`0x${m[1]}`),
        };
      }
    }
  }

  let maxSkewCycles = -1n;
  let maxSkewMeta = null;

  const perJobSkews = ledgerJobs.map((lj) => {
    const jm = marksByJob.get(lj.job);
    if (lj.kind === 'SKIP') {
      if (!jm[161] || !jm[164] || jm[161].t < lj.release || jm[164].t < lj.workStart) {
        throw new Error(`FAIL_UNVERIFIED_SKIP_SKEW:job_${lj.job}`);
      }
      const d161 = jm[161].t - lj.release;
      const d164 = jm[164].t - lj.workStart;
      for (const [boundary, d] of [
        ['release_ledger->EVENT:161', d161],
        ['obs_ledger->EVENT:164', d164],
      ]) {
        if (d > maxSkewCycles) {
          maxSkewCycles = d;
          maxSkewMeta = { job: lj.job, boundary };
        }
      }
      return {
        job: lj.job,
        kind: 'SKIP',
        releaseLedgerToM161: formatCyclesToTimeUnits(d161, rateHz, `job_${lj.job}_skew161`),
        workStartLedgerToM162: null,
        m165ToCompleteLedger: null,
        jobMaxSkew: formatCyclesToTimeUnits(
          d161 >= d164 ? d161 : d164,
          rateHz,
          `job_${lj.job}_maxSkew`,
        ),
      };
    }

    if (!jm[161] || !jm[162] || !jm[165]) {
      throw new Error(`FAIL_UNVERIFIED_MARKER_MISSING_FOR_SKEW:job_${lj.job}`);
    }
    const d161 = jm[161].t - lj.release;
    const d162 = jm[162].t - lj.workStart;
    const d165 = lj.complete - jm[165].t;
    if (d161 < 0n || d162 < 0n || d165 < 0n) {
      throw new Error(`FAIL_UNVERIFIED_NEGATIVE_LEDGER_KERNEL_SKEW:job_${lj.job}`);
    }

    let jMax = d161;
    let jBoundary = 'release_ledger->EVENT:161';
    if (d162 > jMax) {
      jMax = d162;
      jBoundary = 'workStart_ledger->EVENT:162';
    }
    if (d165 > jMax) {
      jMax = d165;
      jBoundary = 'EVENT:165->complete_ledger';
    }
    if (jMax > maxSkewCycles) {
      maxSkewCycles = jMax;
      maxSkewMeta = { job: lj.job, boundary: jBoundary };
    }

    return {
      job: lj.job,
      kind: 'COMPLETE',
      timestampsHex64: {
        releaseLedger: lj.releaseHex,
        kernelM161: jm[161].hex,
        workStartLedger: lj.workStartHex,
        kernelM162: jm[162].hex,
        kernelM165: jm[165].hex,
        completeLedger: lj.completeHex,
      },
      releaseLedgerToM161: formatCyclesToTimeUnits(d161, rateHz, `job_${lj.job}_skew161`),
      workStartLedgerToM162: formatCyclesToTimeUnits(d162, rateHz, `job_${lj.job}_skew162`),
      m165ToCompleteLedger: formatCyclesToTimeUnits(d165, rateHz, `job_${lj.job}_skew165`),
      jobMaxSkew: formatCyclesToTimeUnits(jMax, rateHz, `job_${lj.job}_maxSkew`),
    };
  });

  return {
    pid: Number(pidStr),
    releaserTid: Number(releaserTidStr),
    workerTid: Number(workerTidStr),
    perJobSkews,
    maxLedgerToKernelMarkerSkew: {
      ...formatCyclesToTimeUnits(maxSkewCycles, rateHz, 'maxLedgerToKernelMarkerSkew'),
      atJob: maxSkewMeta?.job ?? null,
      atBoundary: maxSkewMeta?.boundary ?? null,
    },
  };
}

/**
 * Evaluates an R43/R44 capture bundle (either from a read-only local directory or from in-memory
 * inputs) in 100% read-only / zero-temp-file mode, strictly separating Measurement from Verdict.
 */
export function buildR44MeasurementAndVerdictReport({
  gatePath,
  scope = 'qnx-virtual-capture',
  plan,
  ledgerTxt,
  traceOriginalTxt,
  formatZNowrapTxt,
  artifactShaContinuity = null,
  visibleDisplayCardTxt = null,
  requireVisibleDisplayCard = false,
  redactedSourceRef = '<IN_MEMORY_FIXTURE>',
}) {
  const resolvedGate = resolve(gatePath);
  const gateSha = verifyPinnedNativeGate(resolvedGate);

  const blockingFailures = [];
  const pushFail = (slot, code, detail) => {
    blockingFailures.push({ slot, code, detail });
  };

  // 1. Validate Plan & Budgets with Explicit Nanosecond Unit Enforcement
  let startBudgetObj = null;
  let experimentalCompletionRefObj = null;
  try {
    if (!plan || typeof plan !== 'object') {
      throw new Error('FAIL_UNVERIFIED_PLAN_MISSING');
    }
    if ('startBudgetMs' in plan || 'completionBudgetMs' in plan || 'budgetMs' in plan) {
      throw new Error('FAIL_TIME_UNIT_AMBIGUOUS_MS_KEY_IN_NS_PLAN');
    }
    startBudgetObj = formatBudgetNsToUnits(plan.startBudgetNs, 'startBudgetNs', 1_000_000);
    if (plan.startBudgetNs !== PINNED_BUDGET_NS) {
      throw new Error(`FAIL_LOCKED_50MS_ORACLE_BUDGET_DRIFT:${plan.startBudgetNs}`);
    }
    experimentalCompletionRefObj = formatBudgetNsToUnits(
      plan.completionBudgetNs,
      'completionBudgetNs',
      1_000_000,
    );
  } catch (err) {
    pushFail('Plan & Time-Unit Budgets', String(err.message ?? err), 'Plan must specify integer nanoseconds (startBudgetNs=50000000).');
  }

  // 2. Validate Optional/Required Ordered 1..5 Visible Screen Card (Layer V separated from Crypto Layer C)
  let parsedCard = null;
  if (visibleDisplayCardTxt !== null && visibleDisplayCardTxt !== undefined) {
    try {
      parsedCard = parseAndValidateOrderedDisplayCard(visibleDisplayCardTxt, 'R44_DEMO_SCREEN');
      if (plan?.session && parsedCard.sessionHex !== String(plan.session).toLowerCase()) {
        throw new Error(
          `VISIBLE_DISPLAY_SESSION_MISMATCH:card=${parsedCard.sessionHex}_vs_plan=${plan.session}`,
        );
      }
      if (artifactShaContinuity?.files?.['raw.kev']) {
        const expRaw12_4 = formatSha12_4(artifactShaContinuity.files['raw.kev'].hostSha256);
        if (parsedCard.rawKevSha12_4 !== expRaw12_4) {
          throw new Error('VISIBLE_DISPLAY_RAW_KEV_SHA_MISMATCH');
        }
      }
      if (artifactShaContinuity?.files?.['trace.original']) {
        const expOrig12_4 = formatSha12_4(artifactShaContinuity.files['trace.original'].hostSha256);
        if (parsedCard.traceOrigSha12_4 !== expOrig12_4) {
          throw new Error('VISIBLE_DISPLAY_TRACE_ORIG_SHA_MISMATCH');
        }
      }
    } catch (err) {
      pushFail('Visible 1..5 Display Card', String(err.message ?? err), 'Visible display card failed order, token, or session-binding validation.');
    }
  } else if (requireVisibleDisplayCard) {
    pushFail(
      'Visible 1..5 Display Card',
      'VISIBLE_DISPLAY_MISSING:EPHEMERAL_CARD_REQUIRED',
      'Required ephemeral-display-card.txt was not attached.',
    );
  }

  // 3. Dual-Dump Parity + Locked 50ms Start Oracle + Monotonic Completion Measurement
  let dualEval = null;
  let skewInfo = null;

  if (blockingFailures.length === 0) {
    dualEval = evaluateDualFormatCompletionCandidate({
      plan,
      ledger: ledgerTxt,
      traceOriginal: traceOriginalTxt,
      formatZNowrap: formatZNowrapTxt,
      scope,
      gatePath: resolvedGate,
    });

    if (dualEval.verdict === 'NOT_EVALUATED') {
      pushFail(
        'Monotonic Lifecycle & Dual-Dump Integrity',
        `FAIL_UNVERIFIED_EVIDENCE:${dualEval.reason}`,
        'Missing, duplicate, order-inverted, or provenance-mismatched trace/ledger evidence cannot produce verified measurements.',
      );
    } else {
      try {
        skewInfo = parseLedgerAndTraceLedgerKernelSkews(
          plan,
          ledgerTxt,
          formatZNowrapTxt,
          dualEval.rateHz,
        );
      } catch (err) {
        pushFail('Ledger<->Kernel Skew Verification', String(err.message ?? err), 'Ledger and kernel marker timestamps failed alignment check.');
      }
    }
  }

  const isSynth = scope === 'synthetic-fixture';
  const measurementVerified = blockingFailures.length === 0 && Boolean(dualEval) && Boolean(skewInfo);

  // Build Measurement Layer (NEVER fabricates values if unverified!)
  let measurementSection;
  let pipelineStages;

  if (!measurementVerified) {
    const failReason = blockingFailures[0]?.code ?? 'FAIL_UNVERIFIED';
    measurementSection = {
      layerRole: 'PURE_MONOTONIC_MEASUREMENT__SEPARATED_FROM_VERDICT',
      measurementStatus: 'FAIL_UNVERIFIED_MEASUREMENT',
      verified: false,
      clockRateHz: null,
      dualFormatDumpParity: {
        verified: false,
        failBadge: 'FAIL_UNVERIFIED_DUMP_PARITY',
        reconstructedEventsMatched: null,
        wrappedContinuationLinesObserved: null,
      },
      summaryMaximums: {
        maxKernelStartLatency: makeUnverifiedFailMetric(failReason),
        maxKernelExecutionDuration: makeUnverifiedFailMetric(failReason),
        maxKernelCompletionLatency: makeUnverifiedFailMetric(failReason),
        maxLedgerToKernelMarkerSkew: makeUnverifiedFailMetric(failReason),
      },
      perJobMeasurements: [],
    };
    pipelineStages = [
      { stage: 1, nameKo: '1. 큐 해제', nameEn: 'Queue Release', status: 'FAIL_UNVERIFIED', detail: failReason },
      { stage: 2, nameKo: '2. 스케줄', nameEn: 'Kernel Schedule', status: 'FAIL_UNVERIFIED', detail: failReason },
      { stage: 3, nameKo: '3. 완료', nameEn: 'Normal Completion', status: 'FAIL_UNVERIFIED', detail: failReason },
      { stage: 4, nameKo: '4. Windows 검수', nameEn: 'Windows Host Audit', status: 'FAIL_UNVERIFIED', detail: failReason },
    ];
  } else {
    const rateHz = dualEval.rateHz;
    let maxStartCyc = 0n;
    let maxStartJob = null;
    let maxExecCyc = 0n;
    let maxExecJob = null;
    let maxCompCyc = 0n;
    let maxCompJob = null;
    let allCompleteJobs = true;

    const perJobMeasurements = dualEval.jobs.map((j, idx) => {
      const sk = skewInfo.perJobSkews[idx];
      if (!j.startLatency || !j.executionDuration || !j.completionLatency) {
        allCompleteJobs = false;
        return {
          job: j.job,
          lifecycleKind: 'WITHHELD_SKIP_NO_EXECUTION',
          crossed32BitRollover: false,
          startLatency: makeUnverifiedFailMetric('WITHHELD_SKIP_NO_START'),
          executionDuration: makeUnverifiedFailMetric('WITHHELD_SKIP_NO_EXECUTION'),
          completionLatency: makeUnverifiedFailMetric('WITHHELD_SKIP_NO_COMPLETION'),
          markerBodyDuration: makeUnverifiedFailMetric('WITHHELD_SKIP_NO_BODY'),
          ledgerToKernelSkew: sk,
          additiveCycleIdentityVerified: false,
        };
      }

      const sCyc = BigInt(j.startLatency.kernelReleaseToRunCycles);
      const eCyc = BigInt(j.executionDuration.kernelRunToMarker165Cycles);
      const cCyc = BigInt(j.completionLatency.kernelReleaseToMarker165Cycles);
      const bCyc = BigInt(j.executionDuration.marker162ToMarker165Cycles);

      if (sCyc > maxStartCyc || maxStartJob === null) {
        maxStartCyc = sCyc;
        maxStartJob = j.job;
      }
      if (eCyc > maxExecCyc || maxExecJob === null) {
        maxExecCyc = eCyc;
        maxExecJob = j.job;
      }
      if (cCyc > maxCompCyc || maxCompJob === null) {
        maxCompCyc = cCyc;
        maxCompJob = j.job;
      }

      const startU = formatCyclesToTimeUnits(sCyc, rateHz, `job_${j.job}_start`);
      const execU = formatCyclesToTimeUnits(eCyc, rateHz, `job_${j.job}_exec`);
      const compU = formatCyclesToTimeUnits(cCyc, rateHz, `job_${j.job}_comp`);
      const bodyU = formatCyclesToTimeUnits(bCyc, rateHz, `job_${j.job}_body`);

      validateTimeUnitObject(startU, `job_${j.job}_start`);
      validateTimeUnitObject(execU, `job_${j.job}_exec`);
      validateTimeUnitObject(compU, `job_${j.job}_comp`);

      return {
        job: j.job,
        lifecycleKind: 'NORMAL_COMPLETE',
        crossed32BitRollover: j.crossedMonotonic32BitBoundary,
        startLatency: startU,
        executionDuration: execU,
        completionLatency: compU,
        markerBodyDuration: bodyU,
        ledgerToKernelSkew: sk,
        additiveCycleIdentityVerified: sCyc + eCyc === cCyc,
      };
    });

    const maxStartObj = allCompleteJobs
      ? { ...formatCyclesToTimeUnits(maxStartCyc, rateHz, 'maxStart'), atJob: maxStartJob }
      : makeUnverifiedFailMetric('INCOMPLETE_SKIP_RUN_HAS_NO_ALL_JOB_COMPLETION_MAX');
    const maxExecObj = allCompleteJobs
      ? { ...formatCyclesToTimeUnits(maxExecCyc, rateHz, 'maxExec'), atJob: maxExecJob }
      : makeUnverifiedFailMetric('INCOMPLETE_SKIP_RUN_HAS_NO_ALL_JOB_COMPLETION_MAX');
    const maxCompObj = allCompleteJobs
      ? { ...formatCyclesToTimeUnits(maxCompCyc, rateHz, 'maxComp'), atJob: maxCompJob }
      : makeUnverifiedFailMetric('INCOMPLETE_SKIP_RUN_HAS_NO_ALL_JOB_COMPLETION_MAX');

    measurementSection = {
      layerRole: 'PURE_MONOTONIC_MEASUREMENT__SEPARATED_FROM_VERDICT',
      measurementStatus: allCompleteJobs
        ? 'VERIFIED_MONOTONIC_MEASUREMENTS'
        : 'PARTIAL_SKIP_OBSERVATION__COMPLETION_NOT_APPLICABLE_ON_SKIPPED_JOB',
      verified: true,
      clockDomain: 'QNX ClockCycles() <-> tracelogger c:0x%016c single monotonic counter',
      clockRateHz: rateHz,
      processIdentity: {
        sessionHex: plan.session,
        pid: skewInfo.pid,
        releaserTid: skewInfo.releaserTid,
        workerTid: skewInfo.workerTid,
      },
      dualFormatDumpParity: {
        verified: true,
        reconstructedEventsMatched: dualEval.dualFormatSync.reconstructedEventsMatched,
        wrappedContinuationLinesObserved: dualEval.dualFormatSync.wrappedContinuationLinesObserved,
        qnxDefaultAndStrictZIdentical: true,
      },
      summaryMaximums: {
        maxKernelStartLatency: maxStartObj,
        maxKernelExecutionDuration: maxExecObj,
        maxKernelCompletionLatency: maxCompObj,
        maxLedgerToKernelMarkerSkew: skewInfo.maxLedgerToKernelMarkerSkew,
      },
      perJobMeasurements,
    };

    const shaCountTxt = artifactShaContinuity
      ? `${artifactShaContinuity.matchedCount}/${artifactShaContinuity.matchedCount} SHA-256`
      : 'in-memory fixture';

    pipelineStages = [
      {
        stage: 1,
        nameKo: '1. 큐 해제',
        nameEn: 'Queue Release (Ledger -> M161)',
        status: 'CAPTURED',
        detail: `${plan.count}/${plan.count} releases; max Ledger->M161 skew checked on single ClockCycles()`,
      },
      {
        stage: 2,
        nameKo: '2. 스케줄',
        nameEn: 'Kernel Schedule (THREADY -> THRUNNING -> M162)',
        status: 'CAPTURED',
        detail: allCompleteJobs
          ? `Max release->THRUNNING = ${maxStartObj.msDisplay} (${maxStartObj.cyclesDisplay})`
          : 'Withheld job present (CONFIRMED_NO_START)',
      },
      {
        stage: 3,
        nameKo: '3. 완료',
        nameEn: 'Normal Completion ([Work] -> M165 -> Ledger)',
        status: allCompleteJobs ? 'CAPTURED' : 'SKIP_OBSERVED',
        detail: allCompleteJobs
          ? `Max release->M165 = ${maxCompObj.msDisplay}; max Ledger<->Kernel diff = ${skewInfo.maxLedgerToKernelMarkerSkew.msDisplay}`
          : 'Withheld job skipped normal completion marker 165 by design',
      },
      {
        stage: 4,
        nameKo: '4. Windows 검수',
        nameEn: 'Read-Only Windows Inspection',
        status: 'VERIFIED_READONLY',
        detail: `${dualEval.dualFormatSync.reconstructedEventsMatched} events & ${dualEval.dualFormatSync.wrappedContinuationLinesObserved} wrap lines 1:1; ${shaCountTxt}; 0 files deleted`,
      },
    ];
  }

  // Build Verdict Layer (STRICTLY SEPARATED from Measurement Layer!)
  const startOracleVerdict = measurementVerified
    ? dualEval.locked50msStartOracle.corroboratedVerdict
    : 'NOT_EVALUATED';

  const onTimeStartCount = measurementVerified
    ? dualEval.jobs.filter((j) => j.startStatus === 'ON_TIME_START').length
    : 0;

  let expCompStatus;
  if (!measurementVerified) {
    expCompStatus = 'FAIL_UNVERIFIED_COMPLETION';
  } else if (dualEval.jobs.every((j) => j.completionStatus === 'ON_TIME_COMPLETION')) {
    expCompStatus = 'WITHIN_EXPERIMENTAL_DISPLAY_REFERENCE';
  } else {
    expCompStatus = 'EXCEEDED_OR_WITHHELD_EXPERIMENTAL_REFERENCE';
  }

  const verdictSection = {
    layerRole: 'ADJUDICATION_AND_UNVERIFIED_BOUNDARY_LAYER__SEPARATED_FROM_RAW_MEASUREMENT',
    officialLocked50msStartOracle: {
      isLockedBaselineRule: true,
      nativeGateFile: 'native-gate.mjs',
      nativeGateSha256: gateSha,
      budget: startBudgetObj ?? makeUnverifiedFailMetric('INVALID_START_BUDGET_UNIT'),
      verdict: startOracleVerdict,
      onTimeJobsSummary: measurementVerified
        ? `${onTimeStartCount}/${plan.count} ON_TIME_START (<= 50.000000 ms)`
        : 'NOT_EVALUATED (0 verified jobs)',
    },
    experimentalCompletionDisplayReference: {
      isLockedBaselineRule: false,
      isOfficialVerdict: false,
      labelKo: '실험 표시 기준 (공식 50ms 시작 판정과 분리됨)',
      referenceMarker: experimentalCompletionRefObj ?? makeUnverifiedFailMetric('INVALID_COMPLETION_REF_UNIT'),
      comparisonStatus: expCompStatus,
    },
    unverifiedScopeAndValueBadges: [
      ...blockingFailures.map((bf) => ({
        item: `Input / Metric Verification Failure (${bf.slot})`,
        badge: 'FAIL_UNVERIFIED_VALUE',
        detail: `${bf.code} — ${bf.detail}`,
      })),
      {
        item: 'Abnormal / Stress / Fault-Injection Coverage on Real QNX Target',
        badge: 'FAIL_NOT_VERIFIED_ON_SINGLE_NORMAL_VM_RUN',
        detail: isSynth
          ? 'Synthetic host fixture only; zero real QNX target execution occurred in this synthetic run.'
          : 'Single normal 1-vCPU QNX 8.0 VM run proves 1 normal capture only; fault/stress guarantees are NOT verified by 1 normal run.',
      },
      {
        item: 'Physical Embedded Hardware Board & Physical WCET',
        badge: 'FAIL_NOT_VERIFIED_PHYSICAL_HARDWARE',
        detail: 'QEMU TCG 1-vCPU virtual guest only; physical hardware interrupt/DMA/cache WCET is unverified and never claimed.',
      },
      {
        item: 'Official Hackathon Judging Score or Public Submission',
        badge: 'FAIL_NOT_OFFICIAL_SCORE_OR_SUBMISSION',
        detail: 'Private local verification only; no official contest score, public release, or external submission exists.',
      },
    ],
  };

  const reportBody = {
    schema: R44_DEMO_REPORT_SCHEMA,
    overallDemoStatus: !measurementVerified
      ? 'FAIL_CLOSED_UNVERIFIED_INPUT_OR_UNIT'
      : startOracleVerdict === 'PASS'
        ? 'MEASUREMENT_AND_50MS_START_VERDICT_SEPARATELY_VERIFIED'
        : 'MEASUREMENT_VERIFIED__50MS_START_ORACLE_FAIL',
    provenance: {
      scope,
      isSyntheticFixture: isSynth,
      isVirtualQnxTarget: !isSynth,
      isPhysicalHardware: false,
      redactedSourceRef,
      noPriorFilesDeletedPolicy: {
        enforced: true,
        tempFilesCreatedCount: 0,
        filesDeletedCount: 0,
      },
    },
    visibleScreenDisplayLayer: parsedCard
      ? {
          present: true,
          separatedFromCryptographicHashes: true,
          card: parsedCard,
        }
      : {
          present: false,
          separatedFromCryptographicHashes: true,
          card: null,
        },
    artifactShaContinuity,
    pipelineStages,
    measurementSection,
    verdictSection,
  };

  return {
    ...reportBody,
    reportSha256: computeCanonicalObjectSha256(reportBody),
  };
}

/**
 * Inspects a local capture directory on Windows/Linux in 100% READ-ONLY & ZERO-DELETE mode.
 */
export function inspectR44CaptureDirectoryReadOnly({
  gatePath,
  caseDir,
  nowrapDir = null,
  displayCardPath = null,
  requireVisibleDisplayCard = false,
  forceSyntheticScope = false,
}) {
  const resolvedCase = resolve(caseDir);
  const resolvedNowrap = nowrapDir ? resolve(nowrapDir) : resolvedCase;
  if (!existsSync(resolvedCase) || !lstatSync(resolvedCase).isDirectory()) {
    throw new Error(`MISSING_CAPTURE_DIRECTORY:${redactDisplayPath(resolvedCase)}`);
  }

  const planFile = existsSync(join(resolvedCase, 'plan.r43.json'))
    ? join(resolvedCase, 'plan.r43.json')
    : join(resolvedCase, 'plan.json');
  const ledgerFile = existsSync(join(resolvedCase, 'ledger.r43.original'))
    ? join(resolvedCase, 'ledger.r43.original')
    : join(resolvedCase, 'ledger.original');
  const rawFile = join(resolvedCase, 'raw.kev');
  const origFile = join(resolvedCase, 'trace.original');
  const fzFile = join(resolvedNowrap, 'format-z.nowrap');
  const manifestFile = join(resolvedCase, 'manifest.sha256');

  for (const req of [rawFile, planFile, ledgerFile, origFile, fzFile, manifestFile]) {
    if (!existsSync(req)) {
      throw new Error(`MISSING_REQUIRED_CAPTURE_FILE:${req.split(/[\\/]/).pop()}`);
    }
  }

  const manifest = parseManifestSha256Flexible(manifestFile);
  const diskFiles = {
    'raw.kev': rawFile,
    [planFile.split(/[\\/]/).pop()]: planFile,
    [ledgerFile.split(/[\\/]/).pop()]: ledgerFile,
    'trace.original': origFile,
    'format-z.nowrap': fzFile,
  };

  const shaEntries = {};
  for (const [label, absPath] of Object.entries(diskFiles)) {
    const hostSha = sha256Buf(readFileSync(absPath));
    const guestSha = manifest[label];
    if (!guestSha || guestSha !== hostSha) {
      throw new Error(`GUEST_HOST_SHA256_MISMATCH:${label}`);
    }
    shaEntries[label] = { guestSha256: guestSha, hostSha256: hostSha, match: true };
  }

  const rawPrefix = readFileSync(rawFile).subarray(0, 64).toString('utf8');
  const planObj = JSON.parse(readFileSync(planFile, 'utf8'));
  const ledgerTxt = readFileSync(ledgerFile, 'utf8');
  const traceOriginalTxt = readFileSync(origFile, 'utf8');
  const formatZNowrapTxt = readFileSync(fzFile, 'utf8');

  const isSynth =
    forceSyntheticScope ||
    rawPrefix.startsWith('SYNTHETIC_KEV_') ||
    /^TG43 LINUX_SYNTHETIC_FIXTURE\b/.test(ledgerTxt) ||
    /TRACE_SYSNAME::\s*LINUX_FIXTURE\b/.test(traceOriginalTxt);

  const effCardPath = displayCardPath
    ? resolve(displayCardPath)
    : existsSync(join(resolvedCase, 'ephemeral-display-card.txt'))
      ? join(resolvedCase, 'ephemeral-display-card.txt')
      : null;
  const cardTxt = effCardPath && existsSync(effCardPath) ? readFileSync(effCardPath, 'utf8') : null;

  return buildR44MeasurementAndVerdictReport({
    gatePath,
    scope: isSynth ? 'synthetic-fixture' : 'qnx-virtual-capture',
    plan: planObj,
    ledgerTxt,
    traceOriginalTxt,
    formatZNowrapTxt,
    artifactShaContinuity: {
      allMatched: true,
      matchedCount: Object.keys(shaEntries).length,
      files: shaEntries,
    },
    visibleDisplayCardTxt: cardTxt,
    requireVisibleDisplayCard,
    redactedSourceRef: redactDisplayPath(resolvedCase),
  });
}

export function formatR44TerminalCueSheet(report) {
  const m = report.measurementSection;
  const v = report.verdictSection;
  const provBanner = report.provenance.isSyntheticFixture
    ? '[BADGE: SYNTHETIC TEST FIXTURE — NOT REAL QNX TARGET EXECUTION]'
    : '[BADGE: QNX 8.0 1-vCPU VIRTUAL TARGET — 1 NORMAL RUN ONLY | NOT PHYSICAL HW]';

  const cardBlock = report.visibleScreenDisplayLayer.present
    ? [
        formatOrderedVisibleScreenCardAscii(
          report.visibleScreenDisplayLayer.card,
          'R44 WINDOWS HOST INSPECTION SCREEN',
        ),
      ]
    : ['[VISIBLE 1..5 CARD]: NOT ATTACHED'];

  const stageLines = report.pipelineStages.map(
    (s) => `  [${s.status.padEnd(17)}] ${s.nameKo} (${s.nameEn}): ${s.detail}`,
  );

  const maxS = m.summaryMaximums.maxKernelStartLatency;
  const maxE = m.summaryMaximums.maxKernelExecutionDuration;
  const maxC = m.summaryMaximums.maxKernelCompletionLatency;
  const maxK = m.summaryMaximums.maxLedgerToKernelMarkerSkew;

  return [
    '========================================================================================',
    ` TraceGate R44 — Uncut 4-Stage Demo: Measurement vs. Verdict Separation (${report.overallDemoStatus})`,
    ` ${provBanner}`,
    '========================================================================================',
    ...cardBlock,
    '[4-STAGE UNCUT PIPELINE: QUEUE RELEASE -> SCHEDULE -> COMPLETION -> WINDOWS AUDIT]',
    ...stageLines,
    '[LEFT PANE — PURE MONOTONIC MEASUREMENT (ClockCycles() <-> c:0x%016c, NO VERDICT CLAIM)]',
    `  Dual-Dump Parity          : ${m.dualFormatDumpParity.verified ? `${m.dualFormatDumpParity.reconstructedEventsMatched} events & ${m.dualFormatDumpParity.wrappedContinuationLinesObserved} wrap lines matched 1:1` : m.dualFormatDumpParity.failBadge}`,
    `  Max Kernel Start Latency  : ${maxS.msDisplay} (${maxS.nsDisplay} | ${maxS.cyclesDisplay})`,
    `  Max Execution Duration    : ${maxE.msDisplay} (${maxE.nsDisplay} | ${maxE.cyclesDisplay})`,
    `  Max Completion Latency    : ${maxC.msDisplay} (${maxC.nsDisplay} | ${maxC.cyclesDisplay})`,
    `  Max Ledger<->Kernel Diff  : ${maxK.msDisplay} (${maxK.nsDisplay} | ${maxK.cyclesDisplay})`,
    '[RIGHT PANE — ADJUDICATION & FAIL-CLOSED UNVERIFIED BOUNDARIES]',
    `  Locked 50ms Start Oracle  : ${v.officialLocked50msStartOracle.verdict} (${v.officialLocked50msStartOracle.onTimeJobsSummary}) [native-gate 7765b10d..a35f]`,
    `  Experimental Completion   : ${v.experimentalCompletionDisplayReference.comparisonStatus} (Ref: ${v.experimentalCompletionDisplayReference.referenceMarker.msDisplay} — 실험 표시 전용, 공식 판정 아님)`,
    `  No-Delete Policy          : tempFilesCreated=0, filesDeleted=0 (prior files untouched)`,
    '========================================================================================',
  ].join('\n');
}

export function renderR44LiveDemoHtml(report) {
  const isSynth = report.provenance.isSyntheticFixture;
  const m = report.measurementSection;
  const v = report.verdictSection;
  const failed = report.overallDemoStatus === 'FAIL_CLOSED_UNVERIFIED_INPUT_OR_UNIT';

  const topPillStyle = isSynth
    ? 'background:#fef3c7;color:#78350f;border:2px solid #b45309;'
    : 'background:#dbeafe;color:#1e3a8a;border:2px solid #1d4ed8;';
  const topPillText = isSynth
    ? '[BADGE: SYNTHETIC TEST FIXTURE — NOT REAL QNX EXECUTION / NOT PHYSICAL HARDWARE]'
    : '[BADGE: QNX 8.0 1-vCPU VIRTUAL TARGET — 1 NORMAL RUN ONLY | NOT FAULT-COVERED | NOT PHYSICAL HW]';

  const stageCards = report.pipelineStages
    .map((s) => {
      const stStyle = s.status.startsWith('FAIL')
        ? 'border:2px solid #b91c1c;background:#fef2f2;color:#7f1d1d;'
        : 'border:2px solid #0f172a;background:#f8fafc;color:#0f172a;';
      return `<div class="stage-card" data-pipeline-stage="${escapeHtml(s.stage)}" style="${stStyle}">
        <div style="font-size:0.75rem;font-weight:800;text-transform:uppercase;">${escapeHtml(s.status)}</div>
        <div style="font-size:0.95rem;font-weight:800;margin:2px 0;">${escapeHtml(s.nameKo)}</div>
        <div style="font-size:0.76rem;color:#334155;margin-bottom:4px;">${escapeHtml(s.nameEn)}</div>
        <div style="font-size:0.78rem;"><code>${escapeHtml(s.detail)}</code></div>
      </div>`;
    })
    .join('\n');

  const fmtMetricCell = (u, fieldLabel = 'metric_cell') => {
    if (!u || u.verified !== true) {
      return `<span data-unverified-badge="FAIL_UNVERIFIED_VALUE" style="display:inline-block;padding:2px 6px;border-radius:4px;background:#fee2e2;color:#991b1b;border:1px solid #b91c1c;font-weight:800;">FAIL_UNVERIFIED (${escapeHtml(u?.reasonCode ?? 'MISSING')})</span>`;
    }
    try {
      validateTimeUnitObject(u, fieldLabel);
    } catch (err) {
      return `<span data-unverified-badge="FAIL_UNVERIFIED_VALUE" style="display:inline-block;padding:2px 6px;border-radius:4px;background:#fee2e2;color:#991b1b;border:1px solid #b91c1c;font-weight:800;">FAIL_UNVERIFIED (${escapeHtml(err.message ?? err)})</span>`;
    }
    return `<strong>${escapeHtml(u.msDisplay)}</strong><br><span style="font-size:0.74rem;color:#475569;"><code>${escapeHtml(u.nsDisplay)}</code> &middot; <code>${escapeHtml(u.cyclesDisplay)}</code></span>`;
  };

  const fmtSkewToken = (labelHtml, u, fieldLabel) => {
    if (!u || u.verified !== true) {
      return `<span data-unverified-badge="FAIL_UNVERIFIED_VALUE" style="color:#991b1b;font-weight:800;">${labelHtml}=FAIL_UNVERIFIED</span>`;
    }
    try {
      validateTimeUnitObject(u, fieldLabel);
      return `<code>${labelHtml}=${escapeHtml(u.msDisplay)}</code>`;
    } catch {
      return `<span data-unverified-badge="FAIL_UNVERIFIED_VALUE" style="color:#991b1b;font-weight:800;">${labelHtml}=FAIL_UNVERIFIED</span>`;
    }
  };

  const jobRows = m.perJobMeasurements
    .map((j) => {
      const sk = j.ledgerToKernelSkew;
      const skCell =
        sk && sk.kind === 'COMPLETE'
          ? `${fmtSkewToken('&delta;161', sk.releaseLedgerToM161, `j${j.job}_d161`)}<br>${fmtSkewToken('&delta;162', sk.workStartLedgerToM162, `j${j.job}_d162`)}<br>${fmtSkewToken('&delta;165', sk.m165ToCompleteLedger, `j${j.job}_d165`)}`
          : '<span data-unverified-badge="SKIP_OR_UNVERIFIED" style="color:#991b1b;font-weight:700;">WITHHELD / NO_COMPLETION</span>';
      return `<tr>
        <td style="text-align:right;font-weight:800;">J${escapeHtml(j.job)}</td>
        <td>${fmtMetricCell(j.startLatency, `j${j.job}_start`)}</td>
        <td>${fmtMetricCell(j.executionDuration, `j${j.job}_exec`)}</td>
        <td>${fmtMetricCell(j.completionLatency, `j${j.job}_comp`)}</td>
        <td>${skCell}</td>
        <td>${j.additiveCycleIdentityVerified ? '<strong style="color:#0d652d;">start+exec == comp</strong>' : '<strong style="color:#b91c1c;">FAIL / N/A</strong>'}</td>
      </tr>`;
    })
    .join('\n');

  const unverifiedRows = v.unverifiedScopeAndValueBadges
    .map(
      (u) => `<tr>
        <td><strong>${escapeHtml(u.item)}</strong></td>
        <td><span data-fail-badge="${escapeHtml(u.badge)}" style="display:inline-block;padding:2px 7px;border-radius:4px;background:#fee2e2;color:#991b1b;border:1px solid #b91c1c;font-weight:800;font-size:0.75rem;">${escapeHtml(u.badge)}</span></td>
        <td>${escapeHtml(u.detail)}</td>
      </tr>`,
    )
    .join('\n');

  const startVerdictStyle =
    v.officialLocked50msStartOracle.verdict === 'PASS'
      ? 'background:#dcfce7;color:#14532d;border:2px solid #15803d;'
      : 'background:#fee2e2;color:#991b1b;border:2px solid #b91c1c;';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TraceGate R44 — Measurement vs. Verdict Separation (Uncut 4-Stage Target Demo)</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f1f5f9; color: #0f172a; margin: 0; padding: 16px; line-height: 1.42; }
    main { max-width: 1360px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 18px 22px; }
    h1 { font-size: 1.24rem; margin: 0 0 8px; }
    h2 { font-size: 1.0rem; margin: 0 0 8px; padding-bottom: 4px; border-bottom: 2px solid #e2e8f0; }
    h3 { font-size: 0.9rem; margin: 12px 0 6px; }
    .pill-row { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
    .pill { padding: 4px 10px; border-radius: 5px; font-size: 0.77rem; font-weight: 800; }
    .cue-bar { border: 1px solid #94a3b8; background: #f8fafc; border-radius: 7px; padding: 8px 12px; margin-bottom: 12px; font-size: 0.79rem; }
    .stage-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 14px; }
    @media (max-width: 1024px) { .stage-grid { grid-template-columns: 1fr 1fr; } }
    .stage-card { border-radius: 8px; padding: 10px 12px; }
    .split-2 { display: grid; grid-template-columns: 1.25fr 0.95fr; gap: 16px; align-items: start; }
    @media (max-width: 1100px) { .split-2 { grid-template-columns: 1fr; } }
    .pane-measure { border: 2px solid #0369a1; border-radius: 8px; padding: 14px; background: #f8fcff; }
    .pane-verdict { border: 2px solid #334155; border-radius: 8px; padding: 14px; background: #f8fafc; }
    table { width: 100%; border-collapse: collapse; font-size: 0.8rem; background: #ffffff; margin-bottom: 8px; }
    th, td { border: 1px solid #cbd5e1; padding: 5px 7px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 700; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.76rem; }
  </style>
</head>
<body>
  <main aria-label="TraceGate R44 Measurement vs Verdict Separation Screen">
    <h1>TraceGate R44 — Uncut 4-Stage Target Demo: Monotonic Measurement vs. Locked 50ms Verdict</h1>
    <div class="pill-row">
      <span class="pill" data-provenance-pill="origin" style="${topPillStyle}">${escapeHtml(topPillText)}</span>
      <span class="pill" style="background:#e0f2fe;color:#075985;border:1px solid #0369a1;">[SEPARATION: MEASUREMENT != VERDICT]</span>
      <span class="pill" style="background:#f1f5f9;color:#1e293b;border:1px solid #64748b;">[NO-DELETE POLICY: 0 PRIOR FILES DELETED]</span>
    </div>

    <div class="cue-bar" data-role="uncut-single-take-cue">
      <strong>Uncut Single-Take Cue (중간 편집 없는 1회 연속 시연):</strong>
      <code>0:00–0:25</code> QNX 8.0 Guest (큐 해제 &rarr; 스케줄 &rarr; 완료 + Rows <code>1..5</code>)
      &rarr; <code>0:25–0:50</code> Windows Read-Only Inspection (<code>5/5</code> SHA-256 + <code>1:1</code> dual-dump + Ledger&harr;Kernel &amp; Time Units)
      &rarr; <code>0:50–1:10</code> Measurement vs. Locked <code>50ms</code> Start Verdict vs. <code>80ms</code> Experimental Display &amp; Unverified Fail Badges.
    </div>

    ${renderOrderedVisibleScreenCardHtml(report.visibleScreenDisplayLayer.card, {
      sideTitle: 'R44 WINDOWS HOST INSPECTION SCREEN',
    })}

    <section aria-label="4-Stage Uncut Pipeline">
      <div class="stage-grid">${stageCards}</div>
    </section>

    <div class="split-2">
      <section class="pane-measure" data-role="measurement-layer" aria-label="Pure Monotonic Measurement Pane">
        <h2>1. Measurement Layer (측정 계층 — <code>ClockCycles()</code> &harr; <code>c:0x%016c</code>, No Verdict Claim)</h2>
        <table>
          <tbody>
            <tr>
              <th style="width:34%;">Clock Rate &amp; Dual-Dump Parity</th>
              <td>
                ${
                  failed
                    ? '<span data-unverified-badge="FAIL_UNVERIFIED_CLOCK_OR_PARITY" style="color:#991b1b;font-weight:800;">FAIL_UNVERIFIED_CLOCK_OR_PARITY</span>'
                    : `<code>TRACE_CYCLES_PER_SEC = ${escapeHtml(m.clockRateHz)} Hz</code> &middot; <strong>${escapeHtml(m.dualFormatDumpParity.reconstructedEventsMatched)}</strong> reconstructed events &amp; <strong>${escapeHtml(m.dualFormatDumpParity.wrappedContinuationLinesObserved)}</strong> wrapped continuation lines matched <code>1:1</code>`
                }
              </td>
            </tr>
            <tr>
              <th>Max Kernel Start (<code>rel&rarr;RUN</code>)</th>
              <td>${fmtMetricCell(m.summaryMaximums.maxKernelStartLatency, 'summary_max_start')}</td>
            </tr>
            <tr>
              <th>Max Execution (<code>RUN&rarr;M165</code>)</th>
              <td>${fmtMetricCell(m.summaryMaximums.maxKernelExecutionDuration, 'summary_max_exec')}</td>
            </tr>
            <tr>
              <th>Max Completion (<code>rel&rarr;M165</code>)</th>
              <td>${fmtMetricCell(m.summaryMaximums.maxKernelCompletionLatency, 'summary_max_comp')}</td>
            </tr>
            <tr>
              <th>Max Ledger&harr;Kernel Diff</th>
              <td>
                ${fmtMetricCell(m.summaryMaximums.maxLedgerToKernelMarkerSkew, 'summary_max_skew')}
                ${
                  m.summaryMaximums.maxLedgerToKernelMarkerSkew?.atBoundary
                    ? `<br><span style="font-size:0.75rem;color:#334155;">Observed at Job #${escapeHtml(m.summaryMaximums.maxLedgerToKernelMarkerSkew.atJob)} (<code>${escapeHtml(m.summaryMaximums.maxLedgerToKernelMarkerSkew.atBoundary)}</code>)</span>`
                    : ''
                }
              </td>
            </tr>
          </tbody>
        </table>

        <h3>Per-Job Monotonic Lifecycle &amp; Ledger&harr;Kernel Marker Alignment</h3>
        <table>
          <thead>
            <tr>
              <th>Job</th>
              <th>Start (<code>rel&rarr;RUN</code>)</th>
              <th>Execution (<code>RUN&rarr;165</code>)</th>
              <th>Completion (<code>rel&rarr;165</code>)</th>
              <th>Ledger&harr;Kernel Skews</th>
              <th>Cycle Identity</th>
            </tr>
          </thead>
          <tbody>${jobRows || '<tr><td colspan="6"><strong style="color:#991b1b;">FAIL_UNVERIFIED_MEASUREMENT — No verified per-job values rendered</strong></td></tr>'}</tbody>
        </table>
      </section>

      <section class="pane-verdict" data-role="verdict-layer" aria-label="Separated Verdict and Fail-Closed Unverified Pane">
        <h2>2. Verdict &amp; Unverified Fail-Display Layer (판정 및 미검증 실패 표시 계층)</h2>

        <div style="padding:10px 12px;border-radius:6px;margin-bottom:10px;${startVerdictStyle}" data-verdict-kind="locked-50ms-start-oracle">
          <div style="font-size:0.74rem;font-weight:800;text-transform:uppercase;">Official Locked Start Oracle (<code>native-gate.mjs</code> <code>7765b10d..a35f</code>)</div>
          <div style="font-size:1.05rem;font-weight:800;margin:3px 0;">Start Verdict: ${escapeHtml(v.officialLocked50msStartOracle.verdict)} &mdash; ${escapeHtml(v.officialLocked50msStartOracle.onTimeJobsSummary)}</div>
          <div style="font-size:0.78rem;">Locked Budget: <code>${escapeHtml(v.officialLocked50msStartOracle.budget.msDisplay)}</code> (<code>${escapeHtml(v.officialLocked50msStartOracle.budget.nsDisplay ?? '[FAIL: UNVERIFIED]')}</code>)</div>
        </div>

        <div style="padding:10px 12px;border-radius:6px;margin-bottom:12px;background:#fffbeb;border:2px dashed #b45309;color:#78350f;" data-verdict-kind="experimental-completion-display">
          <div style="font-size:0.74rem;font-weight:800;text-transform:uppercase;">Experimental Display Reference ONLY (${escapeHtml(v.experimentalCompletionDisplayReference.labelKo)})</div>
          <div style="font-size:0.92rem;font-weight:800;margin:3px 0;">Status: <code>${escapeHtml(v.experimentalCompletionDisplayReference.comparisonStatus)}</code></div>
          <div style="font-size:0.78rem;">Experimental Marker: <code>${escapeHtml(v.experimentalCompletionDisplayReference.referenceMarker.msDisplay)}</code> &middot; <code>isOfficialVerdict = false</code></div>
        </div>

        <h3>Unverified Values &amp; Out-of-Scope Claims (Explicit Fail Badges)</h3>
        <table>
          <thead>
            <tr>
              <th style="width:32%;">Item / Boundary</th>
              <th style="width:26%;">Fail / Non-Claim Badge</th>
              <th style="width:42%;">Explicit Reason</th>
            </tr>
          </thead>
          <tbody>${unverifiedRows}</tbody>
        </table>
      </section>
    </div>
  </main>
</body>
</html>
`;
}

function assertNonDestructiveWritePath(targetPath, allowOverwrite = false) {
  if (!targetPath) return;
  const resolved = resolve(targetPath);
  if (!allowOverwrite && existsSync(resolved)) {
    throw new Error(
      `NO_DELETE_NO_OVERWRITE_GUARD:refusing_to_overwrite_existing_file_${redactDisplayPath(resolved)}`,
    );
  }
}

/**
 * Generates synthetic R44 demonstration artifacts (normal + unverified-failure contrast) without
 * touching or deleting any existing files.
 */
export function buildSyntheticR44PreviewBundle({ gatePath }) {
  const fx = buildSyntheticR43Fixture({
    session: '44a10001',
    scenario: 'normal',
    completionBudgetNs: 80_000_000,
  });
  const rawSha = sha256Buf('SYNTHETIC_KEV_R44_PREVIEW\n');
  const origSha = sha256Buf(fx.traceOriginal);
  const id = mintEphemeralRunIdentity(fx.plan.session);
  const cardTxt = serializeOrderedEphemeralDisplayCard({
    runId: id.runId,
    ephemeralRandomValue: id.ephemeralRandomValue,
    sessionHex: fx.plan.session,
    rawKevSha256: rawSha,
    traceOriginalSha256: origSha,
  });

  const normalReport = buildR44MeasurementAndVerdictReport({
    gatePath,
    scope: 'synthetic-fixture',
    plan: fx.plan,
    ledgerTxt: fx.ledger,
    traceOriginalTxt: fx.traceOriginal,
    formatZNowrapTxt: fx.formatZNowrap,
    artifactShaContinuity: {
      allMatched: true,
      matchedCount: 5,
      files: {
        'raw.kev': { guestSha256: rawSha, hostSha256: rawSha, match: true },
        'plan.r43.json': { guestSha256: sha256Buf(JSON.stringify(fx.plan)), hostSha256: sha256Buf(JSON.stringify(fx.plan)), match: true },
        'ledger.r43.original': { guestSha256: sha256Buf(fx.ledger), hostSha256: sha256Buf(fx.ledger), match: true },
        'trace.original': { guestSha256: origSha, hostSha256: origSha, match: true },
        'format-z.nowrap': { guestSha256: sha256Buf(fx.formatZNowrap), hostSha256: sha256Buf(fx.formatZNowrap), match: true },
      },
    },
    visibleDisplayCardTxt: cardTxt,
    requireVisibleDisplayCard: true,
    redactedSourceRef: '<SYNTHETIC_FIXTURE>/r44-preview-normal',
  });

  const missingCompFx = buildSyntheticR43Fixture({
    session: '44a10002',
    scenario: 'missing_165',
    completionBudgetNs: 80_000_000,
  });
  const unverifiedFailReport = buildR44MeasurementAndVerdictReport({
    gatePath,
    scope: 'synthetic-fixture',
    plan: missingCompFx.plan,
    ledgerTxt: missingCompFx.ledger,
    traceOriginalTxt: missingCompFx.traceOriginal,
    formatZNowrapTxt: missingCompFx.formatZNowrap,
    redactedSourceRef: '<SYNTHETIC_FIXTURE>/r44-preview-missing-165',
  });

  return { normalReport, unverifiedFailReport };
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
  let caseDir = null;
  let nowrapDir = null;
  let displayCardPath = null;
  let requireVisibleDisplay = false;
  let syntheticPreview = false;
  let allowOverwrite = false;
  let strictExit = false;
  let outDir = null;
  let outJson = null;
  let outHtml = null;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--gate' && args[i + 1]) gatePath = args[++i];
    else if (a === '--case-dir' && args[i + 1]) caseDir = args[++i];
    else if (a === '--nowrap-dir' && args[i + 1]) nowrapDir = args[++i];
    else if (a === '--display-card' && args[i + 1]) displayCardPath = args[++i];
    else if (a === '--require-visible-display') requireVisibleDisplay = true;
    else if (a === '--synthetic-preview') syntheticPreview = true;
    else if (a === '--overwrite-current-report-only') allowOverwrite = true;
    else if (a === '--strict-exit') strictExit = true;
    else if (a === '--out-dir' && args[i + 1]) outDir = args[++i];
    else if (a === '--out-json' && args[i + 1]) outJson = args[++i];
    else if (a === '--out-html' && args[i + 1]) outHtml = args[++i];
    else {
      console.error(`Unknown or incomplete option: ${a}`);
      process.exit(64);
    }
  }

  try {
    if (!caseDir && !syntheticPreview) {
      console.error(
        [
          'Usage (Zero File Deletion / Read-Only):',
          '  1) Inspect Local QNX 8.0 1-vCPU Virtual Capture for Uncut 4-Stage Demo:',
          '       node r44-measurement-verdict-demo.mjs --case-dir <D:\\path\\cam_r44_run1> --require-visible-display [--out-dir <newDir>]',
          '  2) Generate Synthetic Preview (Clearly Marked Synthetic, No QNX Target Claimed):',
          '       node r44-measurement-verdict-demo.mjs --synthetic-preview [--out-dir <newDir>]',
        ].join('\n'),
      );
      process.exit(64);
    }

    const baseOut = outDir
      ? resolve(outDir)
      : join(tmpdir(), `tracegate-r44-demo-${Date.now()}`);

    if ((outDir || !outJson) && !outJson) outJson = join(baseOut, 'r44-live-target-demo-report.json');
    if ((outDir || !outHtml) && !outHtml) outHtml = join(baseOut, 'r44-live-target-demo-screen.html');

    const protectedRoots = caseDir ? [{ captureRoot: caseDir, nowrapRoot: nowrapDir }] : [];
    assertOutputOutsideCaptureRoots(outJson, protectedRoots);
    assertOutputOutsideCaptureRoots(outHtml, protectedRoots);
    assertNonDestructiveWritePath(outJson, allowOverwrite);
    assertNonDestructiveWritePath(outHtml, allowOverwrite);

    const report = syntheticPreview
      ? buildSyntheticR44PreviewBundle({ gatePath }).normalReport
      : inspectR44CaptureDirectoryReadOnly({
          gatePath,
          caseDir,
          nowrapDir,
          displayCardPath,
          requireVisibleDisplayCard: requireVisibleDisplay,
        });

    mkdirSync(dirname(resolve(outJson)), { recursive: true });
    mkdirSync(dirname(resolve(outHtml)), { recursive: true });
    writeFileSync(resolve(outJson), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
    writeFileSync(resolve(outHtml), renderR44LiveDemoHtml(report), 'utf8');

    console.error(formatR44TerminalCueSheet(report));
    console.log(
      JSON.stringify(
        {
          schema: report.schema,
          overallDemoStatus: report.overallDemoStatus,
          isSyntheticFixture: report.provenance.isSyntheticFixture,
          locked50msStartVerdict: report.verdictSection.officialLocked50msStartOracle.verdict,
          experimentalCompletionDisplay:
            report.verdictSection.experimentalCompletionDisplayReference.comparisonStatus,
          filesDeletedCount: 0,
          outJson: resolve(outJson),
          outHtml: resolve(outHtml),
        },
        null,
        2,
      ),
    );

    if (strictExit && report.overallDemoStatus === 'FAIL_CLOSED_UNVERIFIED_INPUT_OR_UNIT') {
      process.exit(2);
    }
    process.exit(0);
  } catch (err) {
    console.error(String(err.message ?? err));
    process.exit(2);
  }
}
