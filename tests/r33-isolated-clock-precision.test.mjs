/**
 * TraceGate R33/R36 — Strictly Isolated Synthetic 32-Bit Upper-Word Loss, Single Full-Wrap Aliasing
 *                     (+48 vs +4,294,967,344 cycles), and 64-Bit Integer Precision (> 2^53) Suite
 * File: tests/r33-isolated-clock-precision.test.mjs
 *
 * STRICT EPISTEMIC BOUNDARY (SYNTHETIC FIXTURES — NOT REAL QNX CAPTURES):
 *   1. In the 50 real QNX captures (230 measured release -> RUNNING pairs), 2 delayed pairs
 *      (delay-3 and delay-5 job #8: 305,905,665 and 305,895,156 cycles) legitimately crossed a
 *      32-bit lower-word boundary under intact monotonic 64-bit timestamps.
 *   2. The 3 tests in this file are 100% ISOLATED SYNTHETIC FAILURE-MODE PROOFS against
 *      byte-identical native-gate.mjs (7765b10d...) and do NOT claim physical hardware WCET,
 *      live demo footage, or official competition scores.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { gate } from '../native-gate.mjs';

const TWO_POW_32 = 4294967296n;
const TWO_POW_54 = 18014398509481984n;

const cHex = (v) => v.toString(16).padStart(16, '0');

function buildIsolated2JobInput({
  baseCycle,
  job1ReleaseToRunCycles,
  job2ReleaseToRunCycles,
  stripTraceUpper32Bits = false,
}) {
  const session = '19de9001';
  const pid = 777;
  const releaserTid = 1;
  const workerTid = 2;
  const plan = { session, count: 2, budgetNs: 50000000 };

  const fmtTraceTs = (full64) =>
    stripTraceUpper32Bits ? cHex(full64 & 0xffffffffn) : cHex(full64);

  const traceLines = [
    'TRACEPRINTER version 1.02',
    ' -- HEADER FILE INFORMATION --',
    '     TRACE_FILE_NAME:: /dev/shmem/isolated_clock_test.kev',
    '     TRACE_BOOT_DATE:: Sun Dec 13 00:00:00 2026',
    'TRACE_CYCLES_PER_SEC:: 1000000000',
    '       TRACE_CPU_NUM:: 1',
    '       TRACE_SYSNAME:: QNX',
    '   TRACE_SYS_RELEASE:: 8.0.0',
    ' -- KERNEL EVENTS --',
    `c:0x${fmtTraceTs(baseCycle + 10n)} CPU:00 CONTROL :BUFFER sequence = 1, num_events = 24`,
    `c:0x${fmtTraceTs(baseCycle + 20n)} CPU:00 PROCESS :PROCCREATE_NAME ppid:1 pid:${pid} name:./tracegate-workload`,
    `c:0x${fmtTraceTs(baseCycle + 30n)} CPU:00 USREVENT :EVENT:160, d0:0x${session} d1:2`,
  ];

  const ledgerLines = [`TG9 QNX8 ${session} ${pid} ${releaserTid} ${workerTid} 2`];
  const deltas = [job1ReleaseToRunCycles, job2ReleaseToRunCycles];

  let cur = baseCycle + 100n;
  for (let i = 0; i < 2; i += 1) {
    const jobNum = i + 1;
    traceLines.push(`c:0x${fmtTraceTs(cur)} CPU:00 THREAD :THSEM pid:${pid} tid:${workerTid}`);
    cur += 10n;
    const release = cur;
    cur += 10n;
    const m161 = cur;
    traceLines.push(
      `c:0x${fmtTraceTs(m161)} CPU:00 USREVENT :EVENT:161, d0:0x${session} d1:${jobNum}`,
    );

    const run = release + deltas[i];
    const ready = run - 8n >= m161 ? run - 8n : m161;
    traceLines.push(
      `c:0x${fmtTraceTs(ready)} CPU:00 THREAD :THREADY pid:${pid} tid:${workerTid}`,
    );
    traceLines.push(
      `c:0x${fmtTraceTs(run)} CPU:00 THREAD :THRUNNING pid:${pid} tid:${workerTid}`,
    );

    const firstWork = run + 4n;
    const m162 = firstWork + 4n;
    traceLines.push(
      `c:0x${fmtTraceTs(m162)} CPU:00 USREVENT :EVENT:162, d0:0x${session} d1:${jobNum}`,
    );
    ledgerLines.push(`JOB ${jobNum} ${cHex(release)} START ${cHex(firstWork)}`);
    cur = m162 + 100n;
  }

  traceLines.push(`c:0x${fmtTraceTs(cur + 10n)} CPU:00 USREVENT :EVENT:163, d0:0x${session} d1:2`);
  ledgerLines.push(`END ${session} 2`);

  return {
    plan,
    ledger: `${ledgerLines.join('\n')}\n`,
    trace: `${traceLines.join('\n')}\n`,
  };
}

test('ISO-CLOCK-01 [SYNTHETIC FIXTURE — 32비트 저위 워드 랩 / 상위 워드 유실 격리 검증]', () => {
  const crossBoundaryBase = 0xffffff00n;
  const full64 = buildIsolated2JobInput({
    baseCycle: crossBoundaryBase,
    job1ReleaseToRunCycles: 48n,
    job2ReleaseToRunCycles: 64n,
    stripTraceUpper32Bits: false,
  });
  const resFull64 = gate(full64.plan, full64.ledger, full64.trace, 'qnx-export', 'strict-z');
  assert.equal(resFull64.verdict, 'PASS');

  const lostUpper32 = buildIsolated2JobInput({
    baseCycle: crossBoundaryBase,
    job1ReleaseToRunCycles: 48n,
    job2ReleaseToRunCycles: 64n,
    stripTraceUpper32Bits: true,
  });
  const resLostUpper = gate(
    lostUpper32.plan,
    lostUpper32.ledger,
    lostUpper32.trace,
    'qnx-export',
    'strict-z',
  );
  assert.equal(resLostUpper.verdict, 'NOT_EVALUATED');
});

test('ISO-CLOCK-02 [SYNTHETIC FIXTURE — 단 하나의 full wrap 차이 (+48 대 +4,294,967,344 cycles)]', () => {
  const shortDelta = 48n;
  const oneFullWrapDelta = TWO_POW_32 + 48n;
  const casePlus48 = buildIsolated2JobInput({
    baseCycle: 0x10000n,
    job1ReleaseToRunCycles: shortDelta,
    job2ReleaseToRunCycles: shortDelta,
  });
  assert.equal(
    gate(casePlus48.plan, casePlus48.ledger, casePlus48.trace, 'qnx-export', 'strict-z').verdict,
    'PASS',
  );

  const casePlusFullWrap = buildIsolated2JobInput({
    baseCycle: 0x10000n,
    job1ReleaseToRunCycles: shortDelta,
    job2ReleaseToRunCycles: oneFullWrapDelta,
  });
  const outWrap = gate(
    casePlusFullWrap.plan,
    casePlusFullWrap.ledger,
    casePlusFullWrap.trace,
    'qnx-export',
    'strict-z',
  );
  assert.equal(outWrap.verdict, 'FAIL');
  assert.equal(outWrap.jobs[1].releaseToRunCycles, '4294967344');
});

test('ISO-CLOCK-03 [SYNTHETIC FIXTURE — 64비트 정수 정밀도 (> Number.MAX_SAFE_INTEGER)]', () => {
  const releaseTarget = TWO_POW_54 + 1n;
  const overByOneCycle = 50000001n;
  const highPrecisionCase = buildIsolated2JobInput({
    baseCycle: releaseTarget - 110n,
    job1ReleaseToRunCycles: overByOneCycle,
    job2ReleaseToRunCycles: 1000n,
  });
  const outPrec = gate(
    highPrecisionCase.plan,
    highPrecisionCase.ledger,
    highPrecisionCase.trace,
    'qnx-export',
    'strict-z',
  );
  assert.equal(outPrec.verdict, 'FAIL');
  assert.equal(outPrec.jobs[0].releaseToRunCycles, '50000001');
});
