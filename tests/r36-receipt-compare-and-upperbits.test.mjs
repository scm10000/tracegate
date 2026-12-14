/**
 * TraceGate R36 — Automated Regression Suite for Guest Full-Width 64-Bit Timestamp Separation,
 *                 Reproducible JSON Receipt, Judge Compare HTML, and Windows Upper-Bit Loss
 *                 Fail-Closed Protection (Zero Upper-Bit Estimation)
 * File: tests/r36-receipt-compare-and-upperbits.test.mjs
 *
 * STRICT PROVENANCE DISCLOSURE:
 *   All capture directories constructed in this test file are SYNTHETIC TEST FIXTURES built
 *   without raw QNX target captures. They do NOT represent physical hardware measurements,
 *   live demo video recordings, or official competition scores.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  mkdtempSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PINNED_BUDGET_NS,
  PINNED_NATIVE_GATE_SHA256,
  R38_RECEIPT_SCHEMA,
  buildSingleCaptureReceipt,
  computeCanonicalObjectSha256,
  renderSingleCaseCompareHtml,
  sha256Buf,
  verifyFullWidth64BitTimestampIntegrity,
  verifySavedReceiptIntegrity,
} from '../r39-host-verify-wrapper.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = dirname(HERE);
const GATE_PATH = join(ROOT, 'native-gate.mjs');
const WRAPPER_PATH = join(ROOT, 'r39-host-verify-wrapper.mjs');

const cHex = (v, padLen = 16) => v.toString(16).padStart(padLen, '0');

function writeManifestForFiles(dir, filenames) {
  const lines = filenames.map((fn) => `SHA2-256(${fn})= ${sha256Buf(readFileSync(join(dir, fn)))}`);
  writeFileSync(join(dir, 'manifest.sha256'), `${lines.join('\n')}\n`, 'utf8');
}

function lockReadOnly(dirPath) {
  for (const e of readdirSync(dirPath, { withFileTypes: true })) {
    const p = join(dirPath, e.name);
    if (e.isDirectory()) lockReadOnly(p);
    else chmodSync(p, 0o444);
  }
  chmodSync(dirPath, 0o555);
}

function unlockWritable(dirPath) {
  chmodSync(dirPath, 0o755);
  for (const e of readdirSync(dirPath, { withFileTypes: true })) {
    const p = join(dirPath, e.name);
    if (e.isDirectory()) unlockWritable(p);
    else chmodSync(p, 0o644);
  }
}

/**
 * Builds a synthetic single-case QNX-format fixture with realistic non-zero upper 32 bits
 * (e.g. 0x00000015_..., optionally crossing 2^32 to 0x00000016_...) and optional targeted
 * upper-bit corruption modes to prove fail-closed rejection without estimation.
 */
function buildSyntheticFullWidthCase(parentDir, folderName, opts = {}) {
  const dir = join(parentDir, folderName);
  mkdirSync(dir, { recursive: true });

  const session = opts.session ?? '19de1001';
  const planTxt = `{"session":"${session}","count":8,"budgetNs":50000000}\n`;
  const pid = 4812;
  const releaserTid = 1;
  const workerTid = 2;

  const baseCycle = opts.baseCycle ?? 0x00000015_10000000n;
  const includeFormatZ = opts.includeFormatZ ?? true;
  const includeControlTime = opts.includeControlTime ?? true;

  const fmtTraceTs = (ts64) => {
    if (opts.truncateTraceTo8Hex) {
      return cHex(ts64 & 0xffffffffn, 8);
    }
    if (opts.zeroTraceUpper32) {
      return cHex(ts64 & 0xffffffffn, 16);
    }
    if (opts.loseRolloverCarryAbove && ts64 >= opts.loseRolloverCarryAbove) {
      const staleUpper = (opts.loseRolloverCarryAbove - 1n) & 0xffffffff_00000000n;
      return cHex(staleUpper | (ts64 & 0xffffffffn), 16);
    }
    return cHex(ts64, 16);
  };

  const fmtLedgerTs = (ts64) => {
    if (opts.truncateLedgerTo8Hex) {
      return cHex(ts64 & 0xffffffffn, 8);
    }
    if (opts.zeroLedgerUpper32) {
      return cHex(ts64 & 0xffffffffn, 16);
    }
    return cHex(ts64, 16);
  };

  const headerLines = [
    'TRACEPRINTER version 1.02',
    'TRACEPARSER LIBRARY version 1.02',
    ' -- HEADER FILE INFORMATION --',
    `     TRACE_FILE_NAME:: /dev/shmem/${folderName}.kev`,
    '     TRACE_BOOT_DATE:: Sun Dec 13 18:00:00 2026',
    'TRACE_CYCLES_PER_SEC:: 1000000000',
    '       TRACE_CPU_NUM:: 1',
    '       TRACE_SYSNAME:: QNX',
    '   TRACE_SYS_RELEASE:: 8.0.0',
    ' -- KERNEL EVENTS --',
    `c:0x${fmtTraceTs(baseCycle + 100n)} CPU:00 CONTROL         :BUFFER             sequence = 1, num_events = 64`,
  ];

  const ctrlMsb = opts.overrideControlTimeMsb ?? (baseCycle >> 32n);
  const ctrlLsb = (baseCycle + 120n) & 0xffffffffn;

  const origLines = [...headerLines];
  const nowrapLines = [
    ...headerLines.slice(0, -1),
    `c:0x${fmtTraceTs(baseCycle + 100n)} CPU:00 CONTROL         :BUFFER sequence = 1, num_events = 64`,
  ];

  if (includeControlTime) {
    origLines.push(
      `c:0x${fmtTraceTs(baseCycle + 120n)} CPU:00 CONTROL         :TIME               msb = 0x${cHex(ctrlMsb, 8)}, lsb(offset) = 0x${cHex(ctrlLsb, 8)}`,
    );
    nowrapLines.push(
      `c:0x${fmtTraceTs(baseCycle + 120n)} CPU:00 CONTROL         :TIME msb = 0x${cHex(ctrlMsb, 8)}, lsb(offset) = 0x${cHex(ctrlLsb, 8)}`,
    );
  }

  origLines.push(
    `c:0x${fmtTraceTs(baseCycle + 200n)} CPU:00 PROCESS         :PROCCREATE_NAME   `,
    '     ppid:1',
    `     pid:${pid}`,
    '     name:./tracegate-workload',
    `c:0x${fmtTraceTs(baseCycle + 250n)} CPU:00 KER_CALL        :NANOSLEEP/14      `,
    '     rqtp:0x7f001000 rmtp:0x00000000',
    `c:0x${fmtTraceTs(baseCycle + 300n)} CPU:00 USREVENT        :EVENT:160         , d0:0x${session} d1:8`,
  );

  nowrapLines.push(
    `c:0x${fmtTraceTs(baseCycle + 200n)} CPU:00 PROCESS         :PROCCREATE_NAME ppid:1 pid:${pid} name:./tracegate-workload`,
    `c:0x${fmtTraceTs(baseCycle + 250n)} CPU:00 KER_CALL        :NANOSLEEP/14 rqtp:0x7f001000 rmtp:0x00000000`,
    `c:0x${fmtTraceTs(baseCycle + 300n)} CPU:00 USREVENT        :EVENT:160, d0:0x${session} d1:8`,
  );

  const ledgerLines = [`TG9 QNX8 ${session} ${pid} ${releaserTid} ${workerTid} 8`];
  let cur = baseCycle + 10_000n;
  const stepBetweenJobs = opts.stepBetweenJobs ?? 25_000_000n;

  for (let j = 1; j <= 8; j += 1) {
    origLines.push(
      `c:0x${fmtTraceTs(cur)} CPU:00 THREAD          :THSEM              pid:${pid} tid:${workerTid}`,
    );
    nowrapLines.push(
      `c:0x${fmtTraceTs(cur)} CPU:00 THREAD          :THSEM pid:${pid} tid:${workerTid}`,
    );
    cur += 5_000n;

    const releaseTicks = cur;
    cur += 1_000n;
    origLines.push(
      `c:0x${fmtTraceTs(cur)} CPU:00 USREVENT        :EVENT:161         , d0:0x${session} d1:${j}`,
    );
    nowrapLines.push(
      `c:0x${fmtTraceTs(cur)} CPU:00 USREVENT        :EVENT:161, d0:0x${session} d1:${j}`,
    );

    const readyDelta = opts.job8ReadyDelta && j === 8 ? opts.job8ReadyDelta : 80_000n;
    cur += readyDelta;
    const readyTicks = cur;
    origLines.push(
      `c:0x${fmtTraceTs(readyTicks)} CPU:00 THREAD          :THREADY            pid:${pid} tid:${workerTid}`,
    );
    nowrapLines.push(
      `c:0x${fmtTraceTs(readyTicks)} CPU:00 THREAD          :THREADY pid:${pid} tid:${workerTid}`,
    );

    cur += 20_000n;
    const runTicks = cur;
    origLines.push(
      `c:0x${fmtTraceTs(runTicks)} CPU:00 THREAD          :THRUNNING          pid:${pid} tid:${workerTid}`,
    );
    nowrapLines.push(
      `c:0x${fmtTraceTs(runTicks)} CPU:00 THREAD          :THRUNNING pid:${pid} tid:${workerTid}`,
    );

    cur += 5_000n;
    const firstWorkTicks = cur;
    cur += 2_000n;
    origLines.push(
      `c:0x${fmtTraceTs(cur)} CPU:00 USREVENT        :EVENT:162         , d0:0x${session} d1:${j}`,
    );
    nowrapLines.push(
      `c:0x${fmtTraceTs(cur)} CPU:00 USREVENT        :EVENT:162, d0:0x${session} d1:${j}`,
    );

    ledgerLines.push(`JOB ${j} ${fmtLedgerTs(releaseTicks)} START ${fmtLedgerTs(firstWorkTicks)}`);
    cur += stepBetweenJobs;
  }

  origLines.push(
    `c:0x${fmtTraceTs(cur + 2_000n)} CPU:00 USREVENT        :EVENT:163         , d0:0x${session} d1:8`,
  );
  nowrapLines.push(
    `c:0x${fmtTraceTs(cur + 2_000n)} CPU:00 USREVENT        :EVENT:163, d0:0x${session} d1:8`,
  );
  ledgerLines.push(`END ${session} 8`);

  writeFileSync(join(dir, 'raw.kev'), `SYNTHETIC_KEV_R36_${folderName}_${session}\n`, 'utf8');
  writeFileSync(join(dir, 'plan.json'), planTxt, 'utf8');
  writeFileSync(join(dir, 'ledger.original'), `${ledgerLines.join('\n')}\n`, 'utf8');
  writeFileSync(join(dir, 'trace.original'), `${origLines.join('\n')}\n`, 'utf8');

  const manifestFiles = ['raw.kev', 'plan.json', 'ledger.original', 'trace.original'];
  if (includeFormatZ) {
    writeFileSync(join(dir, 'format-z.nowrap'), `${nowrapLines.join('\n')}\n`, 'utf8');
    manifestFiles.push('format-z.nowrap');
  }
  writeManifestForFiles(dir, manifestFiles);
  return dir;
}

test('R36-T01 [SYNTHETIC FIXTURE — 게스트 전체 폭 64비트 타임스탬프 분리 HTML 및 재현용 JSON 영수증 검증] OS 읽기 전용 잠금 아래 동일 입력 2회 실행 시 동일한 receiptPayloadSha256을 산출하고, 게스트 Upper32_Lower32 원본 타임스탬프와 Windows 호스트 50ms 판정·합성 표식을 명확히 분리한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r36-t01-'));
  let caseDir = null;
  try {
    // Place job 8 right across 0x00000015_ffffffff -> 0x00000016_0000xxxx within 50ms budget
    // so legitimate 64-bit monotonic 2^32 carry (+1 in upper32) is exercised!
    caseDir = buildSyntheticFullWidthCase(tmp, 'redacted_host_folder_synth-rollover-pass', {
      baseCycle: 0x00000015_f5800000n,
      stepBetweenJobs: 25_200_000n,
      job8ReadyDelta: 1_500_000n, // crosses 0x16_00000000 cleanly while <= 50ms!
    });
    lockReadOnly(caseDir);

    const r1 = buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir });
    const r2 = buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir });

    // 1) Exact deterministic reproducibility of receiptPayloadSha256
    assert.equal(r1.schema, R38_RECEIPT_SCHEMA);
    assert.equal(r1.receiptPayloadSha256, r2.receiptPayloadSha256);
    assert.equal(verifySavedReceiptIntegrity(r1).ok, true);

    // 2) Automatic synthetic fixture labeling & non-overclaim prohibitions
    assert.equal(r1.provenanceBoundary.isSyntheticFixture, true);
    assert.equal(
      r1.provenanceBoundary.provenanceClass,
      'SYNTHETIC_TEST_FIXTURE__NOT_REAL_QNX_CAPTURE',
    );
    assert.ok(r1.provenanceBoundary.prohibitedClaims.includes('NO_PHYSICAL_HARDWARE_WCET_CLAIM'));
    assert.ok(r1.provenanceBoundary.prohibitedClaims.includes('NO_OFFICIAL_CONTEST_SCORE_CLAIM'));

    // 3) Guest Original Full-Width 64-Bit Evidence is cleanly separated from Windows Host Verification
    const gJobs = r1.guestOriginalEvidence.userspaceLedgerFullWidth.jobs;
    assert.equal(gJobs[0].releaseTs.upper32Hex, '0x00000015');
    assert.equal(gJobs[7].firstWorkTs.upper32Hex, '0x00000016');
    assert.equal(r1.windowsHostVerification.upperBit64Integrity.upperBitsEstimatedOrFilled, false);
    assert.equal(r1.windowsHostVerification.nativeGateVerdicts.qnxDefault.verdict, 'PASS');
    assert.equal(r1.windowsHostVerification.nativeGateVerdicts.strictZ.verdict, 'PASS');
    assert.equal(r1.windowsHostVerification.nativeGateVerdicts.budgetNs, PINNED_BUDGET_NS);
    assert.equal(r1.windowsHostVerification.tempReadOnlyFaultContrasts.length, 2);
    assert.ok(
      r1.windowsHostVerification.tempReadOnlyFaultContrasts.every(
        (c) => c.verdict === 'NOT_EVALUATED' && c.exitCode === 2,
      ),
    );

    // 4) Compare HTML contains dedicated Pane 1 (Guest 64-bit) & Pane 2 (Windows Host) & synthetic banner,
    //    and redacts parent host path tmpdir!
    const html = renderSingleCaseCompareHtml(r1);
    assert.ok(html.includes('[BADGE: QNX 8.0 GUEST PANE] Untouched Full-Width 64-Bit Evidence'));
    assert.ok(html.includes('[BADGE: WINDOWS HOST PANE] Independent 50ms Verification (Read-Only)'));
    assert.ok(html.includes('SYNTHETIC TEST FIXTURE — NOT A REAL QNX CAPTURE'));
    assert.ok(html.includes('0x00000015'));
    assert.ok(html.includes('0x00000016'));
    assert.equal(html.includes(tmp), false, 'Parent host directory path must never leak into HTML');
  } finally {
    if (caseDir) {
      try {
        unlockWritable(caseDir);
      } catch {
        // ignore
      }
    }
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R36-T02 [SYNTHETIC FIXTURE — Windows 상위 비트 소실 5종 fail-closed 차단 (추정 복원 절대 금지)] 8자리 폭 절단, trace 상위 32비트 0 소실, ledger 상위 32비트 0 소실, CONTROL:TIME msb 불일치, rollover carry 유실을 추정 복원 없이 모두 오류로 닫는다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r36-upperloss-'));
  try {
    // Failure 1: Truncated 8-hex-digit 32-bit trace timestamp (c:0xf8002710 instead of 16 hex digits)
    const f1Dir = buildSyntheticFullWidthCase(tmp, 'fail1-short-hex8', {
      truncateTraceTo8Hex: true,
    });
    assert.throws(
      () => buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir: f1Dir }),
      /FAIL_CLOSED_UPPER_BIT_LOSS:UPPER_BITS_LOST_TRUNCATED_HEX_WIDTH/,
    );

    // Failure 2: Trace upper 32 bits zeroed (0x00000000_...) while ledger has 0x00000015_...
    // (Note: includeControlTime=false here to prove cross-channel ledger check catches it independently
    //  even without CONTROL :TIME, and NEVER borrows 0x00000015 from ledger!)
    const f2Dir = buildSyntheticFullWidthCase(tmp, 'fail2-trace-upper32-zeroed', {
      baseCycle: 0x00000015_10000000n,
      includeControlTime: false,
      zeroTraceUpper32: true,
    });
    assert.throws(
      () => buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir: f2Dir }),
      /FAIL_CLOSED_UPPER_BIT_LOSS:TRACE_UPPER_32_BITS_LOST_ZEROED_VS_LEDGER/,
    );

    // Verify CLI subprocess with --write-error-receipt still exits non-zero (1) and sets upperBitsEstimatedOrFilled=false
    const errOutDir = join(tmp, 'err-receipt-out');
    const cliFail = spawnSync(
      process.execPath,
      [
        WRAPPER_PATH,
        '--single-case',
        f2Dir,
        '--write-error-receipt',
        '--demo-readonly',
        '--out-dir',
        errOutDir,
      ],
      { encoding: 'utf8', timeout: 15_000 },
    );
    assert.equal(cliFail.status, 1);
    assert.match(cliFail.stderr, /FAIL_CLOSED_UPPER_BIT_LOSS:TRACE_UPPER_32_BITS_LOST_ZEROED_VS_LEDGER/);
    const errReceipt = JSON.parse(
      readFileSync(join(errOutDir, 'r39-verification-receipt.json'), 'utf8'),
    );
    assert.equal(errReceipt.status, 'ERROR_FAIL_CLOSED');
    assert.equal(
      errReceipt.windowsHostVerification.upperBit64Integrity.upperBitsEstimatedOrFilled,
      false,
    );
    assert.throws(
      () => verifySavedReceiptIntegrity(errReceipt),
      /RECEIPT_IS_FAIL_CLOSED_ERROR:TRACE_UPPER_32_BITS_LOST_ZEROED_VS_LEDGER/,
    );

    // Failure 3: Ledger upper 32 bits zeroed (00000000_...) while trace has 0x00000015_...
    const f3Dir = buildSyntheticFullWidthCase(tmp, 'fail3-ledger-upper32-zeroed', {
      zeroLedgerUpper32: true,
    });
    assert.throws(
      () => buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir: f3Dir }),
      /FAIL_CLOSED_UPPER_BIT_LOSS:LEDGER_UPPER_32_BITS_LOST_ZEROED_VS_TRACE/,
    );

    // Failure 4: CONTROL :TIME msb = 0x00000015 while both trace and ledger were zeroed to 0x00000000
    // (Proves we NEVER splice CONTROL :TIME msb onto zeroed event timestamps!)
    const f4Dir = buildSyntheticFullWidthCase(tmp, 'fail4-control-time-msb-loss', {
      baseCycle: 0x00000000_10000000n,
      overrideControlTimeMsb: 0x00000015n,
    });
    assert.throws(
      () => buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir: f4Dir }),
      /FAIL_CLOSED_UPPER_BIT_LOSS:UPPER_32_BITS_LOST_VS_CONTROL_TIME_MSB/,
    );

    // Failure 5: Lost upper-32-bit rollover carry across 2^32 boundary
    // (0x00000015_ffffxxxx wraps to 0x00000015_0000xxxx instead of 0x00000016_0000xxxx;
    //  proves we NEVER add +2^32 carry to reconstruct!)
    const f5Dir = buildSyntheticFullWidthCase(tmp, 'fail5-lost-rollover-carry', {
      baseCycle: 0x00000015_f5800000n,
      stepBetweenJobs: 25_200_000n,
      loseRolloverCarryAbove: 0x00000016_00000000n,
    });
    assert.throws(
      () => buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir: f5Dir }),
      /FAIL_CLOSED_UPPER_BIT_LOSS:UPPER_32_BIT_CARRY_LOST_ON_ROLLOVER/,
    );

    // Failure 6: One format file on Windows lost upper 32 bits while the other retained 0x00000015
    const f6Dir = buildSyntheticFullWidthCase(tmp, 'fail6-cross-format-upper-loss');
    const badNowrap = readFileSync(join(f6Dir, 'format-z.nowrap'), 'utf8').replaceAll(
      'c:0x00000015',
      'c:0x00000000',
    );
    const checkCross = verifyFullWidth64BitTimestampIntegrity({
      planObj: JSON.parse(readFileSync(join(f6Dir, 'plan.json'), 'utf8')),
      ledgerOriginalTxt: readFileSync(join(f6Dir, 'ledger.original'), 'utf8'),
      traceOriginalTxt: readFileSync(join(f6Dir, 'trace.original'), 'utf8'),
      formatZNowrapTxt: badNowrap,
    });
    assert.equal(checkCross.ok, false);
    assert.match(checkCross.errorCode, /^CROSS_FORMAT_UPPER_32_BITS_LOST_OR_DIVERGED_AT_EVENT_/);
    assert.equal(checkCross.upperBitsEstimatedOrFilled, false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R36-T03 [SYNTHETIC FIXTURE — >2^53 64비트 상위 정밀도 영수증 보존 및 IEEE-754 Number 반올림 변조 차단]', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r36-gt53-'));
  try {
    // 0x0040_0000_0000_0001 = 2^54 + 1 (IEEE-754 double rounds 2^54 + 1 to 2^54!)
    const highBase = 0x00400000_00000001n;
    const caseDir = buildSyntheticFullWidthCase(tmp, 'synth-gt2pow53', {
      baseCycle: highBase,
    });

    const receipt = buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir });
    assert.equal(verifySavedReceiptIntegrity(receipt).ok, true);

    const j1Rel = receipt.guestOriginalEvidence.userspaceLedgerFullWidth.jobs[0].releaseTs;
    assert.equal(BigInt(j1Rel.hex64).toString(10), j1Rel.dec64);

    // Simulate a buggy Windows JSON processor that passed dec64 through JS Number(...)
    const roundedClone = structuredClone(receipt);
    const badFloatStr = String(
      Number(BigInt(roundedClone.guestOriginalEvidence.userspaceLedgerFullWidth.jobs[0].releaseTs.hex64)),
    );
    assert.notEqual(
      badFloatStr,
      roundedClone.guestOriginalEvidence.userspaceLedgerFullWidth.jobs[0].releaseTs.dec64,
    );
    roundedClone.guestOriginalEvidence.userspaceLedgerFullWidth.jobs[0].releaseTs.dec64 =
      badFloatStr;
    const { receiptPayloadSha256: _old, visibleScreenDisplayVerification: _vis, hostRuntimeMetadata, ...canon } = roundedClone;
    roundedClone.receiptPayloadSha256 = computeCanonicalObjectSha256(canon);
    roundedClone.hostRuntimeMetadata = hostRuntimeMetadata;

    assert.throws(
      () => verifySavedReceiptIntegrity(roundedClone),
      /RECEIPT_64BIT_PRECISION_OR_UPPER_BIT_LOSS:ledger_job_1_release_bigint_mismatch/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R36-T04 [SYNTHETIC FIXTURE — 단일 캡처 default-only(4파일) 지원, 게스트↔호스트 SHA 불일치, non-workload payload 1자리 변조 차단]', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r36-single-guards-'));
  try {
    // 1) Default-only 4-file pilot folder (e.g. v9-qnx-capture.sh pilot without format-z.nowrap)
    const defOnlyDir = buildSyntheticFullWidthCase(tmp, 'pilot-default-only', {
      includeFormatZ: false,
    });
    const defReceipt = buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir: defOnlyDir });
    assert.equal(defReceipt.windowsHostVerification.nativeGateVerdicts.qnxDefault.verdict, 'PASS');
    assert.equal(defReceipt.windowsHostVerification.nativeGateVerdicts.strictZ, null);
    assert.equal(
      defReceipt.windowsHostVerification.splitADualFormatFullPayload.status,
      'QNX_DEFAULT_WRAPPED_ONLY__FORMAT_Z_NOT_PRESENT',
    );

    // 2) If manifest declared format-z.nowrap (5 files) and format-z.nowrap is deleted on Windows -> fail closed!
    const missingFzDir = buildSyntheticFullWidthCase(tmp, 'missing-declared-fz', {
      includeFormatZ: true,
    });
    unlinkSync(join(missingFzDir, 'format-z.nowrap'));
    assert.throws(
      () => buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir: missingFzDir }),
      /MISSING_MANIFEST_DECLARED_ARTIFACT:format-z\.nowrap/,
    );

    // 3) 1-byte raw.kev mismatch vs guest manifest.sha256 -> fail closed!
    const shaFailDir = buildSyntheticFullWidthCase(tmp, 'sha-mismatch-raw');
    writeFileSync(join(shaFailDir, 'raw.kev'), 'SYNTHETIC_KEV_TAMPERED_ON_HOST\n', 'utf8');
    assert.throws(
      () => buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir: shaFailDir }),
      /GUEST_HOST_SHA256_MISMATCH:raw\.kev/,
    );

    // 4) Non-workload KER_CALL 1-digit payload edit even with forged manifest.sha256 -> fail closed!
    const payloadFailDir = buildSyntheticFullWidthCase(tmp, 'nonworkload-1digit');
    const fzP = join(payloadFailDir, 'format-z.nowrap');
    writeFileSync(
      fzP,
      readFileSync(fzP, 'utf8').replace('rqtp:0x7f001000', 'rqtp:0x7f001001'),
      'utf8',
    );
    writeManifestForFiles(payloadFailDir, [
      'raw.kev',
      'plan.json',
      'ledger.original',
      'trace.original',
      'format-z.nowrap',
    ]);
    assert.throws(
      () => buildSingleCaptureReceipt({ gatePath: GATE_PATH, caseDir: payloadFailDir }),
      /CROSS_FORMAT_ORIGIN_MISMATCH:CROSS_FORMAT_EVENT_PAYLOAD_MISMATCH_AT_/,
    );

    assert.equal(PINNED_NATIVE_GATE_SHA256.length, 64);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
