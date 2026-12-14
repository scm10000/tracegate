/**
 * TraceGate R34/R36 — Full-Event Name + Payload Dual-Format Verification, Normalization Guards,
 *                     Windows Drive-Letter CLI & Read-Only Non-Mutation Regression Suite
 * File: tests/r34-full-payload-and-win-cli.test.mjs
 *
 * STRICT PROVENANCE DISCLOSURE:
 *   Wave directories constructed inside R34-T01..R34-T04 are SYNTHETIC TEST FIXTURES (separately
 *   labeled from the offline audit of attached measured-reference.json). They are NOT physical
 *   hardware measurements, live demo recordings, or official competition scores.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  cpSync,
  mkdtempSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PINNED_NATIVE_GATE_SHA256,
  assertOutputOutsideCaptureRoots,
  auditMeasuredReferenceFile,
  isPathInsideRoot,
  normalizeTraceprinterDisplayBody,
  parseCliArgs,
  parseWaveCliSpec,
  renderAccessibleHtmlReport,
  sha256Buf,
  verifyCaptureWaves,
  verifyPinnedNativeGate,
  verifySameOriginDualTraces,
} from '../r39-host-verify-wrapper.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = dirname(HERE);
const GATE_PATH = join(ROOT, 'native-gate.mjs');
const WRAPPER_PATH = join(ROOT, 'r39-host-verify-wrapper.mjs');
const REF_PATH = join(ROOT, 'measured-reference.json');

const KIND_DIGIT = { normal: '1', delay: '2', skipped: '3', truncated: '4', no_ledger: '5' };

function refreshCaseManifest(caseDir) {
  const names = ['raw.kev', 'plan.json', 'ledger.original', 'trace.original', 'format-z.nowrap'];
  const lines = names.map((n) => `SHA2-256(${n})= ${sha256Buf(readFileSync(join(caseDir, n)))}`);
  writeFileSync(join(caseDir, 'manifest.sha256'), `${lines.join('\n')}\n`, 'utf8');
}

function writeSyntheticCaseDir(parentDir, kind, rep, waveSalt = 1, opts = {}) {
  const caseName = `${kind}-${rep}`;
  const dir = join(parentDir, caseName);
  mkdirSync(dir, { recursive: true });

  const session = `19de${KIND_DIGIT[kind]}00${rep}`;
  const planTxt = `{"session":"${session}","count":8,"budgetNs":50000000}\n`;
  const pid = 4000 + waveSalt * 100 + rep;
  const bgPid = 99;
  const releaserTid = 1;
  const workerTid = 2;

  const baseCycle =
    opts.baseCycleOverride ?? BigInt(waveSalt) * 10_000_000n + BigInt(rep) * 1_000_000n;
  const cHex = (v) => v.toString(16).padStart(16, '0');

  const headerLines = [
    'TRACEPRINTER version 1.02',
    'TRACEPARSER LIBRARY version 1.02',
    ' -- HEADER FILE INFORMATION --',
    `     TRACE_FILE_NAME:: /dev/shmem/${caseName}-w${waveSalt}.kev`,
    `     TRACE_BOOT_DATE:: Sun Dec 13 0${waveSalt}:00:00 2026`,
    'TRACE_CYCLES_PER_SEC:: 1000000000',
    '       TRACE_CPU_NUM:: 1',
    '       TRACE_SYSNAME:: QNX',
    '   TRACE_SYS_RELEASE:: 8.0.0',
    ' -- KERNEL EVENTS --',
  ];

  const origLines = [
    ...headerLines,
    `c:0x${cHex(baseCycle + 100n)} CPU:00 CONTROL         :BUFFER             sequence = 1, num_events = 64`,
    `c:0x${cHex(baseCycle + 140n)} CPU:00 PROCESS         :PROCCREATE_NAME   `,
    '     ppid:1',
    `     pid:${bgPid}`,
    '     name:/sbin/devc-ser8250',
    `c:0x${cHex(baseCycle + 200n)} CPU:00 PROCESS         :PROCCREATE_NAME   `,
    '     ppid:1',
    `     pid:${pid}`,
    '     name:./tracegate-workload',
    `c:0x${cHex(baseCycle + 230n)} CPU:00 INT_ENTR        :0x00000000 (0)     ip:0xffffffff80012340`,
    `c:0x${cHex(baseCycle + 250n)} CPU:00 KER_CALL        :NANOSLEEP/14      `,
    '     rqtp:0x7f001000 rmtp:0x00000000',
    `c:0x${cHex(baseCycle + 270n)} CPU:00 COMM            :SND_PULSE_EXE      scoid:0x40000003 pid:${bgPid}`,
    `c:0x${cHex(baseCycle + 300n)} CPU:00 USREVENT        :EVENT:160         , d0:0x${session} d1:8`,
  ];

  const nowrapLines = [
    ...headerLines,
    `c:0x${cHex(baseCycle + 100n)} CPU:00 CONTROL         :BUFFER sequence = 1, num_events = 64`,
    `c:0x${cHex(baseCycle + 140n)} CPU:00 PROCESS         :PROCCREATE_NAME ppid:1 pid:${bgPid} name:/sbin/devc-ser8250`,
    `c:0x${cHex(baseCycle + 200n)} CPU:00 PROCESS         :PROCCREATE_NAME ppid:1 pid:${pid} name:./tracegate-workload`,
    `c:0x${cHex(baseCycle + 230n)} CPU:00 INT_ENTR        :0x00000000 (0) ip:0xffffffff80012340`,
    `c:0x${cHex(baseCycle + 250n)} CPU:00 KER_CALL        :NANOSLEEP/14 rqtp:0x7f001000 rmtp:0x00000000`,
    `c:0x${cHex(baseCycle + 270n)} CPU:00 COMM            :SND_PULSE_EXE scoid:0x40000003 pid:${bgPid}`,
    `c:0x${cHex(baseCycle + 300n)} CPU:00 USREVENT        :EVENT:160, d0:0x${session} d1:8`,
  ];

  const ledgerLines = [`TG9 QNX8 ${session} ${pid} ${releaserTid} ${workerTid} 8`];

  let cur = baseCycle + 10_000n;
  for (let j = 1; j <= 8; j += 1) {
    origLines.push(
      `c:0x${cHex(cur)} CPU:00 THREAD          :THSEM              pid:${pid} tid:${workerTid}`,
    );
    nowrapLines.push(
      `c:0x${cHex(cur)} CPU:00 THREAD          :THSEM pid:${pid} tid:${workerTid}`,
    );
    cur += 5_000n;

    const releaseTicks = cur;
    cur += 1_000n;
    origLines.push(
      `c:0x${cHex(cur)} CPU:00 USREVENT        :EVENT:161         , d0:0x${session} d1:${j}`,
    );
    nowrapLines.push(
      `c:0x${cHex(cur)} CPU:00 USREVENT        :EVENT:161, d0:0x${session} d1:${j}`,
    );

    if (kind === 'skipped' && j === 8) {
      cur += 100_000_000n;
      const obsTicks = cur;
      cur += 1_000n;
      origLines.push(
        `c:0x${cHex(cur)} CPU:00 USREVENT        :EVENT:164         , d0:0x${session} d1:${j}`,
      );
      nowrapLines.push(
        `c:0x${cHex(cur)} CPU:00 USREVENT        :EVENT:164, d0:0x${session} d1:${j}`,
      );
      ledgerLines.push(`JOB ${j} ${cHex(releaseTicks)} SKIP ${cHex(obsTicks)}`);
      cur += 5_000n;
      break;
    }

    const injectDelay =
      kind === 'delay' && j === 8 ? (opts.delayJob8Cycles ?? 100_000_000n) : 80_000n;
    cur += injectDelay;
    const readyTicks = cur;
    origLines.push(
      `c:0x${cHex(readyTicks)} CPU:00 THREAD          :THREADY            pid:${pid} tid:${workerTid}`,
    );
    nowrapLines.push(
      `c:0x${cHex(readyTicks)} CPU:00 THREAD          :THREADY pid:${pid} tid:${workerTid}`,
    );

    cur += 20_000n;
    const runTicks = cur;
    origLines.push(
      `c:0x${cHex(runTicks)} CPU:00 THREAD          :THRUNNING          pid:${pid} tid:${workerTid}`,
    );
    nowrapLines.push(
      `c:0x${cHex(runTicks)} CPU:00 THREAD          :THRUNNING pid:${pid} tid:${workerTid}`,
    );

    cur += 5_000n;
    const firstWorkTicks = cur;
    cur += 2_000n;
    origLines.push(
      `c:0x${cHex(cur)} CPU:00 USREVENT        :EVENT:162         , d0:0x${session} d1:${j}`,
    );
    nowrapLines.push(
      `c:0x${cHex(cur)} CPU:00 USREVENT        :EVENT:162, d0:0x${session} d1:${j}`,
    );

    ledgerLines.push(`JOB ${j} ${cHex(releaseTicks)} START ${cHex(firstWorkTicks)}`);
    cur += 15_000_000n;
  }

  origLines.push(
    `c:0x${cHex(cur + 2_000n)} CPU:00 USREVENT        :EVENT:163         , d0:0x${session} d1:8`,
  );
  nowrapLines.push(
    `c:0x${cHex(cur + 2_000n)} CPU:00 USREVENT        :EVENT:163, d0:0x${session} d1:8`,
  );
  ledgerLines.push(`END ${session} 8`);

  const rawBytes = `SYNTHETIC_KEV_W${waveSalt}_${caseName}_${session}\n`;
  const ledgerTxt = `${ledgerLines.join('\n')}\n`;
  const origTxt = `${origLines.join('\n')}\n`;
  const nowrapTxt = `${nowrapLines.join('\n')}\n`;

  writeFileSync(join(dir, 'raw.kev'), rawBytes, 'utf8');
  writeFileSync(join(dir, 'plan.json'), planTxt, 'utf8');
  writeFileSync(join(dir, 'ledger.original'), ledgerTxt, 'utf8');
  writeFileSync(join(dir, 'trace.original'), origTxt, 'utf8');
  writeFileSync(join(dir, 'format-z.nowrap'), nowrapTxt, 'utf8');
  refreshCaseManifest(dir);
  return dir;
}

function createFullSyntheticWave(baseTmp, waveNum, delay3Override = null) {
  const waveDir = join(baseTmp, `wave-${waveNum}`);
  mkdirSync(waveDir, { recursive: true });
  for (const kind of ['normal', 'delay', 'skipped', 'truncated', 'no_ledger']) {
    for (let rep = 1; rep <= 5; rep += 1) {
      const opts = delay3Override && kind === 'delay' && rep === 3 ? delay3Override : {};
      writeSyntheticCaseDir(waveDir, kind, rep, waveNum, opts);
    }
  }
  return waveDir;
}

function setTreePermissions(dirPath, dirMode, fileMode) {
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) {
      setTreePermissions(full, dirMode, fileMode);
      chmodSync(full, dirMode);
    } else {
      chmodSync(full, fileMode);
    }
  }
  chmodSync(dirPath, dirMode);
}

test('R34-T01 [SYNTHETIC FIXTURE — 최소 재현: 무관한 non-workload 이벤트 payload 숫자 1개 변형 검출]', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r34-minrepro-'));
  try {
    const caseDir = writeSyntheticCaseDir(tmp, 'normal', 1, 3);
    const baseOrig = readFileSync(join(caseDir, 'trace.original'), 'utf8');
    const baseNowrap = readFileSync(join(caseDir, 'format-z.nowrap'), 'utf8');

    const baseline = verifySameOriginDualTraces(baseOrig, baseNowrap);
    assert.equal(baseline.ok, true);
    assert.equal(baseline.totalReconstructedEventsMatched, 48);

    const mutKerCall = baseNowrap.replace('rqtp:0x7f001000', 'rqtp:0x7f001001');
    const resKer = verifySameOriginDualTraces(baseOrig, mutKerCall);
    assert.equal(resKer.ok, false);
    assert.match(resKer.reason, /^CROSS_FORMAT_EVENT_PAYLOAD_MISMATCH_AT_\d+$/);
    assert.equal(resKer.mismatch.eventClass, 'KER_CALL');
    assert.equal(resKer.mismatch.eventName, 'NANOSLEEP/14');

    const mutComm = baseNowrap.replace('scoid:0x40000003', 'scoid:0x40000004');
    assert.equal(verifySameOriginDualTraces(baseOrig, mutComm).ok, false);

    const mutInt = baseNowrap.replace('ip:0xffffffff80012340', 'ip:0xffffffff80012341');
    assert.equal(verifySameOriginDualTraces(baseOrig, mutInt).ok, false);

    const mutBgProc = baseOrig.replace('     pid:99', '     pid:98');
    assert.equal(verifySameOriginDualTraces(mutBgProc, baseNowrap).ok, false);

    const wTampered = createFullSyntheticWave(tmp, 8);
    const n1NowrapPath = join(wTampered, 'normal-1/format-z.nowrap');
    writeFileSync(
      n1NowrapPath,
      readFileSync(n1NowrapPath, 'utf8').replace('rqtp:0x7f001000', 'rqtp:0x7f001001'),
      'utf8',
    );
    refreshCaseManifest(join(wTampered, 'normal-1'));

    assert.throws(
      () =>
        verifyCaptureWaves({
          gatePath: GATE_PATH,
          waves: [{ waveNumber: 8, captureRoot: wTampered }],
        }),
      /CROSS_FORMAT_ORIGIN_MISMATCH:8:normal-1:CROSS_FORMAT_EVENT_PAYLOAD_MISMATCH_AT_4:KER_CALL:NANOSLEEP\/14/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R34-T02 [SYNTHETIC FIXTURE — traceprinter 1.02 표시 차이 전용 정규화 엄밀성 검증]', () => {
  assert.equal(
    normalizeTraceprinterDisplayBody('EVENT:160         , d0:0x19de1001 d1:8', 'USREVENT'),
    'EVENT:160, d0:0x19de1001 d1:8',
  );
  assert.equal(
    normalizeTraceprinterDisplayBody(
      'PROCCREATE_NAME   \n     ppid:1\n     pid:4101\n     name:./tracegate-workload',
      'PROCESS',
    ),
    'PROCCREATE_NAME ppid:1 pid:4101 name:./tracegate-workload',
  );
  assert.notEqual(
    normalizeTraceprinterDisplayBody('NANOSLEEP rqtp:0x7f00 1000', 'KER_CALL'),
    normalizeTraceprinterDisplayBody('NANOSLEEP rqtp:0x7f001000', 'KER_CALL'),
  );
  assert.notEqual(
    normalizeTraceprinterDisplayBody('EVENT:10          , str:"alpha   beta"', 'USREVENT'),
    normalizeTraceprinterDisplayBody('EVENT:10, str:"alpha beta"', 'USREVENT'),
  );
});

test('R34-T03 [SYNTHETIC FIXTURE — Windows D:\\ 드라이브 문자 CLI 호환 및 읽기 전용(0o555/0o444) 캡처 비변경 시연 경로 검증]', () => {
  assert.deepEqual(parseWaveCliSpec('3:D:\\qnx\\captures\\wave3'), {
    waveNumber: 3,
    captureRoot: 'D:\\qnx\\captures\\wave3',
    nowrapRoot: null,
  });
  assert.deepEqual(parseWaveCliSpec('3:D:\\qnx\\wave3:E:\\qnx\\wave3-nowrap'), {
    waveNumber: 3,
    captureRoot: 'D:\\qnx\\wave3',
    nowrapRoot: 'E:\\qnx\\wave3-nowrap',
  });

  const parsedNamed = parseCliArgs(
    [
      '--wave3-root',
      'D:\\QNX Captures\\Wave 3',
      '--wave4-root',
      'D:\\QNX Captures\\Wave 4',
      '--out-dir',
      'C:\\Temp\\tg-r37-demo',
      '--demo-readonly',
    ],
    'D:\\kit',
  );
  assert.equal(
    isPathInsideRoot('d:\\QNX Captures\\Wave 3\\out.json', 'D:\\QNX Captures\\Wave 3', true),
    true,
  );
  assert.throws(
    () =>
      assertOutputOutsideCaptureRoots(
        'd:\\QNX Captures\\Wave 3\\report.html',
        parsedNamed.waves,
        true,
      ),
    /REFUSING_TO_WRITE_INSIDE_READONLY_CAPTURE_ROOT/,
  );

  const tmp = mkdtempSync(join(tmpdir(), 'tg-r36-readonly-'));
  let lockedDirs = [];
  try {
    const w3 = createFullSyntheticWave(tmp, 3, {
      baseCycleOverride: 0xffff0000n,
      delayJob8Cycles: 305_885_665n,
    });
    const w4 = createFullSyntheticWave(tmp, 4);
    const outDemoDir = join(tmp, 'demo-out');

    setTreePermissions(w3, 0o555, 0o444);
    setTreePermissions(w4, 0o555, 0o444);
    lockedDirs = [w3, w4];

    const run = spawnSync(
      process.execPath,
      [
        WRAPPER_PATH,
        '--wave3-root',
        w3,
        '--wave4-root',
        w4,
        '--demo-readonly',
        '--demo-banner',
        '--out-dir',
        outDemoDir,
      ],
      { encoding: 'utf8', timeout: 60_000 },
    );

    assert.equal(run.status, 0, `CLI failed: ${run.stderr}`);
    const summary = JSON.parse(run.stdout);
    assert.equal(summary.isSyntheticFixture, true);
    assert.equal(summary.captures, 50);
    assert.equal(summary.checks, 100);
    assert.equal(summary.matching_pairs, 50);
    assert.equal(summary.false_passes, 0);
    assert.equal(summary.measuredReleaseToRunningPairs, 230);
    assert.ok(summary.observed32BitWrapCrossingsCount >= 1);
    assert.ok(readFileSync(summary.reportPaths.outHtml, 'utf8').includes('SYNTHETIC WAVE FIXTURE'));
  } finally {
    for (const d of lockedDirs) {
      try {
        setTreePermissions(d, 0o755, 0o644);
      } catch {
        // ignore
      }
    }
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R34-T04 [오프라인 실측 참조 50건 감사 + SYNTHETIC FIXTURE 부정 케이스 5종 회귀 보존]', () => {
  assert.equal(verifyPinnedNativeGate(GATE_PATH), PINNED_NATIVE_GATE_SHA256);
  const refAudit = auditMeasuredReferenceFile({ gatePath: GATE_PATH, referencePath: REF_PATH });
  assert.equal(refAudit.isSyntheticFixture, false);
  assert.equal(refAudit.captures, 50);
  assert.equal(refAudit.checks, 100);
  assert.equal(refAudit.matching_pairs, 50);
  assert.equal(refAudit.measuredReleaseToRunningPairs, 230);
  assert.equal(refAudit.false_passes, 0);
  assert.equal(refAudit.reconstructed50msPlansVerified, 50);
  assert.deepEqual(refAudit.verdictCounts, { PASS: 10, FAIL: 20, NOT_EVALUATED: 20 });
  assert.ok(renderAccessibleHtmlReport(refAudit).includes('OFFLINE REFERENCE LEDGER AUDIT ONLY'));

  const tmp = mkdtempSync(join(tmpdir(), 'tg-r36-reg-'));
  try {
    const w3 = createFullSyntheticWave(tmp, 3);
    const w4 = createFullSyntheticWave(tmp, 4);
    const live = verifyCaptureWaves({
      gatePath: GATE_PATH,
      waves: [
        { waveNumber: 3, captureRoot: w3 },
        { waveNumber: 4, captureRoot: w4 },
      ],
    });
    const synthRef = join(tmp, 'synth-ref.json');
    writeFileSync(
      synthRef,
      JSON.stringify(
        {
          gate_sha256: PINNED_NATIVE_GATE_SHA256,
          captures: 50,
          checks: 100,
          matching_pairs: 50,
          false_passes: 0,
          rows: live.rows,
        },
        null,
        2,
      ),
      'utf8',
    );
    const hold = join(tmp, 'hold-swap');
    cpSync(join(w3, 'normal-1'), hold, { recursive: true });
    rmSync(join(w3, 'normal-1'), { recursive: true, force: true });
    cpSync(join(w4, 'normal-1'), join(w3, 'normal-1'), { recursive: true });
    rmSync(join(w4, 'normal-1'), { recursive: true, force: true });
    cpSync(hold, join(w4, 'normal-1'), { recursive: true });
    assert.throws(
      () =>
        verifyCaptureWaves({
          gatePath: GATE_PATH,
          waves: [
            { waveNumber: 3, captureRoot: w3 },
            { waveNumber: 4, captureRoot: w4 },
          ],
          referencePath: synthRef,
        }),
      /REFERENCE_HASH_OR_WAVE_SWAP_MISMATCH/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
