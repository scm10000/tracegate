/**
 * TraceGate R43 Candidate — Dedicated Synthetic Test Suite for Monotonic Start, Execution Duration &
 *                           Normal Completion Latency, Fail-Safe NOT_EVALUATED (미판정) on
 *                           Missing / Duplicate / Order-Inverted Markers, and 2x2 Provenance Separation
 * File: tests/r43-completion-latency-candidate.test.mjs
 *
 * TEST SEPARATION & PROVENANCE DISCLOSURE:
 *   - Strictly separated from the 38 unchanged R33-R42 baseline tests.
 *   - Every trace, ledger, and plan evaluated in this suite is a SYNTHETIC TEST FIXTURE
 *     (SYNTHETIC_FIXTURE__NOT_EXECUTED_ON_QNX_TARGET).
 *   - Real QNX 8.0 target execution of the R43 candidate and physical hardware execution are
 *     NOT performed or claimed here.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PINNED_BUDGET_NS,
  PINNED_NATIVE_GATE_SHA256,
  sha256Buf,
} from '../r39-host-verify-wrapper.mjs';
import { runPreflightAudit } from '../r39-preflight-and-repro.mjs';
import {
  PINNED_START_BUDGET_NS,
  buildSyntheticR43Fixture,
  evaluateCompletionCandidate,
  evaluateDualFormatCompletionCandidate,
  runSyntheticCompletionCandidateMatrix,
} from '../r43-completion-latency-candidate.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = dirname(HERE);
const GATE_PATH = join(KIT_ROOT, 'native-gate.mjs');
const CANONICAL_WORKLOAD_C = join(KIT_ROOT, 'qnx-target-repro/tracegate-workload.c');
const CANDIDATE_WORKLOAD_C = join(
  KIT_ROOT,
  'qnx-target-repro/r43-completion-candidate/tracegate-workload-r43-candidate.c',
);
const CANDIDATE_CAPTURE_SH = join(
  KIT_ROOT,
  'qnx-target-repro/r43-completion-candidate/v9-qnx-r43-candidate-capture.sh',
);
const CANDIDATE_CLI = join(KIT_ROOT, 'r43-completion-latency-candidate.mjs');

test('R43-CAND-T01 [SYNTHETIC FIXTURE — 동일 단조시계 시작 지연·실행시간·완료 지연 정밀 계산 및 64비트 2^32 롤오버·양 형식 일치] start + exec === completion 사이클 항등식과 고정 50ms 시작 오라클(native-gate.mjs) 일치를 검증한다', () => {
  const fx = buildSyntheticR43Fixture({
    scenario: 'normal',
    baseCycle: 0x00000020_ffcf0000n, // crosses 0x00000020_ffffffff -> 0x00000021_00000000
    completionBudgetNs: 80_000_000,
  });

  const res = evaluateDualFormatCompletionCandidate({
    plan: fx.plan,
    ledger: fx.ledger,
    traceOriginal: fx.traceOriginal,
    formatZNowrap: fx.formatZNowrap,
    scope: 'synthetic-fixture',
    gatePath: GATE_PATH,
  });

  assert.equal(res.verdict, 'PASS');
  assert.equal(res.locked50msStartOracle.corroboratedVerdict, 'PASS');
  assert.equal(res.locked50msStartOracle.allStartCyclesIdentical, true);
  assert.equal(res.dualFormatSync.qnxDefaultAndStrictZIdentical, true);
  assert.equal(res.jobs.length, 8);
  assert.equal(
    res.jobs.some((j) => j.crossedMonotonic32BitBoundary),
    true,
    'Expected at least one job across the 2^32 monotonic boundary',
  );

  for (const j of res.jobs) {
    assert.equal(j.status, 'ON_TIME_START_AND_COMPLETION');
    const startCyc = BigInt(j.startLatency.kernelReleaseToRunCycles);
    const execCyc = BigInt(j.executionDuration.kernelRunToMarker165Cycles);
    const compCyc = BigInt(j.completionLatency.kernelReleaseToMarker165Cycles);
    const bodyMarkerCyc = BigInt(j.executionDuration.marker162ToMarker165Cycles);
    const ledgerCompCyc = BigInt(j.completionLatency.userspaceReleaseToCompleteCycles);

    // Exact cycle-level additive decomposition: start + execution === completion
    assert.equal(startCyc + execCyc, compCyc);
    assert.ok(startCyc > 0n && startCyc <= 50_000_000n);
    assert.ok(bodyMarkerCyc > 0n && bodyMarkerCyc < execCyc);
    assert.ok(compCyc <= ledgerCompCyc && compCyc <= 80_000_000n);

    // Deterministic synthetic fixture check: release->161=1000, 161->READY=1200000, READY->RUN=25000 => start=1,226,000 cycles
    // RUN->workStart=5000, workStart->162=2000, 162->165=4000000 => exec=4,007,000 cycles => completion=5,233,000 cycles
    assert.equal(startCyc, 1_226_000n);
    assert.equal(execCyc, 4_007_000n);
    assert.equal(compCyc, 5_233_000n);
  }
});

test('R43-CAND-T02 [SYNTHETIC FIXTURE — 시작 정시(<=50ms)이나 실행 과다로 완료 지연 초과 시 FAIL 분리 검출] 50ms 시작 오라클(PASS)을 바꾸지 않으면서 완료 지연 초과(ON_TIME_START_LATE_COMPLETION), 시작 지연 초과(LATE_START), 의도적 보류(SKIP)를 정확히 판별한다', () => {
  // 1) Start on time (1.226ms <= 50ms), execution overruns (88ms > 80ms completion budget)
  const fxOverrun = buildSyntheticR43Fixture({
    scenario: 'overrun_completion_final',
    completionBudgetNs: 80_000_000,
  });
  const resOverrun = evaluateDualFormatCompletionCandidate({
    ...fxOverrun,
    scope: 'synthetic-fixture',
    gatePath: GATE_PATH,
  });
  assert.equal(resOverrun.locked50msStartOracle.corroboratedVerdict, 'PASS');
  assert.equal(resOverrun.verdict, 'FAIL');
  assert.equal(resOverrun.jobs[7].startStatus, 'ON_TIME_START');
  assert.equal(resOverrun.jobs[7].completionStatus, 'LATE_COMPLETION');
  assert.equal(resOverrun.jobs[7].status, 'ON_TIME_START_LATE_COMPLETION');

  // 2) Delayed start (65ms > 50ms start oracle) -> both start oracle and candidate return FAIL
  const fxLateStart = buildSyntheticR43Fixture({
    scenario: 'late_start_final',
    completionBudgetNs: 80_000_000,
  });
  const resLateStart = evaluateDualFormatCompletionCandidate({
    ...fxLateStart,
    scope: 'synthetic-fixture',
    gatePath: GATE_PATH,
  });
  assert.equal(resLateStart.locked50msStartOracle.corroboratedVerdict, 'FAIL');
  assert.equal(resLateStart.verdict, 'FAIL');
  assert.equal(resLateStart.jobs[7].startStatus, 'LATE_START');

  // 3) Deliberately withheld final job (SKIP with EVENT:164 and zero worker execution) -> FAIL (CONFIRMED_NO_START)
  const fxSkip = buildSyntheticR43Fixture({
    scenario: 'skip_final',
    completionBudgetNs: 80_000_000,
  });
  const resSkip = evaluateDualFormatCompletionCandidate({
    ...fxSkip,
    scope: 'synthetic-fixture',
    gatePath: GATE_PATH,
  });
  assert.equal(resSkip.locked50msStartOracle.corroboratedVerdict, 'FAIL');
  assert.equal(resSkip.verdict, 'FAIL');
  assert.equal(resSkip.jobs[7].status, 'CONFIRMED_NO_START');
});

test('R43-CAND-T03 [SYNTHETIC FIXTURE — 누락(MISSING) 7종 미판정(NOT_EVALUATED) 검증] 완료 마커(165)·시작 마커(162)·해제 마커(161)·세션 경계(160/163)·스케줄러 전이(THSEM/THRUNNING)·원장 행 누락 시 모두 NOT_EVALUATED를 반환한다', () => {
  const missingScenarios = [
    ['missing_165', /MISSING_COMPLETION_MARKER_165:job_4/],
    ['missing_162', /MISSING_START_MARKER_162:job_4/],
    ['missing_161', /MISSING_RELEASE_MARKER_161:job_3/],
    ['missing_begin_160', /MISSING_SESSION_BEGIN_MARKER_160/],
    ['missing_end_163', /MISSING_SESSION_END_MARKER_163/],
    ['missing_thrunning', /MISSING_READY_TO_RUNNING_TRANSITION:job_3/],
    ['missing_thsem', /MISSING_BLOCKED_WORKER_THSEM_BOUNDARY:job_3/],
    ['missing_ledger_row', /ORDER_INVERSION_OR_MISSING_LEDGER_JOB/],
  ];

  for (const [sc, expectedPattern] of missingScenarios) {
    const fx = buildSyntheticR43Fixture({ scenario: sc });
    const res = evaluateDualFormatCompletionCandidate({
      ...fx,
      scope: 'synthetic-fixture',
      gatePath: GATE_PATH,
    });
    assert.equal(res.verdict, 'NOT_EVALUATED', `Scenario ${sc} must be NOT_EVALUATED`);
    assert.match(res.reason, expectedPattern, `Unexpected reason for ${sc}: ${res.reason}`);
    assert.equal(res.jobs.length, 0, `NOT_EVALUATED must not emit partial job PASSes on ${sc}`);
  }
});

test('R43-CAND-T04 [SYNTHETIC FIXTURE — 중복(DUPLICATE) 6종 미판정(NOT_EVALUATED) 검증] 완료 마커(165)·시작 마커(162)·해제 마커(161)·시작 북엔드(160)·SKIP 충돌 마커(164+165)·원장 행 중복 시 모두 NOT_EVALUATED를 반환한다', () => {
  const duplicateScenarios = [
    ['duplicate_165', /DUPLICATE_COMPLETION_MARKER_165:job_4/],
    ['duplicate_162', /DUPLICATE_START_MARKER_162:job_4/],
    ['duplicate_161', /DUPLICATE_RELEASE_MARKER_161:job_3/],
    ['duplicate_begin_160', /DUPLICATE_SESSION_BEGIN_MARKER_160/],
    ['conflict_164_on_complete', /DUPLICATE_CONFLICTING_SKIP_AND_WORK_MARKERS:job_4/],
    ['duplicate_ledger_row', /DUPLICATE_LEDGER_JOB:job_3/],
  ];

  for (const [sc, expectedPattern] of duplicateScenarios) {
    const fx = buildSyntheticR43Fixture({ scenario: sc });
    const res = evaluateDualFormatCompletionCandidate({
      ...fx,
      scope: 'synthetic-fixture',
      gatePath: GATE_PATH,
    });
    assert.equal(res.verdict, 'NOT_EVALUATED', `Scenario ${sc} must be NOT_EVALUATED`);
    assert.equal(res.anomalyCategory, 'DUPLICATE');
    assert.match(res.reason, expectedPattern);
  }
});

test('R43-CAND-T05 [SYNTHETIC FIXTURE — 순서역전(ORDER_INVERSION) 6종 미판정(NOT_EVALUATED) 검증] 165->162 역전, 162->161 역전, 작업 ID 역전, END(163) 이후 165 출현, 동일/역행 타임스탬프(t_165<=t_162, t_ledger<t_165) 시 모두 NOT_EVALUATED를 반환한다', () => {
  const inversionScenarios = [
    ['order_invert_165_before_162', /ORDER_INVERSION_INTRAJOB_MARKER_SEQUENCE:job_2_got_161->165->162/],
    ['order_invert_162_before_161', /ORDER_INVERSION_INTRAJOB_MARKER_SEQUENCE:job_2_got_162->161->165/],
    ['order_invert_interjob_id', /ORDER_INVERSION_INTERJOB_MARKER_SEQUENCE:job_2_after_job_3/],
    ['order_invert_165_after_end_163', /ORDER_INVERSION_MARKER_AFTER_END_163_OR_INVERTED_BOOKENDS/],
    ['order_invert_same_ts_162_165', /ORDER_INVERSION_MONOTONIC_CLOCK_SANDWICH:job_2/],
    ['order_invert_ledger_complete_before_165', /ORDER_INVERSION_MONOTONIC_CLOCK_SANDWICH:job_2/],
  ];

  for (const [sc, expectedPattern] of inversionScenarios) {
    const fx = buildSyntheticR43Fixture({ scenario: sc });
    const res = evaluateDualFormatCompletionCandidate({
      ...fx,
      scope: 'synthetic-fixture',
      gatePath: GATE_PATH,
    });
    assert.equal(res.verdict, 'NOT_EVALUATED', `Scenario ${sc} must be NOT_EVALUATED`);
    assert.equal(res.anomalyCategory, 'ORDER_INVERSION');
    assert.match(res.reason, expectedPattern);
  }
});

test('R43-CAND-T06 [SYNTHETIC FIXTURE — 2x2 출처 분리 검증: 실제 실행 vs 합성, 가상 장비 vs 물리 장비] 합성 픽스처를 실제 QNX 캡처 모드로 넣거나 미검증 물리 장비 모드를 요청하면 즉시 NOT_EVALUATED로 거부한다', () => {
  const synthFx = buildSyntheticR43Fixture({ scenario: 'normal' });

  // 1) Synthetic fixture rejected when scope='qnx-virtual-capture'
  const fakeRealAttempt = evaluateCompletionCandidate(
    synthFx.plan,
    synthFx.ledger,
    synthFx.formatZNowrap,
    { scope: 'qnx-virtual-capture', format: 'strict-z', gatePath: GATE_PATH },
  );
  assert.equal(fakeRealAttempt.verdict, 'NOT_EVALUATED');
  assert.equal(fakeRealAttempt.anomalyCategory, 'PROVENANCE_VIOLATION');
  assert.match(fakeRealAttempt.reason, /PROVENANCE_SYNTHETIC_LEDGER_REJECTED_IN_QNX_CAPTURE_MODE/);

  // 2) Physical hardware scope is explicitly barred from software-only claim
  const physAttempt = evaluateCompletionCandidate(
    synthFx.plan,
    synthFx.ledger,
    synthFx.formatZNowrap,
    { scope: 'physical-hardware', format: 'strict-z', gatePath: GATE_PATH },
  );
  assert.equal(physAttempt.verdict, 'NOT_EVALUATED');
  assert.equal(physAttempt.anomalyCategory, 'PROVENANCE_VIOLATION');
  assert.match(physAttempt.reason, /PROVENANCE_UNSUPPORTED_PHYSICAL_HARDWARE_SCOPE/);
  assert.equal(physAttempt.provenance.isPhysicalHardware, false);
  assert.equal(physAttempt.provenance.physicalHardwareWcetClaimed, false);

  // 3) Synthetic matrix CLI confirms realQnxTargetExecutedInThisRun=false and physicalHardwareTested=false
  const cli = spawnSync(process.execPath, [CANDIDATE_CLI, '--synthetic-matrix'], {
    encoding: 'utf8',
    timeout: 20_000,
  });
  assert.equal(cli.status, 0, cli.stderr);
  const mat = runSyntheticCompletionCandidateMatrix({ gatePath: GATE_PATH });
  assert.equal(mat.provenanceDisclosure.realQnxTargetExecutedInThisRun, false);
  assert.equal(mat.provenanceDisclosure.physicalHardwareTested, false);
  assert.equal(mat.falsePassesOnAnomaliesOrOverruns, 0);
});

test('R43-CAND-T07 [C 후보 워크로드 스모크 컴파일(바이너리 즉시 삭제) 및 QNX 캡처 스크립트 비-QNX 실행 차단 검증]', () => {
  if (process.platform !== 'win32') {
    const shSyntax = spawnSync('sh', ['-n', CANDIDATE_CAPTURE_SH], { encoding: 'utf8' });
    assert.equal(shSyntax.status, 0, shSyntax.stderr);

    const shRefuse = spawnSync(
      'sh',
      [CANDIDATE_CAPTURE_SH, 'r43_out', '/proc/boot/traceprinter', 'normal'],
      { encoding: 'utf8', timeout: 5_000 },
    );
    assert.equal(shRefuse.status, 2);
    assert.match(shRefuse.stderr, /runs ONLY on a QNX 8\.0 target/);
  }

  if (process.platform === 'linux' && existsSync('/usr/bin/gcc')) {
    const tmp = mkdtempSync(join(tmpdir(), 'tg-r43-c-smoke-'));
    try {
      const bin = join(tmp, 'tg-r43-smoke');
      const cc = spawnSync(
        '/usr/bin/gcc',
        [
          '-std=c11',
          '-Wall',
          '-Wextra',
          '-Werror',
          '-O2',
          '-DTRACEGATE_LINUX_SMOKE',
          '-pthread',
          CANDIDATE_WORKLOAD_C,
          '-o',
          bin,
        ],
        { encoding: 'utf8', timeout: 15_000 },
      );
      assert.equal(cc.status, 0, `C compile failed: ${cc.stderr}`);
      const run = spawnSync(bin, ['43a10001', '3', 'normal', '200'], {
        encoding: 'utf8',
        timeout: 10_000,
      });
      assert.equal(run.status, 0, run.stderr);
      assert.match(run.stdout, /^TG43 LINUX_SMOKE_NO_KERNEL_TRACE 43a10001 /);
      assert.match(run.stdout, /\nEND 43a10001 3\n$/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('R43-CAND-T08 [R42 원본 및 50ms 시작 오라클·정본 tracegate-workload.c 바이트 불변성 및 무누출 프리플라이트 확인]', () => {
  assert.equal(sha256Buf(readFileSync(GATE_PATH)), PINNED_NATIVE_GATE_SHA256);
  assert.equal(PINNED_BUDGET_NS, 50_000_000);
  assert.equal(PINNED_START_BUDGET_NS, 50_000_000);
  assert.equal(
    sha256Buf(readFileSync(CANONICAL_WORKLOAD_C)),
    'c6e74e2744bf470c8c2f7dd41c458158b62b562595616abbbeaa658cf31194ae',
  );

  const pf = runPreflightAudit({ kitRoot: KIT_ROOT });
  assert.equal(pf.status, 'PREFLIGHT_PASS');
  assert.equal(pf.fileClassification.bundledQnxSdkFilesCount, 0);
  assert.equal(pf.fileClassification.denylistViolationsCount, 0);
  assert.equal(pf.prePublicPushChecklist.rootOsiLicensePresentNow, false);
});
