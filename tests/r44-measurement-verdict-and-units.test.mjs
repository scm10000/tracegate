/**
 * TraceGate R44 — Automated Synthetic Test Suite for Ledger<->Kernel Alignment Display,
 *                 Exact Time-Unit Conversion, Explicit FAIL Display on Unverified Values,
 *                 Strict Measurement vs. Verdict Separation, and Zero-Delete Policy
 * File: tests/r44-measurement-verdict-and-units.test.mjs
 *
 * SYNTHETIC PROVENANCE & NON-CLAIM DISCLOSURE:
 *   - Every capture, trace, ledger, and directory fixture in this test file is a 100%
 *     SYNTHETIC TEST FIXTURE (scope = 'synthetic-fixture').
 *   - Separated from the 38 R33–R42 baseline tests and 8 R43 candidate tests.
 *   - Contains ZERO file deletion calls (no rm, rmSync, unlink, or unlinkSync) in compliance
 *     with the strict no-delete policy (디스크 여유 부족 대비 이전 파일 삭제 금지).
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  mintEphemeralRunIdentity,
  serializeOrderedEphemeralDisplayCard,
} from '../r39-ephemeral-display-card.mjs';
import {
  PINNED_BUDGET_NS,
  PINNED_NATIVE_GATE_SHA256,
  sha256Buf,
} from '../r39-host-verify-wrapper.mjs';
import { runPreflightAudit } from '../r39-preflight-and-repro.mjs';
import { buildSyntheticR43Fixture } from '../r43-completion-latency-candidate.mjs';
import {
  buildR44MeasurementAndVerdictReport,
  buildSyntheticR44PreviewBundle,
  formatBudgetNsToUnits,
  formatCyclesToTimeUnits,
  formatR44TerminalCueSheet,
  inspectR44CaptureDirectoryReadOnly,
  renderR44LiveDemoHtml,
  validateTimeUnitObject,
} from '../r44-measurement-verdict-demo.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = dirname(HERE);
const GATE_PATH = join(KIT_ROOT, 'native-gate.mjs');
const R44_CLI = join(KIT_ROOT, 'r44-measurement-verdict-demo.mjs');
const R44_QNX_SH = join(
  KIT_ROOT,
  'qnx-target-repro/r43-completion-candidate/v9-qnx-r44-single-camera-run.sh',
);

test('R44-NEW-T01 [SYNTHETIC TEST FIXTURE — 원장↔커널 표시 및 무편집 4단계 파이프라인 표시] 사용자 원장(release/workStart/complete)과 커널 마커(161/162/165) 사이 3종 차이(d161, d162, d165) 및 최대값 귀속(Job·경계), 64비트 2^32 롤오버, 큐 해제→스케줄→완료→Windows 검수 화면 표시를 검증한다', () => {
  // Synthetic fixture crossing 0x00000020_ffffffff -> 0x00000021_00000000 with asymmetric skew on Job 5
  const fx = buildSyntheticR43Fixture({
    session: '44b10001',
    scenario: 'normal',
    baseCycle: 0x00000020_ffcf0000n,
    completionBudgetNs: 80_000_000,
  });

  // Default synthetic offsets: d161 = 1,000 cycles (0.001000 ms), d162 = 2,000 cycles (0.002000 ms), d165 = 3,000 cycles (0.003000 ms).
  // Shift Job 5 completeLedger by +79,197 cycles so Job 5 d165 = 82,197 cycles = 0.082197 ms at 1 GHz.
  const ledgerLines = fx.ledger.trimEnd().split('\n');
  const j5Idx = 5;
  const j5Match = /^JOB 5 ([0-9a-f]{16}) COMPLETE ([0-9a-f]{16}) ([0-9a-f]{16})$/.exec(
    ledgerLines[j5Idx],
  );
  assert.ok(j5Match);
  const bumpedComplete = (BigInt(`0x${j5Match[3]}`) + 79_197n).toString(16).padStart(16, '0');
  ledgerLines[j5Idx] = `JOB 5 ${j5Match[1]} COMPLETE ${j5Match[2]} ${bumpedComplete}`;
  const customLedger = `${ledgerLines.join('\n')}\n`;

  const report = buildR44MeasurementAndVerdictReport({
    gatePath: GATE_PATH,
    scope: 'synthetic-fixture',
    plan: fx.plan,
    ledgerTxt: customLedger,
    traceOriginalTxt: fx.traceOriginal,
    formatZNowrapTxt: fx.formatZNowrap,
  });

  assert.equal(report.overallDemoStatus, 'MEASUREMENT_AND_50MS_START_VERDICT_SEPARATELY_VERIFIED');
  assert.equal(report.provenance.isSyntheticFixture, true);
  assert.equal(report.provenance.isPhysicalHardware, false);
  assert.equal(report.pipelineStages.length, 4);
  assert.deepEqual(
    report.pipelineStages.map((s) => s.nameKo),
    ['1. 큐 해제', '2. 스케줄', '3. 완료', '4. Windows 검수'],
  );

  const m = report.measurementSection;
  assert.equal(m.verified, true);
  assert.equal(m.perJobMeasurements.length, 8);
  assert.ok(m.perJobMeasurements.some((j) => j.crossed32BitRollover));
  for (const j of m.perJobMeasurements) {
    assert.equal(j.additiveCycleIdentityVerified, true);
    assert.equal(j.ledgerToKernelSkew.releaseLedgerToM161.msDisplay, '0.001000 ms');
    assert.equal(j.ledgerToKernelSkew.workStartLedgerToM162.msDisplay, '0.002000 ms');
  }
  assert.equal(m.perJobMeasurements[4].ledgerToKernelSkew.m165ToCompleteLedger.msDisplay, '0.082197 ms');
  assert.equal(m.summaryMaximums.maxLedgerToKernelMarkerSkew.msDisplay, '0.082197 ms');
  assert.equal(m.summaryMaximums.maxLedgerToKernelMarkerSkew.nsDisplay, '82197 ns');
  assert.equal(m.summaryMaximums.maxLedgerToKernelMarkerSkew.cyclesDisplay, '82197 cycles');
  assert.equal(m.summaryMaximums.maxLedgerToKernelMarkerSkew.atJob, 5);
  assert.equal(m.summaryMaximums.maxLedgerToKernelMarkerSkew.atBoundary, 'EVENT:165->complete_ledger');

  const html = renderR44LiveDemoHtml(report);
  const cue = formatR44TerminalCueSheet(report);
  assert.match(html, /SYNTHETIC TEST FIXTURE/);
  assert.match(html, /1\. 큐 해제/);
  assert.match(html, /2\. 스케줄/);
  assert.match(html, /3\. 완료/);
  assert.match(html, /4\. Windows 검수/);
  assert.match(html, /&delta;161=0\.001000 ms/);
  assert.match(html, /&delta;162=0\.002000 ms/);
  assert.match(html, /&delta;165=0\.082197 ms/);
  assert.match(html, /Observed at Job #5/);
  assert.match(cue, /Max Ledger<->Kernel Diff\s*:\s*0\.082197 ms \(82197 ns \| 82197 cycles\)/);
});

test('R44-NEW-T02 [SYNTHETIC TEST FIXTURE — 시간 단위 정밀 변환 및 단위 누락·오용 거부] BigInt 기반 cycles ↔ ns ↔ 0.000000 ms 무손실 변환(1GHz·2.4GHz·2.5GHz)과 단위 없는 값·부동소수점·ms/ns 혼동 차단을 검증한다', () => {
  const uStart = formatCyclesToTimeUnits(2_046_460n, 1_000_000_000n, 'synth_start');
  assert.equal(uStart.cyclesDisplay, '2046460 cycles');
  assert.equal(uStart.nsDisplay, '2046460 ns');
  assert.equal(uStart.msDisplay, '2.046460 ms');
  assert.equal(validateTimeUnitObject(uStart, 'synth_start'), true);

  const uComp = formatCyclesToTimeUnits(6_037_292n, 1_000_000_000n, 'synth_comp');
  assert.equal(uComp.msDisplay, '6.037292 ms');
  assert.equal(uComp.nsDisplay, '6037292 ns');

  const uSkew = formatCyclesToTimeUnits(82_197n, 1_000_000_000n, 'synth_skew');
  assert.equal(uSkew.msDisplay, '0.082197 ms');

  // Non-1GHz rates: 2.5 GHz & 2.4 GHz
  const u25a = formatCyclesToTimeUnits(3n, 2_500_000_000n, 'r25_3');
  const u25b = formatCyclesToTimeUnits(4n, 2_500_000_000n, 'r25_4');
  const u24 = formatCyclesToTimeUnits(14_489_501n, 2_400_000_000n, 'r24_comp');
  assert.equal(u25a.nsDisplay, '1 ns');
  assert.equal(u25a.msDisplay, '0.000001 ms');
  assert.equal(u25b.nsDisplay, '2 ns');
  assert.equal(u25b.msDisplay, '0.000002 ms');
  assert.equal(u24.nsDisplay, '6037292 ns');
  assert.equal(u24.msDisplay, '6.037292 ms');

  // Reject float, negative, zero rate, or ambiguous ms-in-ns budget
  assert.throws(() => formatCyclesToTimeUnits(1.5, 1_000_000_000, 'float_cyc'), /FAIL_TIME_UNIT_OR_UNVERIFIED_VALUE/);
  assert.throws(() => formatCyclesToTimeUnits(-1n, 1_000_000_000, 'neg_cyc'), /FAIL_UNVERIFIED_VALUE/);
  assert.throws(() => formatCyclesToTimeUnits(100n, 0, 'zero_rate'), /FAIL_TIME_UNIT_CLOCK_RATE/);
  assert.throws(() => formatCyclesToTimeUnits(100n, 999.5, 'float_rate'), /FAIL_TIME_UNIT_CLOCK_RATE/);
  assert.throws(() => formatBudgetNsToUnits(50, 'startBudgetNs', 1_000_000), /FAIL_TIME_UNIT_BUDGET_AMBIGUOUS_OR_INVALID/);

  assert.throws(
    () => validateTimeUnitObject({ ...uStart, msDisplay: '2.046460' }, 'unitless_ms'),
    /FAIL_TIME_UNIT_LABEL_MISSING/,
  );
  assert.throws(
    () => validateTimeUnitObject({ ...uStart, msDisplay: '9.999999 ms', ms6: '9.999999' }, 'tampered_ms'),
    /FAIL_TIME_UNIT_CONVERSION_MISMATCH/,
  );

  // Plan with startBudgetMs (ambiguous ms key) fails closed in report builder
  const fx = buildSyntheticR43Fixture({ session: '44b10002', scenario: 'normal' });
  const badPlanReport = buildR44MeasurementAndVerdictReport({
    gatePath: GATE_PATH,
    scope: 'synthetic-fixture',
    plan: { ...fx.plan, startBudgetMs: 50 },
    ledgerTxt: fx.ledger,
    traceOriginalTxt: fx.traceOriginal,
    formatZNowrapTxt: fx.formatZNowrap,
  });
  assert.equal(badPlanReport.overallDemoStatus, 'FAIL_CLOSED_UNVERIFIED_INPUT_OR_UNIT');
  assert.equal(badPlanReport.verdictSection.officialLocked50msStartOracle.verdict, 'NOT_EVALUATED');
  assert.equal(badPlanReport.measurementSection.summaryMaximums.maxKernelStartLatency.msDisplay, '[FAIL: UNVERIFIED]');
});

test('R44-NEW-T03 [SYNTHETIC TEST FIXTURE — 검증되지 않은 값 및 범위의 명시적 실패 표시] 마커 누락, 원장↔커널 시간 역전, 표시 카드 누락, 단위 훼손 셀 및 미검증 범위(이상 조건·물리 보드·공식 점수)가 0이나 PASS 대신 FAIL 배지로 표시됨을 검증한다', () => {
  // Case A: Missing completion marker EVENT:165
  const fxMissing = buildSyntheticR43Fixture({ session: '44b10003', scenario: 'missing_165' });
  const repMissing = buildR44MeasurementAndVerdictReport({
    gatePath: GATE_PATH,
    scope: 'synthetic-fixture',
    plan: fxMissing.plan,
    ledgerTxt: fxMissing.ledger,
    traceOriginalTxt: fxMissing.traceOriginal,
    formatZNowrapTxt: fxMissing.formatZNowrap,
  });
  assert.equal(repMissing.overallDemoStatus, 'FAIL_CLOSED_UNVERIFIED_INPUT_OR_UNIT');
  assert.equal(repMissing.measurementSection.verified, false);
  assert.equal(repMissing.verdictSection.officialLocked50msStartOracle.verdict, 'NOT_EVALUATED');
  const htmlMissing = renderR44LiveDemoHtml(repMissing);
  assert.match(htmlMissing, /data-unverified-badge="FAIL_UNVERIFIED_VALUE"/);
  assert.doesNotMatch(htmlMissing, /Start Verdict:\s*PASS/);
  assert.doesNotMatch(htmlMissing, /(?<![0-9])0\.000000 ms/);

  // Case B: Inverted Ledger<->Kernel skew (complete_ledger recorded BEFORE kernel EVENT:165)
  const fxInv = buildSyntheticR43Fixture({ session: '44b10004', scenario: 'normal' });
  const invLines = fxInv.ledger.trimEnd().split('\n');
  const m1 = /^JOB 1 ([0-9a-f]{16}) COMPLETE ([0-9a-f]{16}) ([0-9a-f]{16})$/.exec(invLines[1]);
  assert.ok(m1);
  const invertedComplete = (BigInt(`0x${m1[3]}`) - 5_000n).toString(16).padStart(16, '0');
  invLines[1] = `JOB 1 ${m1[1]} COMPLETE ${m1[2]} ${invertedComplete}`;
  const repInv = buildR44MeasurementAndVerdictReport({
    gatePath: GATE_PATH,
    scope: 'synthetic-fixture',
    plan: fxInv.plan,
    ledgerTxt: `${invLines.join('\n')}\n`,
    traceOriginalTxt: fxInv.traceOriginal,
    formatZNowrapTxt: fxInv.formatZNowrap,
  });
  assert.equal(repInv.overallDemoStatus, 'FAIL_CLOSED_UNVERIFIED_INPUT_OR_UNIT');
  assert.ok(
    repInv.verdictSection.unverifiedScopeAndValueBadges.some((b) =>
      b.detail.includes('ORDER_INVERSION') || b.detail.includes('NEGATIVE_LEDGER_KERNEL_SKEW'),
    ),
  );

  // Case C: Missing required visible display card + post-report unit corruption caught at HTML render
  const fxCardReq = buildSyntheticR43Fixture({ session: '44b10005', scenario: 'normal' });
  const repNoCard = buildR44MeasurementAndVerdictReport({
    gatePath: GATE_PATH,
    scope: 'synthetic-fixture',
    plan: fxCardReq.plan,
    ledgerTxt: fxCardReq.ledger,
    traceOriginalTxt: fxCardReq.traceOriginal,
    formatZNowrapTxt: fxCardReq.formatZNowrap,
    requireVisibleDisplayCard: true,
  });
  assert.equal(repNoCard.overallDemoStatus, 'FAIL_CLOSED_UNVERIFIED_INPUT_OR_UNIT');

  const bundle = buildSyntheticR44PreviewBundle({ gatePath: GATE_PATH });
  const badgeCodes = bundle.normalReport.verdictSection.unverifiedScopeAndValueBadges.map((b) => b.badge);
  assert.ok(badgeCodes.includes('FAIL_NOT_VERIFIED_ON_SINGLE_NORMAL_VM_RUN'));
  assert.ok(badgeCodes.includes('FAIL_NOT_VERIFIED_PHYSICAL_HARDWARE'));
  assert.ok(badgeCodes.includes('FAIL_NOT_OFFICIAL_SCORE_OR_SUBMISSION'));

  const mutated = structuredClone(bundle.normalReport);
  mutated.measurementSection.perJobMeasurements[0].completionLatency.msDisplay = '6.037292';
  const mutatedHtml = renderR44LiveDemoHtml(mutated);
  assert.match(mutatedHtml, /FAIL_UNVERIFIED \(FAIL_TIME_UNIT_LABEL_MISSING:j1_comp\)/);
});

test('R44-NEW-T04 [SYNTHETIC TEST FIXTURE — 측정과 판정의 엄격한 분리] 시작 지연(1.226000ms <= 50ms)은 공식 고정 오라클 PASS를 유지하면서, 실험 완료 기준(80ms, isOfficialVerdict=false) 초과 시 공식 시작 판정과 실험 완료 표시가 서로 오염되지 않음을 검증한다', () => {
  const fxOver = buildSyntheticR43Fixture({
    session: '44b10006',
    scenario: 'overrun_completion_final',
    completionBudgetNs: 80_000_000,
  });
  const report = buildR44MeasurementAndVerdictReport({
    gatePath: GATE_PATH,
    scope: 'synthetic-fixture',
    plan: fxOver.plan,
    ledgerTxt: fxOver.ledger,
    traceOriginalTxt: fxOver.traceOriginal,
    formatZNowrapTxt: fxOver.formatZNowrap,
  });

  assert.equal(report.overallDemoStatus, 'MEASUREMENT_AND_50MS_START_VERDICT_SEPARATELY_VERIFIED');
  assert.equal(report.measurementSection.verified, true);
  assert.equal(report.measurementSection.summaryMaximums.maxKernelStartLatency.msDisplay, '1.226000 ms');
  assert.equal(report.measurementSection.summaryMaximums.maxKernelCompletionLatency.msDisplay, '89.233000 ms');

  // Official 50ms start oracle stays PASS 8/8; experimental 80ms completion display reports EXCEEDED separately
  assert.equal(report.verdictSection.officialLocked50msStartOracle.isLockedBaselineRule, true);
  assert.equal(report.verdictSection.officialLocked50msStartOracle.verdict, 'PASS');
  assert.equal(
    report.verdictSection.officialLocked50msStartOracle.onTimeJobsSummary,
    '8/8 ON_TIME_START (<= 50.000000 ms)',
  );
  assert.equal(report.verdictSection.experimentalCompletionDisplayReference.isOfficialVerdict, false);
  assert.equal(
    report.verdictSection.experimentalCompletionDisplayReference.comparisonStatus,
    'EXCEEDED_OR_WITHHELD_EXPERIMENTAL_REFERENCE',
  );
});

test('R44-NEW-T05 [SYNTHETIC TEST FIXTURE — 이전 파일 삭제·덮어쓰기 금지 검증] R44 평가·CLI가 기존 파일을 단 하나도 삭제하지 않고(filesDeletedCount=0), 기존 출력 파일 덮어쓰기를 거부하며, QNX R44 스크립트에 rm/unlink 및 GNU sed가 0건임을 검증한다', (t) => {
  const outRoot = mkdtempSync(join(tmpdir(), 'tg-r44-nodelete-'));
  const priorSentinel = join(outRoot, 'prior-existing-artifact.keep');
  writeFileSync(priorSentinel, 'DO_NOT_DELETE_PRIOR_DATA\n', 'utf8');

  const firstRun = spawnSync(
    process.execPath,
    [R44_CLI, '--synthetic-preview', '--out-dir', outRoot],
    { encoding: 'utf8', timeout: 15_000 },
  );
  assert.equal(firstRun.status, 0, firstRun.stderr);
  assert.equal(readFileSync(priorSentinel, 'utf8'), 'DO_NOT_DELETE_PRIOR_DATA\n');
  assert.ok(existsSync(join(outRoot, 'r44-live-target-demo-report.json')));
  assert.ok(existsSync(join(outRoot, 'r44-live-target-demo-screen.html')));

  // Second run to the same directory WITHOUT --overwrite-current-report-only MUST refuse to overwrite
  const secondRun = spawnSync(
    process.execPath,
    [R44_CLI, '--synthetic-preview', '--out-dir', outRoot],
    { encoding: 'utf8', timeout: 15_000 },
  );
  assert.equal(secondRun.status, 2);
  assert.match(secondRun.stderr, /NO_DELETE_NO_OVERWRITE_GUARD/);
  assert.equal(readFileSync(priorSentinel, 'utf8'), 'DO_NOT_DELETE_PRIOR_DATA\n');

  const shSrc = readFileSync(R44_QNX_SH, 'utf8');
  const codeLines = shSrc
    .split(/\r?\n/)
    .filter((l) => !l.trimStart().startsWith('#'))
    .join('\n');
  assert.doesNotMatch(codeLines, /\b(rm|rmdir|unlink|sed)\b/);

  // Check the shipped guard on every host, including keyless Windows without POSIX sh.
  // Require a real if / exit 2 block before the first capture side effect, not an error string alone.
  const qnxOsGuards = [...codeLines.matchAll(/^if \[ "\$\(uname -s 2>\/dev\/null \|\| printf 'NON_QNX'\)" != "QNX" \]; then\r?\n[ \t]+printf '%s\\n' '\[ERROR\] Refusing to execute: R44 live guest demo script runs ONLY on a QNX 8\.0 target\.' >&2\r?\n[ \t]+exit 2\r?\nfi$/gm)];
  assert.equal(qnxOsGuards.length, 1, 'QNX-only guard must refuse non-QNX hosts with exit 2');
  const versionGuard = codeLines.indexOf('case "$(uname -r)" in');
  const captureMkdir = codeLines.indexOf('mkdir "$RUN_DIR"');
  const tracer = codeLines.indexOf('tracelogger -s 4');
  assert.ok(qnxOsGuards[0].index < versionGuard && versionGuard < captureMkdir && captureMkdir < tracer,
    'OS and version guards must precede all capture writes in the guest script');
  const nonQnxRun = spawnSync('sh', [R44_QNX_SH, 'cam_r44_test1', '/proc/boot/traceprinter'], {
    encoding: 'utf8',
    timeout: 5_000,
  });
  if (process.platform === 'win32' && nonQnxRun.error?.code === 'ENOENT') {
    t.diagnostic('POSIX sh not installed: source guard and Windows runtime checks passed; actual non-QNX shell subprocess not run on this host.');
  } else {
    assert.ifError(nonQnxRun.error);
    assert.equal(nonQnxRun.status, 2);
    assert.match(nonQnxRun.stderr, /runs ONLY on a QNX 8\.0 target/);
  }
});

test('R44-NEW-T06 [SYNTHETIC TEST FIXTURE — 읽기 전용 로컬 캡처 폴더 검수] 5/5 SHA-256 매니페스트(OpenSSL 1.1 및 3.x 공백 포맷 호환), 1..5 순서 가시 표시 카드, 양 형식 덤프 1:1 대조를 캡처 폴더 내부 변경·삭제 없이 수행한다', () => {
  const caseDir = mkdtempSync(join(tmpdir(), 'tg-r44-readonly-case-'));
  const fx = buildSyntheticR43Fixture({
    session: '44b10007',
    scenario: 'normal',
    completionBudgetNs: 80_000_000,
  });
  const rawContent = 'SYNTHETIC_KEV_R44_CASE_DIR_FIXTURE\n';
  const planTxt = `${JSON.stringify(fx.plan, null, 2)}\n`;

  writeFileSync(join(caseDir, 'raw.kev'), rawContent, 'utf8');
  writeFileSync(join(caseDir, 'plan.r43.json'), planTxt, 'utf8');
  writeFileSync(join(caseDir, 'ledger.r43.original'), fx.ledger, 'utf8');
  writeFileSync(join(caseDir, 'trace.original'), fx.traceOriginal, 'utf8');
  writeFileSync(join(caseDir, 'format-z.nowrap'), fx.formatZNowrap, 'utf8');

  const rawSha = sha256Buf(rawContent);
  const planSha = sha256Buf(planTxt);
  const ledgerSha = sha256Buf(fx.ledger);
  const origSha = sha256Buf(fx.traceOriginal);
  const fzSha = sha256Buf(fx.formatZNowrap);

  writeFileSync(
    join(caseDir, 'manifest.sha256'),
    [
      `SHA2-256 (raw.kev)= ${rawSha}`,
      `SHA2-256 (plan.r43.json)= ${planSha}`,
      `SHA2-256 (ledger.r43.original)= ${ledgerSha}`,
      `SHA2-256 (trace.original)= ${origSha}`,
      `SHA2-256 (format-z.nowrap)= ${fzSha}`,
      '',
    ].join('\n'),
    'utf8',
  );

  const id = mintEphemeralRunIdentity(fx.plan.session);
  writeFileSync(
    join(caseDir, 'ephemeral-display-card.txt'),
    serializeOrderedEphemeralDisplayCard({
      runId: id.runId,
      ephemeralRandomValue: id.ephemeralRandomValue,
      sessionHex: fx.plan.session,
      rawKevSha256: rawSha,
      traceOriginalSha256: origSha,
    }),
    'utf8',
  );

  const report = inspectR44CaptureDirectoryReadOnly({
    gatePath: GATE_PATH,
    caseDir,
    requireVisibleDisplayCard: true,
  });

  assert.equal(report.overallDemoStatus, 'MEASUREMENT_AND_50MS_START_VERDICT_SEPARATELY_VERIFIED');
  assert.equal(report.provenance.isSyntheticFixture, true);
  assert.equal(report.artifactShaContinuity.matchedCount, 5);
  assert.equal(report.visibleScreenDisplayLayer.present, true);
  assert.equal(report.visibleScreenDisplayLayer.card.runId, id.runId);
  assert.equal(report.provenance.noPriorFilesDeletedPolicy.filesDeletedCount, 0);
  assert.equal(report.provenance.noPriorFilesDeletedPolicy.tempFilesCreatedCount, 0);
});

test('R44-NEW-T07 [SYNTHETIC TEST FIXTURE — 불변 50ms 오라클·정본 해시·무누출 프리플라이트 유지] native-gate.mjs(7765b10d…a35f) 및 정본 QNX 파일 해시 불변과 비공개 보류(REVIEW_PENDING) 상태를 확인한다', () => {
  assert.equal(sha256Buf(readFileSync(GATE_PATH)), PINNED_NATIVE_GATE_SHA256);
  assert.equal(PINNED_BUDGET_NS, 50_000_000);

  const pf = runPreflightAudit({ kitRoot: KIT_ROOT });
  assert.equal(pf.status, 'PREFLIGHT_PASS');
  assert.equal(pf.fileClassification.denylistViolationsCount, 0);
  assert.equal(pf.fileClassification.unlistedStrayFilesCount, 0);
  assert.equal(pf.prePublicPushChecklist.rootOsiLicensePresentNow, false);
});
