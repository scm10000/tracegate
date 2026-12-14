/**
 * TraceGate R42 — Dedicated New Test Suite for First-Time Judge Single-Screen Local HTML Overview,
 *                 3-Zone Provenance Separation, Missing/Failure Actionable Triage, and
 *                 Deterministic Reading-Order Verification (Zero Unmeasured Human-Time Claims)
 * File: tests/r42-first-time-judge-screen.test.mjs
 *
 * TEST SEPARATION NOTICE:
 *   This file contains ONLY the NEW R42 tests (R42-NEW-T01 .. R42-NEW-T06), strictly separated
 *   from the 32 existing R33-R41 regression tests (r33, r34, r36, r37, r39, r40, r41).
 *
 * STRICT PROVENANCE DISCLOSURE:
 *   All modified/mocked receipts and reports constructed inside this test file are SYNTHETIC TEST
 *   INPUTS used solely to verify schema routing and fail-closed error handling. No physical
 *   hardware execution, human usability stopwatch study, official contest score, or public release
 *   is performed or claimed.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PINNED_BUDGET_NS,
  PINNED_NATIVE_GATE_SHA256,
  computeCanonicalObjectSha256,
  sha256Buf,
} from '../r39-host-verify-wrapper.mjs';
import {
  PINNED_ARCHIVED_LINUX_S1_RECEIPT_SHA256,
  runPreflightAudit,
} from '../r39-preflight-and-repro.mjs';
import {
  R42_JUDGE_OVERVIEW_SCHEMA,
  buildJudgeFirstScreenModel,
  renderJudgeFirstScreenHtml,
} from '../r42-first-time-judge-overview.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = dirname(HERE);
const GATE_PATH = join(KIT_ROOT, 'native-gate.mjs');
const OVERVIEW_CLI = join(KIT_ROOT, 'r42-first-time-judge-overview.mjs');
const REPORTS_DIR = join(KIT_ROOT, 'reports');

function defaultPaths(dir = REPORTS_DIR) {
  return {
    preflightPath: join(dir, 'r41-preflight-report.json'),
    reproParityPath: join(dir, 'r41-repro-parity-report.json'),
    keylessDemoSummaryPath: join(dir, 'r41-keyless-synthetic-demo-summary.json'),
    measuredReferenceAuditPath: join(dir, 'r41-measured-reference-audit.json'),
    singleCaseReceiptPath: join(dir, 'r41-synthetic-single-case-receipt.json'),
    continuityAuditPath: join(dir, 'r41-synthetic-continuity-audit.json'),
  };
}

test('R42-NEW-T01 [읽기 전용 기존 리포트 소비 및 3구역 출처 분리 검증] OS 읽기 전용(0o444) 잠금 아래 기존 리포트를 한 글자도 바꾸지 않고 소비하며, 동봉된 합성 단일 영수증을 실제 QNX 구역(Zone 1)으로 승격시키지 않고 Zone 2(합성/호스트)로 엄격히 분리한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r42-t01-ro-'));
  const copiedFiles = [];
  try {
    const srcPaths = defaultPaths(REPORTS_DIR);
    const localPaths = {};
    const beforeShas = {};

    for (const [k, src] of Object.entries(srcPaths)) {
      const dst = join(tmp, src.split(/[\\/]/).pop());
      cpSync(src, dst);
      chmodSync(dst, 0o444);
      copiedFiles.push(dst);
      localPaths[k] = dst;
      beforeShas[k] = sha256Buf(readFileSync(dst));
    }

    const model = buildJudgeFirstScreenModel({
      kitRoot: KIT_ROOT,
      ...localPaths,
    });

    assert.equal(model.schema, R42_JUDGE_OVERVIEW_SCHEMA);
    assert.equal(
      model.overallStatus,
      'BASELINE_AND_SYNTHETIC_VERIFIED__LIVE_SINGLE_RUN_NOT_ATTACHED',
    );
    assert.equal(model.counts.blockingFailuresCount, 0);
    assert.equal(model.counts.missingInputsCount, 0);

    // Zone 1 has ONLY the 50-capture reference matrix + explicit NOT_ATTACHED disclosure (zero synthetic promotion!)
    const z1Ids = model.step2Zone1QnxVirtualTarget.map((i) => i.id);
    assert.deepEqual(z1Ids, ['QNX-VIRTUAL-50-MATRIX', 'QNX-VIRTUAL-LIVE-SINGLE-STATUS']);

    // Zone 2 holds Preflight, Repro Parity, Keyless S1..S8, AND the synthetic single receipt + synthetic continuity audit
    const z2Ids = model.step3Zone2SyntheticAndHostOnly.map((i) => i.id);
    assert.deepEqual(z2Ids, [
      'HOST-PREFLIGHT',
      'HOST-REPRO-PARITY',
      'SYNTHETIC-KEYLESS-S1-S8',
      'SYNTHETIC-SINGLE-RECEIPT',
      'SYNTHETIC-CONTINUITY-AUDIT',
    ]);

    // Zone 3 discloses all 6 unverified/held boundaries
    assert.equal(model.step4Zone3UnverifiedAndHeld.length, 6);

    // Verify 0 bytes mutated in any consumed JSON file
    for (const [k, dst] of Object.entries(localPaths)) {
      assert.equal(sha256Buf(readFileSync(dst)), beforeShas[k]);
    }
  } finally {
    for (const f of copiedFiles) {
      try {
        chmodSync(f, 0o644);
      } catch {}
    }
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R42-NEW-T02 [SYNTHETIC SCHEMA-ROUTING MOCK — 비합성 로컬 QNX 단일 실행 영수증 라우팅 및 영수증↔연속성 감사 교차 불일치 차단] 비합성 플래그의 정합한 영수증·감사 쌍은 Zone 1로 배치하되, 서로 다른 실행의 영수증과 연속성 감사를 섞으면 즉시 VERIFICATION_FAILED_FAIL_CLOSED로 차단한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r42-t02-route-'));
  try {
    const base = defaultPaths(REPORTS_DIR);
    const rec = JSON.parse(readFileSync(base.singleCaseReceiptPath, 'utf8'));
    const aud = JSON.parse(readFileSync(base.continuityAuditPath, 'utf8'));

    // Re-sign mock non-synthetic pair purely to test schema routing & cross-binding
    rec.provenanceBoundary.isSyntheticFixture = false;
    rec.provenanceBoundary.provenanceClass = 'LOCAL_USER_SUPPLIED_QNX8_EXPORT__ORIGIN_NOT_ATTESTED';
    const {
      receiptPayloadSha256: _rOld,
      visibleScreenDisplayVerification: vis,
      hostRuntimeMetadata: meta,
      ...recCanon
    } = rec;
    rec.receiptPayloadSha256 = computeCanonicalObjectSha256(recCanon);
    rec.visibleScreenDisplayVerification = vis;
    rec.hostRuntimeMetadata = meta;

    aud.isSyntheticFixture = false;
    aud.receiptPayloadSha256 = rec.receiptPayloadSha256;
    aud.cryptographicByteLinkage.receiptPayloadSha256 = rec.receiptPayloadSha256;
    const { continuityAuditSha256: _aOld, ...audBody } = aud;
    aud.continuityAuditSha256 = computeCanonicalObjectSha256(audBody);

    const recPath = join(tmp, 'mock-local-qnx-receipt.json');
    const audPath = join(tmp, 'mock-local-qnx-audit.json');
    writeFileSync(recPath, `${JSON.stringify(rec, null, 2)}\n`, 'utf8');
    writeFileSync(audPath, `${JSON.stringify(aud, null, 2)}\n`, 'utf8');

    const okModel = buildJudgeFirstScreenModel({
      kitRoot: KIT_ROOT,
      ...base,
      singleCaseReceiptPath: recPath,
      continuityAuditPath: audPath,
      requireLiveQnxSingleRun: true,
    });
    assert.equal(
      okModel.overallStatus,
      'LOCAL_QNX_VIRTUAL_AND_HOST_VERIFIED__PUBLIC_RELEASE_HELD',
    );
    assert.ok(
      okModel.step2Zone1QnxVirtualTarget.some((i) => i.id === 'QNX-VIRTUAL-LIVE-SINGLE-RECEIPT'),
    );
    assert.ok(
      okModel.step2Zone1QnxVirtualTarget.some((i) => i.id === 'QNX-VIRTUAL-LIVE-CONTINUITY'),
    );

    // Cross-mismatch: pair mock non-synthetic receipt with original synthetic continuity audit -> FAIL CLOSED!
    const mismatchModel = buildJudgeFirstScreenModel({
      kitRoot: KIT_ROOT,
      ...base,
      singleCaseReceiptPath: recPath,
      continuityAuditPath: base.continuityAuditPath,
    });
    assert.equal(mismatchModel.overallStatus, 'VERIFICATION_FAILED_FAIL_CLOSED');
    assert.ok(
      mismatchModel.step1ImmediateTriageActions.some((a) =>
        a.code.includes('RECEIPT_CONTINUITY_CROSS_MISMATCH'),
      ),
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R42-NEW-T03 [결측 표시 검증 — 필수 입력 누락 시 임의 PASS 생성 금지 및 즉시 실행 명령 표시] 필수 JSON이 없거나 --require-live-single-run 조건에서 합성 영수증만 있을 때 ACTION_REQUIRED_MISSING_INPUT과 정확한 복구 명령을 표시한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r42-t03-missing-'));
  try {
    const base = defaultPaths(REPORTS_DIR);

    // 1) Missing preflight report & missing measured-reference audit
    const missingModel = buildJudgeFirstScreenModel({
      kitRoot: KIT_ROOT,
      ...base,
      preflightPath: join(tmp, 'nonexistent-preflight.json'),
      measuredReferenceAuditPath: join(tmp, 'nonexistent-measured-ref.json'),
    });

    assert.equal(missingModel.overallStatus, 'ACTION_REQUIRED_MISSING_INPUT');
    assert.equal(missingModel.counts.missingInputsCount, 2);
    assert.ok(
      missingModel.step1ImmediateTriageActions.some(
        (a) =>
          a.code === 'MISSING_REQUIRED_INPUT:PREFLIGHT_REPORT' &&
          a.nextCommand.includes('node r39-preflight-and-repro.mjs --preflight'),
      ),
    );
    assert.ok(
      missingModel.step1ImmediateTriageActions.some(
        (a) =>
          a.code === 'MISSING_REQUIRED_INPUT:MEASURED_REFERENCE_AUDIT' &&
          a.nextCommand.includes('--audit-reference measured-reference.json'),
      ),
    );

    const missingHtml = renderJudgeFirstScreenHtml(missingModel);
    assert.ok(missingHtml.includes('ACTION_REQUIRED_MISSING_INPUT'));
    assert.ok(missingHtml.includes('MISSING_REQUIRED_INPUT:PREFLIGHT_REPORT'));

    // 2) CLI --require-live-single-run --strict-exit with only bundled synthetic reports -> exits 1!
    const cli = spawnSync(
      process.execPath,
      [OVERVIEW_CLI, '--require-live-single-run', '--strict-exit'],
      { encoding: 'utf8', timeout: 15_000 },
    );
    assert.equal(cli.status, 1);
    const cliOut = JSON.parse(cli.stdout);
    assert.equal(cliOut.overallStatus, 'ACTION_REQUIRED_MISSING_INPUT');
    assert.equal(cliOut.counts.missingInputsCount, 1);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R42-NEW-T04 [오류 표시 검증 — 상위 32비트 소실 ERROR_FAIL_CLOSED, 50ms 초과 FAIL, RUN_ID 세션 불일치 변조, 손상 JSON 소비 시 즉시 실패 및 다음 조치 표시]', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r42-t04-failures-'));
  try {
    const base = defaultPaths(REPORTS_DIR);

    // 1) Bundled Windows upper-32-bit loss fail-closed error receipt
    const upperBitFailModel = buildJudgeFirstScreenModel({
      kitRoot: KIT_ROOT,
      ...base,
      singleCaseReceiptPath: join(REPORTS_DIR, 'r41-synthetic-upper-bit-loss-failure-receipt.json'),
      continuityAuditPath: null,
    });
    assert.equal(upperBitFailModel.overallStatus, 'VERIFICATION_FAILED_FAIL_CLOSED');
    assert.ok(
      upperBitFailModel.step1ImmediateTriageActions.some(
        (a) =>
          a.code === 'FAIL_CLOSED_RECEIPT:TRACE_UPPER_32_BITS_LOST_ZEROED_VS_LEDGER' &&
          a.nextCommand.includes('c:0x%016c'),
      ),
    );

    // 2) Validly signed receipt whose 50ms gate verdict is FAIL (100ms delayed job) -> NEVER shown as PASS!
    const lateRec = JSON.parse(readFileSync(base.singleCaseReceiptPath, 'utf8'));
    lateRec.windowsHostVerification.nativeGateVerdicts.qnxDefault.verdict = 'FAIL';
    lateRec.windowsHostVerification.nativeGateVerdicts.qnxDefault.exitCode = 1;
    lateRec.windowsHostVerification.nativeGateVerdicts.qnxDefault.reason =
      '1 job exceeded 50,000,000 ns dispatch-start budget';
    const {
      receiptPayloadSha256: _o,
      visibleScreenDisplayVerification: vis,
      hostRuntimeMetadata: meta,
      ...lateCanon
    } = lateRec;
    lateRec.receiptPayloadSha256 = computeCanonicalObjectSha256(lateCanon);
    lateRec.visibleScreenDisplayVerification = vis;
    lateRec.hostRuntimeMetadata = meta;
    const lateRecPath = join(tmp, 'late-fail-receipt.json');
    writeFileSync(lateRecPath, `${JSON.stringify(lateRec, null, 2)}\n`, 'utf8');

    const lateModel = buildJudgeFirstScreenModel({
      kitRoot: KIT_ROOT,
      ...base,
      singleCaseReceiptPath: lateRecPath,
      continuityAuditPath: null,
    });
    assert.equal(lateModel.overallStatus, 'VERIFICATION_FAILED_FAIL_CLOSED');
    assert.ok(
      lateModel.step1ImmediateTriageActions.some((a) =>
        a.code.includes('SINGLE_CASE_GATE_NON_PASS:qnxDefault=FAIL'),
      ),
    );

    // 3) Receipt with split-session RUN_ID tamper in unhashed visible layer -> caught via verifySavedReceiptIntegrity!
    const splitRec = JSON.parse(readFileSync(base.singleCaseReceiptPath, 'utf8'));
    splitRec.visibleScreenDisplayVerification.card.runId = 'TG39-RUN-77777777-abcd';
    splitRec.visibleScreenDisplayVerification.card.orderedRows[0].value = 'TG39-RUN-77777777-abcd';
    const splitPath = join(tmp, 'split-session-receipt.json');
    writeFileSync(splitPath, `${JSON.stringify(splitRec, null, 2)}\n`, 'utf8');

    const splitModel = buildJudgeFirstScreenModel({
      kitRoot: KIT_ROOT,
      ...base,
      singleCaseReceiptPath: splitPath,
      continuityAuditPath: null,
    });
    assert.equal(splitModel.overallStatus, 'VERIFICATION_FAILED_FAIL_CLOSED');
    assert.ok(
      splitModel.step1ImmediateTriageActions.some((a) =>
        a.code.includes('VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH'),
      ),
    );

    // 4) Malformed JSON file -> caught fail-closed
    const badJsonPath = join(tmp, 'broken.json');
    writeFileSync(badJsonPath, '{"schema": "truncated...', 'utf8');
    const badJsonModel = buildJudgeFirstScreenModel({
      kitRoot: KIT_ROOT,
      ...base,
      reproParityPath: badJsonPath,
    });
    assert.equal(badJsonModel.overallStatus, 'VERIFICATION_FAILED_FAIL_CLOSED');
    assert.ok(
      badJsonModel.step1ImmediateTriageActions.some((a) =>
        a.code.startsWith('MALFORMED_JSON:REPRO_PARITY_REPORT'),
      ),
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R42-NEW-T05 [동일 조건 읽기 순서 비교 및 미측정 사용자 시간 주장 금지 검증] 동일 6개 입력 리포트를 단일 HTML의 고정 1->2->3->4 DOM 순서로 배치하고, humanReadingTimeMeasured=false를 명시해 미측정 시간 단축 주장을 원천 배제한다', () => {
  const model = buildJudgeFirstScreenModel({
    kitRoot: KIT_ROOT,
    ...defaultPaths(REPORTS_DIR),
  });

  assert.equal(model.readingOrderComparison.humanReadingTimeMeasured, false);
  assert.equal(model.readingOrderComparison.unmeasuredTimeClaimProhibited, true);
  assert.equal(model.readingOrderComparison.r41SeparateArtifactsToCrossReferenceCount, 6);
  assert.equal(model.readingOrderComparison.r42UnifiedEntryHtmlScreensCount, 1);

  const html = renderJudgeFirstScreenHtml(model);
  const posStep1 = html.indexOf('data-reading-step="1"');
  const posStep2 = html.indexOf('data-reading-step="2"');
  const posStep3 = html.indexOf('data-reading-step="3"');
  const posStep4 = html.indexOf('data-reading-step="4"');

  assert.ok(posStep1 > 0, 'Step 1 missing');
  assert.ok(posStep2 > posStep1, 'Step 2 (Zone 1 QNX Virtual) must follow Step 1');
  assert.ok(posStep3 > posStep2, 'Step 3 (Zone 2 Synthetic/Host) must follow Step 2');
  assert.ok(posStep4 > posStep3, 'Step 4 (Zone 3 Unverified/Held) must follow Step 3');
  assert.ok(html.includes('humanReadingTimeMeasured=false'));
});

test('R42-NEW-T06 [R41 기준선 불변 오라클 · 50ms · 보관 Linux 영수증 및 무누출 프리플라이트 유지 확인]', () => {
  assert.equal(sha256Buf(readFileSync(GATE_PATH)), PINNED_NATIVE_GATE_SHA256);
  assert.equal(PINNED_BUDGET_NS, 50_000_000);

  const arch = JSON.parse(
    readFileSync(join(REPORTS_DIR, 'r41-archived-linux-s1-receipt.json'), 'utf8'),
  );
  assert.equal(arch.receiptPayloadSha256, PINNED_ARCHIVED_LINUX_S1_RECEIPT_SHA256);

  const pf = runPreflightAudit({ kitRoot: KIT_ROOT });
  assert.equal(pf.status, 'PREFLIGHT_PASS');
  assert.equal(pf.fileClassification.bundledQnxSdkFilesCount, 0);
  assert.equal(pf.fileClassification.denylistViolationsCount, 0);
  assert.equal(pf.prePublicPushChecklist.rootOsiLicensePresentNow, false);
});
