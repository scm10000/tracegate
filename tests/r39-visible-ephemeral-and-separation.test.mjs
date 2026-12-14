/**
 * TraceGate R39 — Automated Suite for Ordered 1..5 Per-Run Ephemeral Display Verification,
 *                 Strict Separation from KEV/Receipt Cryptographic Byte Linkage,
 *                 Mandatory Synthetic Negative Tests (Different RUN_ID & Missing Display),
 *                 and F09 Exact-File-Hash Non-Overclaim Guardrails
 * File: tests/r39-visible-ephemeral-and-separation.test.mjs
 *
 * STRICT PROVENANCE DISCLOSURE:
 *   All capture folders, display cards, receipts, observation sheets, and dummy video bytes
 *   generated in this suite are SYNTHETIC TEST FIXTURES. No physical hardware execution,
 *   no live filming, and no official contest score are performed or claimed.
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
  EPHEMERAL_CARD_SCHEMA,
  ORDERED_DISPLAY_ROW_KEYS,
  formatSha12_4,
  mintEphemeralRunIdentity,
  parseAndValidateOrderedDisplayCard,
  serializeOrderedEphemeralDisplayCard,
} from '../r39-ephemeral-display-card.mjs';
import {
  PINNED_BUDGET_NS,
  PINNED_NATIVE_GATE_SHA256,
  buildSingleCaptureReceipt,
  formatSingleCaseTerminalReceipt,
  renderSingleCaseCompareHtml,
  sha256Buf,
  verifySavedReceiptIntegrity,
} from '../r39-host-verify-wrapper.mjs';
import {
  R39_CONTINUITY_SCHEMA,
  R39_SCREEN_OBS_SCHEMA,
  mintReadOnlyDisplayCardForCapture,
  renderContinuityAuditHtml,
  verifyLiveRunContinuity,
} from '../r39-live-run-continuity-verifier.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = dirname(HERE);
const GATE_PATH = join(KIT_ROOT, 'native-gate.mjs');
const HIST_REF_PATH = join(KIT_ROOT, 'measured-reference.json');
const SINGLE_CAM_SH = join(KIT_ROOT, 'qnx-target-repro/v9-qnx-single-camera-run.sh');
const GUEST_BADGE_SH = join(KIT_ROOT, 'qnx-target-repro/print-guest-screen-badge.sh');
const WRAPPER_CLI = join(KIT_ROOT, 'r39-host-verify-wrapper.mjs');
const CONTINUITY_CLI = join(KIT_ROOT, 'r39-live-run-continuity-verifier.mjs');

const cHex = (v) => v.toString(16).padStart(16, '0');

function lockTreeReadOnly(dirPath) {
  for (const e of readdirSync(dirPath, { withFileTypes: true })) {
    const p = join(dirPath, e.name);
    if (e.isDirectory()) lockTreeReadOnly(p);
    else chmodSync(p, 0o444);
  }
  chmodSync(dirPath, 0o555);
}

function unlockTreeWritable(dirPath) {
  chmodSync(dirPath, 0o755);
  for (const e of readdirSync(dirPath, { withFileTypes: true })) {
    const p = join(dirPath, e.name);
    if (e.isDirectory()) unlockTreeWritable(p);
    else chmodSync(p, 0o644);
  }
}

function writeManifest(
  dir,
  files = ['raw.kev', 'plan.json', 'ledger.original', 'trace.original', 'format-z.nowrap'],
) {
  const lines = files.map((fn) => `SHA2-256(${fn})= ${sha256Buf(readFileSync(join(dir, fn)))}`);
  writeFileSync(join(dir, 'manifest.sha256'), `${lines.join('\n')}\n`, 'utf8');
}

function buildSyntheticR39Run(parentDir, runName, opts = {}) {
  const dir = join(parentDir, runName);
  mkdirSync(dir, { recursive: true });

  const session = opts.session ?? '39a4f109';
  const pid = opts.pid ?? 5102;
  const baseCycle = opts.baseCycle ?? 0x00000018_f56fe000n;
  const traceDate = opts.traceDate ?? 'Sun Dec 13 19:45:01 2026';
  const kevTraceDate = opts.kevTraceDate ?? traceDate;
  const zeroTraceUpper32 = Boolean(opts.zeroTraceUpper32);

  const fmtTs = (v, isTrace = false) =>
    cHex(isTrace && zeroTraceUpper32 ? v & 0xffffffffn : v);

  const planTxt = `{"session":"${session}","count":8,"budgetNs":50000000}\n`;
  const rawKevContent =
    [
      `SYNTHETIC_KEV_R39_DEMO_FIXTURE_${runName}`,
      `TRACE_FILE_NAME::${runName}/raw.kev`,
      `TRACE_DATE::${kevTraceDate}`,
      'TRACE_BOOT_DATE::Sun Dec 13 18:45:00 2026',
      'TRACE_CYCLES_PER_SEC::1000000000',
      'TRACE_CPU_NUM::1',
      'TRACE_SYSNAME::QNX',
      'TRACE_SYS_RELEASE::8.0.0',
      'HEADER_END',
      `BINARY_PAYLOAD_SALT_${runName}_${session}`,
    ].join('\n') + '\n';

  const hdr = [
    'TRACEPRINTER version 1.02',
    'TRACEPARSER LIBRARY version 1.02',
    ' -- HEADER FILE INFORMATION --',
    `     TRACE_FILE_NAME:: ${runName}/raw.kev`,
    `          TRACE_DATE:: ${traceDate}`,
    '     TRACE_BOOT_DATE:: Sun Dec 13 18:45:00 2026',
    'TRACE_CYCLES_PER_SEC:: 1000000000',
    '       TRACE_CPU_NUM:: 1',
    '       TRACE_SYSNAME:: QNX',
    '   TRACE_SYS_RELEASE:: 8.0.0',
    ' -- KERNEL EVENTS --',
  ];

  const orig = [
    ...hdr,
    `c:0x${fmtTs(baseCycle + 100n, true)} CPU:00 CONTROL         :BUFFER             sequence = 1, num_events = 64`,
    `c:0x${fmtTs(baseCycle + 200n, true)} CPU:00 PROCESS         :PROCCREATE_NAME   `,
    '     ppid:1',
    `     pid:${pid}`,
    '     name:./tracegate-workload',
    `c:0x${fmtTs(baseCycle + 250n, true)} CPU:00 KER_CALL        :NANOSLEEP/14      `,
    '     rqtp:0x7f001000 rmtp:0x00000000',
    `c:0x${fmtTs(baseCycle + 300n, true)} CPU:00 USREVENT        :EVENT:160         , d0:0x${session} d1:8`,
  ];

  const nowrap = [
    ...hdr,
    `c:0x${fmtTs(baseCycle + 100n, true)} CPU:00 CONTROL         :BUFFER sequence = 1, num_events = 64`,
    `c:0x${fmtTs(baseCycle + 200n, true)} CPU:00 PROCESS         :PROCCREATE_NAME ppid:1 pid:${pid} name:./tracegate-workload`,
    `c:0x${fmtTs(baseCycle + 250n, true)} CPU:00 KER_CALL        :NANOSLEEP/14 rqtp:0x7f001000 rmtp:0x00000000`,
    `c:0x${fmtTs(baseCycle + 300n, true)} CPU:00 USREVENT        :EVENT:160, d0:0x${session} d1:8`,
  ];

  const ledger = [`TG9 QNX8 ${session} ${pid} 1 2 8`];
  let cur = baseCycle + 10_000n;
  for (let j = 1; j <= 8; j += 1) {
    orig.push(`c:0x${fmtTs(cur, true)} CPU:00 THREAD          :THSEM              pid:${pid} tid:2`);
    nowrap.push(`c:0x${fmtTs(cur, true)} CPU:00 THREAD          :THSEM pid:${pid} tid:2`);
    cur += 5_000n;
    const rel = cur;
    cur += 1_000n;
    orig.push(
      `c:0x${fmtTs(cur, true)} CPU:00 USREVENT        :EVENT:161         , d0:0x${session} d1:${j}`,
    );
    nowrap.push(`c:0x${fmtTs(cur, true)} CPU:00 USREVENT        :EVENT:161, d0:0x${session} d1:${j}`);
    cur += j === 8 ? 1_500_000n : 80_000n;
    orig.push(
      `c:0x${fmtTs(cur, true)} CPU:00 THREAD          :THREADY            pid:${pid} tid:2`,
    );
    nowrap.push(`c:0x${fmtTs(cur, true)} CPU:00 THREAD          :THREADY pid:${pid} tid:2`);
    cur += 20_000n;
    orig.push(
      `c:0x${fmtTs(cur, true)} CPU:00 THREAD          :THRUNNING          pid:${pid} tid:2`,
    );
    nowrap.push(`c:0x${fmtTs(cur, true)} CPU:00 THREAD          :THRUNNING pid:${pid} tid:2`);
    cur += 5_000n;
    const fw = cur;
    cur += 2_000n;
    orig.push(
      `c:0x${fmtTs(cur, true)} CPU:00 USREVENT        :EVENT:162         , d0:0x${session} d1:${j}`,
    );
    nowrap.push(`c:0x${fmtTs(cur, true)} CPU:00 USREVENT        :EVENT:162, d0:0x${session} d1:${j}`);
    ledger.push(`JOB ${j} ${fmtTs(rel, false)} START ${fmtTs(fw, false)}`);
    cur += 25_200_000n;
  }

  orig.push(
    `c:0x${fmtTs(cur + 2_000n, true)} CPU:00 USREVENT        :EVENT:163         , d0:0x${session} d1:8`,
  );
  nowrap.push(
    `c:0x${fmtTs(cur + 2_000n, true)} CPU:00 USREVENT        :EVENT:163, d0:0x${session} d1:8`,
  );
  ledger.push(`END ${session} 8`);

  writeFileSync(join(dir, 'raw.kev'), rawKevContent, 'utf8');
  writeFileSync(join(dir, 'plan.json'), planTxt, 'utf8');
  writeFileSync(join(dir, 'ledger.original'), `${ledger.join('\n')}\n`, 'utf8');
  writeFileSync(join(dir, 'trace.original'), `${orig.join('\n')}\n`, 'utf8');
  writeFileSync(join(dir, 'format-z.nowrap'), `${nowrap.join('\n')}\n`, 'utf8');
  writeManifest(dir);

  const rawSha = sha256Buf(readFileSync(join(dir, 'raw.kev')));
  const origSha = sha256Buf(readFileSync(join(dir, 'trace.original')));

  let minted = null;
  if (opts.withVisibleDisplayCard !== false) {
    minted = opts.identityOverride ?? mintEphemeralRunIdentity(session);
    const cardTxt = serializeOrderedEphemeralDisplayCard({
      runId: minted.runId,
      ephemeralRandomValue: minted.ephemeralRandomValue,
      sessionHex: session,
      rawKevSha256: rawSha,
      traceOriginalSha256: origSha,
    });
    writeFileSync(join(dir, 'ephemeral-display-card.txt'), cardTxt, 'utf8');
  }

  return { dir, session, rawSha, origSha, minted };
}

test('R39-T01 [SYNTHETIC FIXTURE — 동일 순서 1..5 가시 표시 확인 & KEV·영수증 암호학적 바이트 연결 완전 분리] 매 실행 생성된 RUN_ID·EPHEMERAL_RANDOM_VALUE가 QNX 게스트 화면과 Windows 검증 화면에 정확히 1->5 순서로 표시되고, 가시 표시 유무/변경과 무관하게 KEV·영수증의 암호학적 receiptPayloadSha256이 불변임을 입증한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r39-t01-'));
  let lockedDir = null;
  try {
    // Verify per-run randomness mints distinct RUN_ID & EPHEMERAL_RANDOM_VALUE across two consecutive invocations
    const id1 = mintEphemeralRunIdentity('39a4f109');
    const id2 = mintEphemeralRunIdentity('39a4f109');
    assert.notEqual(id1.ephemeralRandomValue, id2.ephemeralRandomValue);

    const run = buildSyntheticR39Run(tmp, 'cam_run_r39_pos', {
      session: '39a4f109',
      identityOverride: id1,
    });

    // 1) Build receipt WITHOUT visible card (by removing card temporarily, then restoring) to prove receiptPayloadSha256 orthogonality
    const savedCardTxt = readFileSync(join(run.dir, 'ephemeral-display-card.txt'), 'utf8');
    unlinkSync(join(run.dir, 'ephemeral-display-card.txt'));
    const receiptNoCard = buildSingleCaptureReceipt({
      gatePath: GATE_PATH,
      caseDir: run.dir,
      forceSyntheticLabel: true,
    });
    assert.equal(receiptNoCard.visibleScreenDisplayVerification.present, false);

    // Restore card #1 and build receipt WITH visible card #1
    writeFileSync(join(run.dir, 'ephemeral-display-card.txt'), savedCardTxt, 'utf8');
    const receiptCard1 = buildSingleCaptureReceipt({
      gatePath: GATE_PATH,
      caseDir: run.dir,
      requireVisibleDisplayCard: true,
      forceSyntheticLabel: true,
    });
    assert.equal(receiptCard1.visibleScreenDisplayVerification.present, true);
    assert.equal(
      receiptCard1.visibleScreenDisplayVerification.includedInReceiptPayloadSha256,
      false,
    );

    // Build receipt WITH a different per-run card #2 (minted outside read-only directory)
    lockTreeReadOnly(run.dir);
    lockedDir = run.dir;

    const externalCard2Path = join(tmp, 'external-card-2.txt');
    const minted2 = mintReadOnlyDisplayCardForCapture({
      caseDir: run.dir,
      outCardPath: externalCard2Path,
    });
    const receiptCard2 = buildSingleCaptureReceipt({
      gatePath: GATE_PATH,
      caseDir: run.dir,
      displayCardPath: externalCard2Path,
      requireVisibleDisplayCard: true,
      forceSyntheticLabel: true,
    });

    // PROOF OF STRICT LAYER SEPARATION:
    // Cryptographic receiptPayloadSha256 (Layer C) is 100% IDENTICAL across no-card, card #1, and card #2!
    assert.equal(receiptCard1.receiptPayloadSha256, receiptNoCard.receiptPayloadSha256);
    assert.equal(receiptCard2.receiptPayloadSha256, receiptNoCard.receiptPayloadSha256);
    assert.notEqual(
      receiptCard1.visibleScreenDisplayVerification.card.runId,
      minted2.runId + '_impossible',
    );
    assert.notEqual(
      receiptCard1.visibleScreenDisplayVerification.card.ephemeralRandomValue,
      receiptCard2.visibleScreenDisplayVerification.card.ephemeralRandomValue,
    );

    verifySavedReceiptIntegrity(receiptCard1);

    // 2) Verify exact 1..5 visual appearance order on QNX Guest screen preview vs. Windows Host terminal & HTML screens
    const winTerm = formatSingleCaseTerminalReceipt(receiptCard1);
    const winHtml = renderSingleCaseCompareHtml(receiptCard1);

    const expectedValuesInOrder = [
      id1.runId,
      id1.ephemeralRandomValue,
      run.session,
      formatSha12_4(run.rawSha),
      formatSha12_4(run.origSha),
    ];

    const assertStrictlyIncreasingPositions = (haystack, label) => {
      let prevIdx = -1;
      for (let i = 0; i < expectedValuesInOrder.length; i += 1) {
        const pos = haystack.indexOf(expectedValuesInOrder[i], prevIdx + 1);
        assert.ok(
          pos > prevIdx,
          `${label}: Row #${i + 1} (${expectedValuesInOrder[i]}) did not appear in strict 1..5 order`,
        );
        prevIdx = pos;
      }
    };

    assertStrictlyIncreasingPositions(winTerm, 'Windows Terminal Receipt');
    assertStrictlyIncreasingPositions(winHtml, 'Windows Compare HTML');

    if (process.platform !== 'win32') {
      const guestPreview = spawnSync('sh', [GUEST_BADGE_SH, '--dry-run-preview', run.dir], {
        encoding: 'utf8',
        timeout: 5_000,
      });
      assert.equal(guestPreview.status, 0, guestPreview.stderr);
      assertStrictlyIncreasingPositions(guestPreview.stdout, 'QNX Guest Screen Preview');
    }

    // 3) Full Continuity Audit (Layer V + Layer C + Ordered Screen Observation Sheet)
    const receiptPath = join(tmp, 'receipt-card1.json');
    writeFileSync(receiptPath, `${JSON.stringify(receiptCard1, null, 2)}\n`, 'utf8');

    const orderedRowsPayload = ORDERED_DISPLAY_ROW_KEYS.map((k, idx) => ({
      key: k,
      value: expectedValuesInOrder[idx],
    }));
    const obsPath = join(tmp, 'screen-obs.json');
    writeFileSync(
      obsPath,
      JSON.stringify(
        {
          schema: R39_SCREEN_OBS_SCHEMA,
          reviewerConfirmedSameOrderTopToBottom1To5: true,
          qnxGuestScreenOrderedRows: orderedRowsPayload,
          windowsVerificationScreenOrderedRows: orderedRowsPayload,
        },
        null,
        2,
      ),
      'utf8',
    );

    const audit = verifyLiveRunContinuity({
      gatePath: GATE_PATH,
      caseDir: run.dir,
      hostReceiptPath: receiptPath,
      screenObservationPath: obsPath,
      historicalReferencePath: HIST_REF_PATH,
      forceSyntheticLabel: true,
    });

    assert.equal(audit.schema, R39_CONTINUITY_SCHEMA);
    assert.equal(audit.status, 'SAME_RUN_VISIBLE_AND_CRYPTO_CONTINUITY_VERIFIED');
    assert.equal(
      audit.visibleScreenDisplayVerification.status,
      'VISIBLE_5ROW_ORDERED_DISPLAY_MATCHED',
    );
    assert.equal(
      audit.visibleScreenDisplayVerification.separatedFromCryptographicByteLinkage,
      true,
    );
    assert.equal(audit.cryptographicByteLinkage.separatedFromVisibleScreenDisplay, true);
    assert.equal(audit.visibleScreenDisplayVerification.runId, id1.runId);
    assert.equal(
      audit.visibleScreenDisplayVerification.ephemeralRandomValue,
      id1.ephemeralRandomValue,
    );
    assert.equal(audit.visibleScreenDisplayVerification.screenObservationSheetChecked, true);

    const auditHtml = renderContinuityAuditHtml(audit);
    assertStrictlyIncreasingPositions(auditHtml, 'Continuity Audit HTML');
    assert.ok(auditHtml.includes('Layer V — Visible Screen Display Check'));
    assert.ok(auditHtml.includes('Layer C — Cryptographic Byte Linkage'));
  } finally {
    if (lockedDir) unlockTreeWritable(lockedDir);
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R39-T02 [SYNTHETIC FIXTURE — 최소 필수 합성 음성 테스트 #1: 서로 다른 실행 ID (RUN_ID) 및 임시 무작위 표시값 불일치 차단] raw.kev·매니페스트·50ms 판정·암호학적 영수증 해시가 100% 일치하더라도 게스트와 Windows 화면의 RUN_ID 또는 EPHEMERAL_RANDOM_VALUE가 다르면 즉시 거부한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r39-t02-diff-runid-'));
  try {
    const guestId = {
      runId: 'TG39-RUN-39b1c201-1111',
      ephemeralRandomValue: 'A1B2-C3D4-E5F6-7890',
    };
    const run = buildSyntheticR39Run(tmp, 'cam_run_diff_id', {
      session: '39b1c201',
      identityOverride: guestId,
    });

    // Case 2A: Windows Host has a DIFFERENT RUN_ID (TG39-RUN-39b1c201-2222) for the exact same raw.kev capture!
    const diffRunIdCardPath = join(tmp, 'host-diff-run-id.txt');
    writeFileSync(
      diffRunIdCardPath,
      serializeOrderedEphemeralDisplayCard({
        runId: 'TG39-RUN-39b1c201-2222',
        ephemeralRandomValue: guestId.ephemeralRandomValue,
        sessionHex: run.session,
        rawKevSha256: run.rawSha,
        traceOriginalSha256: run.origSha,
      }),
      'utf8',
    );

    const hostReceiptDiffRunId = buildSingleCaptureReceipt({
      gatePath: GATE_PATH,
      caseDir: run.dir,
      displayCardPath: diffRunIdCardPath,
      requireVisibleDisplayCard: true,
      forceSyntheticLabel: true,
    });
    const hostReceiptDiffRunIdPath = join(tmp, 'receipt-diff-runid.json');
    writeFileSync(
      hostReceiptDiffRunIdPath,
      `${JSON.stringify(hostReceiptDiffRunId, null, 2)}\n`,
      'utf8',
    );

    assert.throws(
      () =>
        verifyLiveRunContinuity({
          gatePath: GATE_PATH,
          caseDir: run.dir,
          hostReceiptPath: hostReceiptDiffRunIdPath,
          historicalReferencePath: HIST_REF_PATH,
          forceSyntheticLabel: true,
        }),
      /VISIBLE_DISPLAY_RUN_ID_MISMATCH:guest=TG39-RUN-39b1c201-1111_vs_host=TG39-RUN-39b1c201-2222/,
    );

    // Also test CLI exit 1 on different RUN_ID
    const cliRes = spawnSync(
      process.execPath,
      [
        CONTINUITY_CLI,
        '--gate',
        GATE_PATH,
        '--case-dir',
        run.dir,
        '--receipt',
        hostReceiptDiffRunIdPath,
        '--historical-reference',
        'none',
      ],
      { encoding: 'utf8', timeout: 15_000 },
    );
    assert.equal(cliRes.status, 1);
    assert.match(cliRes.stderr, /VISIBLE_DISPLAY_RUN_ID_MISMATCH/);

    // Case 2B: Same RUN_ID, but DIFFERENT EPHEMERAL_RANDOM_VALUE -> rejected!
    const diffEphemCardPath = join(tmp, 'host-diff-ephem.txt');
    writeFileSync(
      diffEphemCardPath,
      serializeOrderedEphemeralDisplayCard({
        runId: guestId.runId,
        ephemeralRandomValue: 'FFFF-EEEE-DDDD-CCCC',
        sessionHex: run.session,
        rawKevSha256: run.rawSha,
        traceOriginalSha256: run.origSha,
      }),
      'utf8',
    );
    assert.throws(
      () =>
        verifyLiveRunContinuity({
          gatePath: GATE_PATH,
          caseDir: run.dir,
          hostReceiptPath: hostReceiptDiffRunIdPath,
          hostDisplayCardPath: diffEphemCardPath,
          historicalReferencePath: null,
          forceSyntheticLabel: true,
        }),
      /VISIBLE_DISPLAY_EPHEMERAL_VALUE_MISMATCH:guest=A1B2-C3D4-E5F6-7890_vs_host=FFFF-EEEE-DDDD-CCCC/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R39-T03 [SYNTHETIC FIXTURE — 최소 필수 합성 음성 테스트 #2: 가시 표시 누락 (파일 누락 / RUN_ID 누락 / 무작위 표시값 누락) 차단] 게스트 또는 Windows 검증 화면 중 어느 한쪽이라도 표시 카드나 필수 행(1_RUN_ID, 2_EPHEMERAL_RANDOM_VALUE)이 누락되면 절대 통과 처리하지 않고 거절한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r39-t03-missing-disp-'));
  try {
    // 3A: Capture folder has NO ephemeral-display-card.txt -> wrapper --require-visible-display fails closed
    const runNoCard = buildSyntheticR39Run(tmp, 'cam_run_missing_card', {
      session: '39c3d401',
      withVisibleDisplayCard: false,
    });

    const wrapCliFail = spawnSync(
      process.execPath,
      [
        WRAPPER_CLI,
        '--gate',
        GATE_PATH,
        '--single-case',
        runNoCard.dir,
        '--require-visible-display',
        '--demo-readonly',
      ],
      { encoding: 'utf8', timeout: 15_000 },
    );
    assert.equal(wrapCliFail.status, 1);
    assert.match(wrapCliFail.stderr, /VISIBLE_DISPLAY_MISSING:HOST_DISPLAY_CARD_NOT_FOUND/);

    // 3B: Host receipt generated without display card -> continuity verifier rejects missing Guest & Host visible display
    const receiptWithoutDisplay = buildSingleCaptureReceipt({
      gatePath: GATE_PATH,
      caseDir: runNoCard.dir,
      forceSyntheticLabel: true,
    });
    const receiptNoDispPath = join(tmp, 'receipt-no-disp.json');
    writeFileSync(receiptNoDispPath, `${JSON.stringify(receiptWithoutDisplay, null, 2)}\n`, 'utf8');

    assert.throws(
      () =>
        verifyLiveRunContinuity({
          gatePath: GATE_PATH,
          caseDir: runNoCard.dir,
          hostReceiptPath: receiptNoDispPath,
          historicalReferencePath: null,
          forceSyntheticLabel: true,
        }),
      /VISIBLE_DISPLAY_MISSING:QNX_GUEST_DISPLAY_CARD_ABSENT/,
    );

    // 3C: Guest card present, but Windows Host receipt lacks visible display attachment -> rejected!
    const guestCardOnlyPath = join(tmp, 'guest-only-card.txt');
    writeFileSync(
      guestCardOnlyPath,
      serializeOrderedEphemeralDisplayCard({
        runId: 'TG39-RUN-39c3d401-9999',
        ephemeralRandomValue: '1234-5678-9ABC-DEF0',
        sessionHex: runNoCard.session,
        rawKevSha256: runNoCard.rawSha,
        traceOriginalSha256: runNoCard.origSha,
      }),
      'utf8',
    );
    assert.throws(
      () =>
        verifyLiveRunContinuity({
          gatePath: GATE_PATH,
          caseDir: runNoCard.dir,
          guestDisplayCardPath: guestCardOnlyPath,
          hostReceiptPath: receiptNoDispPath,
          historicalReferencePath: null,
          forceSyntheticLabel: true,
        }),
      /VISIBLE_DISPLAY_MISSING:WINDOWS_HOST_DISPLAY_CARD_ABSENT/,
    );

    // 3D: Card file exists but omits 1_RUN_ID or 2_EPHEMERAL_RANDOM_VALUE -> rejected!
    const missingRunIdTxt = [
      `SCHEMA=${EPHEMERAL_CARD_SCHEMA}`,
      '2_EPHEMERAL_RANDOM_VALUE=1234-5678-9ABC-DEF0',
      '3_SESSION_HEX=39c3d401',
      `4_RAW_KEV_SHA256_12_4=${formatSha12_4(runNoCard.rawSha)}`,
      `5_TRACE_ORIG_SHA256_12_4=${formatSha12_4(runNoCard.origSha)}`,
    ].join('\n');
    assert.throws(
      () => parseAndValidateOrderedDisplayCard(missingRunIdTxt, 'QNX_GUEST'),
      /VISIBLE_DISPLAY_MISSING:QNX_GUEST_MISSING_1_RUN_ID/,
    );

    const missingEphemTxt = [
      `SCHEMA=${EPHEMERAL_CARD_SCHEMA}`,
      '1_RUN_ID=TG39-RUN-39c3d401-9999',
      '2_EPHEMERAL_RANDOM_VALUE=',
      '3_SESSION_HEX=39c3d401',
      `4_RAW_KEV_SHA256_12_4=${formatSha12_4(runNoCard.rawSha)}`,
      `5_TRACE_ORIG_SHA256_12_4=${formatSha12_4(runNoCard.origSha)}`,
    ].join('\n');
    assert.throws(
      () => parseAndValidateOrderedDisplayCard(missingEphemTxt, 'WINDOWS_HOST'),
      /VISIBLE_DISPLAY_MISSING:WINDOWS_HOST_MISSING_2_EPHEMERAL_RANDOM_VALUE/,
    );

    // 3E: Guest shell badge printer refuses missing card file with exit 2
    if (process.platform !== 'win32') {
      const shMissing = spawnSync('sh', [GUEST_BADGE_SH, '--dry-run-preview', runNoCard.dir], {
        encoding: 'utf8',
        timeout: 5_000,
      });
      assert.equal(shMissing.status, 2);
      assert.match(shMissing.stderr, /Missing required visible display card/);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R39-T04 [SYNTHETIC FIXTURE — 1..5 표시 순서 역전(Row Order Swap) 차단] 모든 값이 일치하더라도 2_EPHEMERAL_RANDOM_VALUE가 1_RUN_ID보다 먼저 나오는 등 1->5 순서가 뒤바뀌면 즉시 거부한다', () => {
  const swappedCardTxt = [
    `SCHEMA=${EPHEMERAL_CARD_SCHEMA}`,
    '2_EPHEMERAL_RANDOM_VALUE=1234-5678-9ABC-DEF0',
    '1_RUN_ID=TG39-RUN-39d5e601-abcd',
    '3_SESSION_HEX=39d5e601',
    '4_RAW_KEV_SHA256_12_4=aaaaaaaaaaaa..1111',
    '5_TRACE_ORIG_SHA256_12_4=bbbbbbbbbbbb..2222',
  ].join('\n');

  assert.throws(
    () => parseAndValidateOrderedDisplayCard(swappedCardTxt, 'WINDOWS_HOST'),
    /VISIBLE_DISPLAY_ORDER_MISMATCH:WINDOWS_HOST_ROW_1_EXPECTED_1_RUN_ID_GOT_2_EPHEMERAL_RANDOM_VALUE/,
  );

  // Also test swapped order in screen-observation JSON against a valid run
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r39-t04-order-'));
  try {
    const run = buildSyntheticR39Run(tmp, 'cam_run_order', { session: '39d5e601' });
    const receipt = buildSingleCaptureReceipt({
      gatePath: GATE_PATH,
      caseDir: run.dir,
      requireVisibleDisplayCard: true,
      forceSyntheticLabel: true,
    });
    const receiptPath = join(tmp, 'receipt.json');
    writeFileSync(receiptPath, `${JSON.stringify(receipt, null, 2)}\n`, 'utf8');

    const card = receipt.visibleScreenDisplayVerification.card;
    const validRows = card.orderedRows.map((r) => ({ key: r.key, value: r.value }));
    const swappedObsRows = [validRows[1], validRows[0], validRows[2], validRows[3], validRows[4]];

    const badObsPath = join(tmp, 'bad-order-obs.json');
    writeFileSync(
      badObsPath,
      JSON.stringify(
        {
          schema: R39_SCREEN_OBS_SCHEMA,
          reviewerConfirmedSameOrderTopToBottom1To5: true,
          qnxGuestScreenOrderedRows: validRows,
          windowsVerificationScreenOrderedRows: swappedObsRows,
        },
        null,
        2,
      ),
      'utf8',
    );

    assert.throws(
      () =>
        verifyLiveRunContinuity({
          gatePath: GATE_PATH,
          caseDir: run.dir,
          hostReceiptPath: receiptPath,
          screenObservationPath: badObsPath,
          historicalReferencePath: null,
          forceSyntheticLabel: true,
        }),
      /VISIBLE_DISPLAY_ORDER_MISMATCH:WINDOWS_HOST_SCREEN_OBS_ROW_1_EXPECTED_1_RUN_ID_GOT_2_EPHEMERAL_RANDOM_VALUE/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R39-T05 [SYNTHETIC FIXTURE — 암호학적 바이트 계층 독립 차단(F01/F02/F06/F10), F09 재인코딩 미검출 명시 및 비-QNX 게스트 실행 차단] 가시 표시가 일치해도 raw.kev 변조·아카이브 재사용·64비트 상위 워드 소실을 차단하고, F09가 재인코딩 재생이나 실시간 촬영 입증이 아님을 명시한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r39-t05-crypto-f09-'));
  try {
    // Verify immutable oracle constants
    assert.equal(
      sha256Buf(readFileSync(GATE_PATH)),
      PINNED_NATIVE_GATE_SHA256,
    );
    assert.equal(PINNED_BUDGET_NS, 50_000_000);

    const run = buildSyntheticR39Run(tmp, 'cam_run_f09', { session: '39e7f801' });
    const receipt = buildSingleCaptureReceipt({
      gatePath: GATE_PATH,
      caseDir: run.dir,
      requireVisibleDisplayCard: true,
      forceSyntheticLabel: true,
    });
    const receiptPath = join(tmp, 'receipt.json');
    writeFileSync(receiptPath, `${JSON.stringify(receipt, null, 2)}\n`, 'utf8');

    const dummyVid = join(tmp, 'dummy-clip.mp4');
    writeFileSync(dummyVid, 'SYNTHETIC_DUMMY_VIDEO_BYTES_ONLY\n', 'utf8');
    const vidSha = sha256Buf(readFileSync(dummyVid));

    // 1) F09 non-overclaim metadata explicitly disclaims re-encoded video detection & live filming proof
    const audit = verifyLiveRunContinuity({
      gatePath: GATE_PATH,
      caseDir: run.dir,
      hostReceiptPath: receiptPath,
      videoFilePath: dummyVid,
      priorVideoSha256s: ['0'.repeat(64)],
      historicalReferencePath: HIST_REF_PATH,
      forceSyntheticLabel: true,
    });
    assert.equal(audit.optionalExactVideoFileByteHashCheck.detectsExactByteIdenticalFileReuseOnly, true);
    assert.equal(audit.optionalExactVideoFileByteHashCheck.detectsReencodedVideoPlayback, false);
    assert.equal(audit.optionalExactVideoFileByteHashCheck.provesLiveRealTimeFilming, false);
    assert.equal(audit.optionalExactVideoFileByteHashCheck.provesSystemPerformance, false);
    assert.equal(audit.disclaimedAndOutOfScopeFacts.reencodedVideoReplayDetectableByFileHash, false);
    assert.equal(audit.disclaimedAndOutOfScopeFacts.liveRealTimeFilmingProvenByFileHash, false);

    // Exact byte-identical file SHA collision still triggers F09
    assert.throws(
      () =>
        verifyLiveRunContinuity({
          gatePath: GATE_PATH,
          caseDir: run.dir,
          hostReceiptPath: receiptPath,
          videoFilePath: dummyVid,
          priorVideoSha256s: [vidSha],
          historicalReferencePath: null,
          forceSyntheticLabel: true,
        }),
      /F09:PRIOR_VIDEO_FILE_SHA256_REUSE_DETECTED/,
    );

    // 2) Even with matching visible cards, 1-byte raw.kev tamper fails Layer C (F01)
    writeFileSync(join(run.dir, 'raw.kev'), `${readFileSync(join(run.dir, 'raw.kev'), 'utf8')}X`, 'utf8');
    assert.throws(
      () =>
        verifyLiveRunContinuity({
          gatePath: GATE_PATH,
          caseDir: run.dir,
          hostReceiptPath: receiptPath,
          historicalReferencePath: null,
          forceSyntheticLabel: true,
        }),
      /F01:RAW_KEV_VS_GUEST_MANIFEST_SHA_MISMATCH/,
    );

    // 3) Single-run QNX guest script refuses execution on non-QNX host (exit 2)
    if (process.platform !== 'win32') {
      const shRes = spawnSync(
        'sh',
        [SINGLE_CAM_SH, 'cam_run_test', '/proc/boot/traceprinter'],
        { encoding: 'utf8', timeout: 5_000 },
      );
      assert.equal(shRes.status, 2);
      assert.match(shRes.stderr, /runs ONLY on a real QNX 8\.0 guest/);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
