/**
 * TraceGate R40 — Dedicated New Test Suite for Defensive RUN_ID-Embedded-Session vs. 3_SESSION_HEX
 *                 Mismatch Rejection & Unchanged R39 Cryptographic Receipt Hash Linkage
 * File: tests/r40-runid-session-consistency.test.mjs
 *
 * TEST SEPARATION NOTICE:
 *   This file contains ONLY the NEW R40 defensive mismatch tests (R40-NEW-T01 .. R40-NEW-T06),
 *   strictly separated from the existing 20 regression tests in:
 *     - tests/r33-isolated-clock-precision.test.mjs
 *     - tests/r34-full-payload-and-win-cli.test.mjs
 *     - tests/r36-receipt-compare-and-upperbits.test.mjs
 *     - tests/r37-preflight-repro-and-badges.test.mjs
 *     - tests/r39-visible-ephemeral-and-separation.test.mjs
 *
 * STRICT PROVENANCE DISCLOSURE:
 *   All capture folders, display cards, receipts, and observation sheets created here are
 *   SYNTHETIC TEST FIXTURES. No physical hardware test, no live filming, no external release,
 *   and no official contest score are performed or claimed.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  EPHEMERAL_CARD_SCHEMA,
  ORDERED_DISPLAY_ROW_KEYS,
  assertRunIdMatchesCardSession,
  extractEmbeddedSessionFromRunId,
  formatSha12_4,
  parseAndValidateOrderedDisplayCard,
  serializeOrderedEphemeralDisplayCard,
  verifyOrderedGuestAndHostDisplayCards,
} from '../r39-ephemeral-display-card.mjs';
import {
  PINNED_BUDGET_NS,
  PINNED_NATIVE_GATE_SHA256,
  buildSingleCaptureReceipt,
  sha256Buf,
  verifySavedReceiptIntegrity,
} from '../r39-host-verify-wrapper.mjs';
import {
  R39_SCREEN_OBS_SCHEMA,
  verifyLiveRunContinuity,
} from '../r39-live-run-continuity-verifier.mjs';
import { runIndependentReproParityAudit, runKeylessSyntheticDemo } from '../r39-preflight-and-repro.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = dirname(HERE);
const GATE_PATH = join(KIT_ROOT, 'native-gate.mjs');
const WRAPPER_CLI = join(KIT_ROOT, 'r39-host-verify-wrapper.mjs');
const CONTINUITY_CLI = join(KIT_ROOT, 'r39-live-run-continuity-verifier.mjs');
const GUEST_BADGE_SH = join(KIT_ROOT, 'qnx-target-repro/print-guest-screen-badge.sh');

// Pinned R39 cryptographic receiptPayloadSha256 for S1 synthetic rollover capture
const PINNED_R39_S1_RECEIPT_PAYLOAD_SHA256 =
  '20b31c7464fbfbb692d06047a05f97eaa71129b657db0a78033c3277993a7a1f';

const cHex = (v) => v.toString(16).padStart(16, '0');

function buildSyntheticCaptureWithoutCard(parentDir, runName, session = '39a4f109') {
  const dir = join(parentDir, runName);
  mkdirSync(dir, { recursive: true });
  const pid = 5102;
  const baseCycle = 0x00000018_f56fe000n;

  const planTxt = `{"session":"${session}","count":8,"budgetNs":50000000}\n`;
  const rawKevContent =
    [
      `SYNTHETIC_KEV_R40_DEFENSIVE_FIXTURE_${runName}`,
      `TRACE_FILE_NAME::${runName}/raw.kev`,
      'TRACE_DATE::Sun Dec 13 22:45:00 2026',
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
    '          TRACE_DATE:: Sun Dec 13 22:45:00 2026',
    '     TRACE_BOOT_DATE:: Sun Dec 13 18:45:00 2026',
    'TRACE_CYCLES_PER_SEC:: 1000000000',
    '       TRACE_CPU_NUM:: 1',
    '       TRACE_SYSNAME:: QNX',
    '   TRACE_SYS_RELEASE:: 8.0.0',
    ' -- KERNEL EVENTS --',
  ];

  const orig = [
    ...hdr,
    `c:0x${cHex(baseCycle + 100n)} CPU:00 CONTROL         :BUFFER             sequence = 1, num_events = 64`,
    `c:0x${cHex(baseCycle + 200n)} CPU:00 PROCESS         :PROCCREATE_NAME   `,
    '     ppid:1',
    `     pid:${pid}`,
    '     name:./tracegate-workload',
    `c:0x${cHex(baseCycle + 300n)} CPU:00 USREVENT        :EVENT:160         , d0:0x${session} d1:8`,
  ];
  const nowrap = [
    ...hdr,
    `c:0x${cHex(baseCycle + 100n)} CPU:00 CONTROL         :BUFFER sequence = 1, num_events = 64`,
    `c:0x${cHex(baseCycle + 200n)} CPU:00 PROCESS         :PROCCREATE_NAME ppid:1 pid:${pid} name:./tracegate-workload`,
    `c:0x${cHex(baseCycle + 300n)} CPU:00 USREVENT        :EVENT:160, d0:0x${session} d1:8`,
  ];
  const ledger = [`TG9 QNX8 ${session} ${pid} 1 2 8`];

  let cur = baseCycle + 10_000n;
  for (let j = 1; j <= 8; j += 1) {
    orig.push(`c:0x${cHex(cur)} CPU:00 THREAD          :THSEM              pid:${pid} tid:2`);
    nowrap.push(`c:0x${cHex(cur)} CPU:00 THREAD          :THSEM pid:${pid} tid:2`);
    cur += 5_000n;
    const rel = cur;
    cur += 1_000n;
    orig.push(
      `c:0x${cHex(cur)} CPU:00 USREVENT        :EVENT:161         , d0:0x${session} d1:${j}`,
    );
    nowrap.push(`c:0x${cHex(cur)} CPU:00 USREVENT        :EVENT:161, d0:0x${session} d1:${j}`);
    cur += 80_000n;
    orig.push(`c:0x${cHex(cur)} CPU:00 THREAD          :THREADY            pid:${pid} tid:2`);
    nowrap.push(`c:0x${cHex(cur)} CPU:00 THREAD          :THREADY pid:${pid} tid:2`);
    cur += 20_000n;
    orig.push(`c:0x${cHex(cur)} CPU:00 THREAD          :THRUNNING          pid:${pid} tid:2`);
    nowrap.push(`c:0x${cHex(cur)} CPU:00 THREAD          :THRUNNING pid:${pid} tid:2`);
    cur += 5_000n;
    const fw = cur;
    cur += 2_000n;
    orig.push(
      `c:0x${cHex(cur)} CPU:00 USREVENT        :EVENT:162         , d0:0x${session} d1:${j}`,
    );
    nowrap.push(`c:0x${cHex(cur)} CPU:00 USREVENT        :EVENT:162, d0:0x${session} d1:${j}`);
    ledger.push(`JOB ${j} ${cHex(rel)} START ${cHex(fw)}`);
    cur += 25_200_000n;
  }

  orig.push(
    `c:0x${cHex(cur + 2_000n)} CPU:00 USREVENT        :EVENT:163         , d0:0x${session} d1:8`,
  );
  nowrap.push(`c:0x${cHex(cur + 2_000n)} CPU:00 USREVENT        :EVENT:163, d0:0x${session} d1:8`);
  ledger.push(`END ${session} 8`);

  const files = {
    'raw.kev': rawKevContent,
    'plan.json': planTxt,
    'ledger.original': `${ledger.join('\n')}\n`,
    'trace.original': `${orig.join('\n')}\n`,
    'format-z.nowrap': `${nowrap.join('\n')}\n`,
  };
  const mLines = [];
  for (const [fn, content] of Object.entries(files)) {
    writeFileSync(join(dir, fn), content, 'utf8');
    mLines.push(`SHA2-256(${fn})= ${sha256Buf(content)}`);
  }
  writeFileSync(join(dir, 'manifest.sha256'), `${mLines.join('\n')}\n`, 'utf8');

  return {
    dir,
    session,
    rawSha: sha256Buf(files['raw.kev']),
    origSha: sha256Buf(files['trace.original']),
  };
}

test('R40-NEW-T01 [SYNTHETIC FIXTURE — 신규 불일치 검증 #1: 표시 카드 직렬화 및 파서 단계에서 1_RUN_ID 내장 세션과 3_SESSION_HEX 불일치 즉시 거부] 1_RUN_ID(TG39-RUN-11111111-a1b2)의 세션 값과 별도 행 3_SESSION_HEX(39a4f109)가 다를 때 생성기와 파서 모두 카드를 거부한다', () => {
  const parsedId = extractEmbeddedSessionFromRunId('TG39-RUN-11111111-a1b2', 'UNIT');
  assert.equal(parsedId.embeddedSessionHex, '11111111');
  assert.equal(parsedId.randomSuffixHex, 'a1b2');

  assert.throws(
    () => assertRunIdMatchesCardSession('TG39-RUN-11111111-a1b2', '39a4f109', 'UNIT'),
    /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:UNIT_RUN_ID_SESSION_11111111_VS_CARD_SESSION_39a4f109/,
  );

  // 1) Producer guard: serializeOrderedEphemeralDisplayCard refuses mismatched RUN_ID vs sessionHex by default
  assert.throws(
    () =>
      serializeOrderedEphemeralDisplayCard({
        runId: 'TG39-RUN-11111111-a1b2',
        ephemeralRandomValue: 'A1B2-C3D4-E5F6-7890',
        sessionHex: '39a4f109',
        rawKevSha256: 'aaaaaaaaaaaa..1111',
        traceOriginalSha256: 'bbbbbbbbbbbb..2222',
      }),
    /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:SERIALIZE_RUN_ID_SESSION_11111111_VS_CARD_SESSION_39a4f109/,
  );

  // 2) Consumer parser guard: parseAndValidateOrderedDisplayCard rejects hand-crafted split-session card text
  const splitSessionCardTxt = [
    `SCHEMA=${EPHEMERAL_CARD_SCHEMA}`,
    'ROW_ORDER=1:RUN_ID,2:EPHEMERAL_RANDOM_VALUE,3:SESSION_HEX,4:RAW_KEV_SHA256_12_4,5:TRACE_ORIG_SHA256_12_4',
    '1_RUN_ID=TG39-RUN-11111111-a1b2',
    '2_EPHEMERAL_RANDOM_VALUE=A1B2-C3D4-E5F6-7890',
    '3_SESSION_HEX=39a4f109',
    '4_RAW_KEV_SHA256_12_4=aaaaaaaaaaaa..1111',
    '5_TRACE_ORIG_SHA256_12_4=bbbbbbbbbbbb..2222',
    '',
  ].join('\n');

  assert.throws(
    () => parseAndValidateOrderedDisplayCard(splitSessionCardTxt, 'QNX_GUEST'),
    /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:QNX_GUEST_RUN_ID_SESSION_11111111_VS_CARD_SESSION_39a4f109/,
  );
  assert.throws(
    () => parseAndValidateOrderedDisplayCard(splitSessionCardTxt, 'WINDOWS_HOST'),
    /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:WINDOWS_HOST_RUN_ID_SESSION_11111111_VS_CARD_SESSION_39a4f109/,
  );
});

test('R40-NEW-T02 [SYNTHETIC FIXTURE — 신규 불일치 검증 #2: 게스트·호스트 양쪽에 동일한 내부 불일치 카드가 놓여 3_SESSION_HEX가 plan.json과 일치하더라도 거부] R39에서 통과 가능했던 동일 split-session 카드(1_RUN_ID=22222222, 3_SESSION_HEX=39a4f109==plan.session)를 호스트 래퍼와 양측 비교 함수 모두 차단한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r40-new-t02-'));
  try {
    const cap = buildSyntheticCaptureWithoutCard(tmp, 'cam_run_split_sess', '39a4f109');
    const badSharedCardTxt = serializeOrderedEphemeralDisplayCard({
      runId: 'TG39-RUN-22222222-beef',
      ephemeralRandomValue: '1357-2468-9ACE-BDF0',
      sessionHex: '39a4f109',
      rawKevSha256: cap.rawSha,
      traceOriginalSha256: cap.origSha,
      unsafeAllowMismatchedSessionForNegativeTest: true,
    });
    writeFileSync(join(cap.dir, 'ephemeral-display-card.txt'), badSharedCardTxt, 'utf8');

    // 1) buildSingleCaptureReceipt rejects the internally inconsistent card immediately
    assert.throws(
      () =>
        buildSingleCaptureReceipt({
          gatePath: GATE_PATH,
          caseDir: cap.dir,
          requireVisibleDisplayCard: true,
          forceSyntheticLabel: true,
        }),
      /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:WINDOWS_HOST_RUN_ID_SESSION_22222222_VS_CARD_SESSION_39a4f109/,
    );

    // 2) CLI r39-host-verify-wrapper.mjs exits 1 with VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH
    const cliWrap = spawnSync(
      process.execPath,
      [
        WRAPPER_CLI,
        '--gate',
        GATE_PATH,
        '--single-case',
        cap.dir,
        '--require-visible-display',
        '--demo-readonly',
      ],
      { encoding: 'utf8', timeout: 15_000 },
    );
    assert.equal(cliWrap.status, 1);
    assert.match(cliWrap.stderr, /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH/);

    // 3) Even if two identical malformed JS card objects bypass file parsing, verifyOrderedGuestAndHostDisplayCards rejects them!
    const forgedInMemoryCard = {
      schema: EPHEMERAL_CARD_SCHEMA,
      orderedRowKeys: [...ORDERED_DISPLAY_ROW_KEYS],
      runId: 'TG39-RUN-22222222-beef',
      ephemeralRandomValue: '1357-2468-9ACE-BDF0',
      sessionHex: '39a4f109',
      rawKevSha12_4: formatSha12_4(cap.rawSha),
      traceOrigSha12_4: formatSha12_4(cap.origSha),
      orderedRows: [
        { index: 1, key: '1_RUN_ID', label: 'RUN_ID', value: 'TG39-RUN-22222222-beef' },
        {
          index: 2,
          key: '2_EPHEMERAL_RANDOM_VALUE',
          label: 'EPHEMERAL_RANDOM_VALUE',
          value: '1357-2468-9ACE-BDF0',
        },
        { index: 3, key: '3_SESSION_HEX', label: 'SESSION_HEX', value: '39a4f109' },
        {
          index: 4,
          key: '4_RAW_KEV_SHA256_12_4',
          label: 'RAW_KEV_SHA256_12_4',
          value: formatSha12_4(cap.rawSha),
        },
        {
          index: 5,
          key: '5_TRACE_ORIG_SHA256_12_4',
          label: 'TRACE_ORIG_SHA256_12_4',
          value: formatSha12_4(cap.origSha),
        },
      ],
    };
    assert.throws(
      () => verifyOrderedGuestAndHostDisplayCards(forgedInMemoryCard, forgedInMemoryCard),
      /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:QNX_GUEST_RUN_ID_SESSION_22222222_VS_CARD_SESSION_39a4f109/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R40-NEW-T03 [SYNTHETIC FIXTURE — 신규 불일치 검증 #3: 영수증 JSON 사후 편집 및 화면 관측 시트 내 RUN_ID 세션 불일치 차단] 영수증의 비해시 가시 계층이나 관측 JSON에서 1_RUN_ID 내장 세션만 다른 세션으로 변조해도 verifySavedReceiptIntegrity와 연속성 검증기가 모두 차단한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r40-new-t03-'));
  try {
    const cap = buildSyntheticCaptureWithoutCard(tmp, 'cam_run_post_edit', '39a4f109');
    const validCardTxt = serializeOrderedEphemeralDisplayCard({
      runId: 'TG39-RUN-39a4f109-cafe',
      ephemeralRandomValue: '9876-5432-10FE-DCBA',
      sessionHex: '39a4f109',
      rawKevSha256: cap.rawSha,
      traceOriginalSha256: cap.origSha,
    });
    writeFileSync(join(cap.dir, 'ephemeral-display-card.txt'), validCardTxt, 'utf8');

    const validReceipt = buildSingleCaptureReceipt({
      gatePath: GATE_PATH,
      caseDir: cap.dir,
      requireVisibleDisplayCard: true,
      forceSyntheticLabel: true,
    });

    // 1) Mutate 1_RUN_ID embedded session inside saved receipt JSON while leaving receiptPayloadSha256 untouched
    const tamperedReceipt = structuredClone(validReceipt);
    tamperedReceipt.visibleScreenDisplayVerification.card.runId = 'TG39-RUN-44444444-cafe';
    tamperedReceipt.visibleScreenDisplayVerification.card.orderedRows[0].value =
      'TG39-RUN-44444444-cafe';

    assert.throws(
      () => verifySavedReceiptIntegrity(tamperedReceipt),
      /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:RECEIPT_RUN_ID_SESSION_44444444_VS_CARD_SESSION_39a4f109/,
    );

    const tamperedReceiptPath = join(tmp, 'tampered-receipt.json');
    writeFileSync(tamperedReceiptPath, `${JSON.stringify(tamperedReceipt, null, 2)}\n`, 'utf8');

    const cliCont = spawnSync(
      process.execPath,
      [
        CONTINUITY_CLI,
        '--gate',
        GATE_PATH,
        '--case-dir',
        cap.dir,
        '--receipt',
        tamperedReceiptPath,
        '--historical-reference',
        'none',
      ],
      { encoding: 'utf8', timeout: 15_000 },
    );
    assert.equal(cliCont.status, 1);
    assert.match(cliCont.stderr, /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH/);

    // 2) Valid receipt, but transcribed screen-observation JSON has split-session RUN_ID (55555555 vs 39a4f109)
    const validReceiptPath = join(tmp, 'valid-receipt.json');
    writeFileSync(validReceiptPath, `${JSON.stringify(validReceipt, null, 2)}\n`, 'utf8');

    const validObsRows = validReceipt.visibleScreenDisplayVerification.card.orderedRows.map((r) => ({
      key: r.key,
      value: r.value,
    }));
    const badObsRows = structuredClone(validObsRows);
    badObsRows[0].value = 'TG39-RUN-55555555-cafe';

    const badObsPath = join(tmp, 'split-session-obs.json');
    writeFileSync(
      badObsPath,
      JSON.stringify(
        {
          schema: R39_SCREEN_OBS_SCHEMA,
          reviewerConfirmedSameOrderTopToBottom1To5: true,
          qnxGuestScreenOrderedRows: validObsRows,
          windowsVerificationScreenOrderedRows: badObsRows,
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
          caseDir: cap.dir,
          hostReceiptPath: validReceiptPath,
          screenObservationPath: badObsPath,
          historicalReferencePath: null,
          forceSyntheticLabel: true,
        }),
      /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:WINDOWS_HOST_SCREEN_OBS_RUN_ID_SESSION_55555555_VS_CARD_SESSION_39a4f109/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R40-NEW-T04 [SYNTHETIC FIXTURE — 신규 불일치 검증 #4: QNX 게스트 POSIX 셸 배지 출력 스크립트(print-guest-screen-badge.sh)의 RUN_ID↔3_SESSION_HEX 불일치 차단]', () => {
  if (process.platform === 'win32') return;
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r40-new-t04-sh-'));
  try {
    writeFileSync(
      join(tmp, 'ephemeral-display-card.txt'),
      [
        `SCHEMA=${EPHEMERAL_CARD_SCHEMA}`,
        'ROW_ORDER=1:RUN_ID,2:EPHEMERAL_RANDOM_VALUE,3:SESSION_HEX,4:RAW_KEV_SHA256_12_4,5:TRACE_ORIG_SHA256_12_4',
        '1_RUN_ID=TG39-RUN-77777777-abcd',
        '2_EPHEMERAL_RANDOM_VALUE=9F4C-2B7E-81D0-3A65',
        '3_SESSION_HEX=39a4f109',
        '4_RAW_KEV_SHA256_12_4=aaaaaaaaaaaa..1111',
        '5_TRACE_ORIG_SHA256_12_4=bbbbbbbbbbbb..2222',
        '',
      ].join('\n'),
      'utf8',
    );

    const res = spawnSync('sh', [GUEST_BADGE_SH, '--dry-run-preview', tmp], {
      encoding: 'utf8',
      timeout: 5_000,
    });
    assert.equal(res.status, 2);
    assert.match(
      res.stderr,
      /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH: 1_RUN_ID session \(77777777\) != 3_SESSION_HEX \(39a4f109\)/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R40-NEW-T05 [SYNTHETIC FIXTURE — 신규 불일치 검증 #5: 대문자 혼입·선행 0·자릿수 절단 등 경계 조건 RUN_ID 세션 토큰 엄격 차단]', () => {
  for (const badRunId of [
    'TG39-RUN-39A4F109-abcd', // uppercase hex in embedded session
    'TG39-RUN-09a4f109-abcd', // leading 0 violates [1-7] QNX session range
    'TG39-RUN-39a4f10-abcd',  // 7 hex digits (truncated)
    'TG39-RUN-39a4f1099-abcd', // 9 hex digits (overflow)
  ]) {
    const txt = [
      `SCHEMA=${EPHEMERAL_CARD_SCHEMA}`,
      'ROW_ORDER=1:RUN_ID,2:EPHEMERAL_RANDOM_VALUE,3:SESSION_HEX,4:RAW_KEV_SHA256_12_4,5:TRACE_ORIG_SHA256_12_4',
      `1_RUN_ID=${badRunId}`,
      '2_EPHEMERAL_RANDOM_VALUE=9F4C-2B7E-81D0-3A65',
      '3_SESSION_HEX=39a4f109',
      '4_RAW_KEV_SHA256_12_4=aaaaaaaaaaaa..1111',
      '5_TRACE_ORIG_SHA256_12_4=bbbbbbbbbbbb..2222',
      '',
    ].join('\n');
    assert.throws(
      () => parseAndValidateOrderedDisplayCard(txt, 'BOUNDARY'),
      /VISIBLE_DISPLAY_INVALID_TOKEN:BOUNDARY_BAD_RUN_ID/,
    );
  }
});

test('R40-NEW-T06 [SYNTHETIC FIXTURE — 불변성 증명: native-gate.mjs 해시, 50ms 기준, 그리고 R39 원시 자료↔영수증 암호학적 receiptPayloadSha256 연결 바이트 완전 동일 유지]', () => {
  assert.equal(sha256Buf(readFileSync(GATE_PATH)), PINNED_NATIVE_GATE_SHA256);
  assert.equal(PINNED_BUDGET_NS, 50_000_000);

  const tmpOut = mkdtempSync(join(tmpdir(), 'tg-r40-new-t06-'));
  try {
    const demo = runKeylessSyntheticDemo({ kitRoot: KIT_ROOT, outDir: tmpOut });
    // 1) Verify archived Linux receipt hash (20b31c74...7a1f) & cross-OS single-separator relation,
    // 2) Verify same-OS canonical payload & receiptPayloadSha256 bit-identity on current host OS (Windows or Linux)
    const parity = runIndependentReproParityAudit({ kitRoot: KIT_ROOT });
    assert.equal(
      parity.archivedLinuxEvidenceCheck.archivedLinuxReceiptSha256,
      PINNED_R39_S1_RECEIPT_PAYLOAD_SHA256,
    );
    assert.equal(parity.sameOsVersionParityCheck.canonicalPayloadsIdentical, true);
    assert.equal(
      demo.scenarios.S1_normal_64bit_rollover_with_ordered_display_card.receiptPayloadSha256,
      parity.sameOsVersionParityCheck.sameOsReceiptPayloadSha256,
    );
    // And new R40 scenario S8 is separated from S1..S7 and passes rejection
    assert.equal(
      demo.newR40DefensiveMismatchScenarios
        .S8_run_id_embedded_session_vs_card_session_mismatch_negative_synthetic
        .separatedFromExistingR39Scenarios,
      true,
    );
    assert.equal(
      demo.newR40DefensiveMismatchScenarios
        .S8_run_id_embedded_session_vs_card_session_mismatch_negative_synthetic.rejected,
      true,
    );
  } finally {
    rmSync(tmpOut, { recursive: true, force: true });
  }
});
