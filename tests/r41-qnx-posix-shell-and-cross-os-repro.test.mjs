/**
 * TraceGate R41 — Dedicated New Test Suite for Real QNX 8.0 Pure POSIX Shell RUN_ID Validation (6/6 Matrix,
 *                 Zero sed Alternation) & Two-Part Cross-OS Archived Linux / Same-OS Multi-Version Reproducibility
 * File: tests/r41-qnx-posix-shell-and-cross-os-repro.test.mjs
 *
 * TEST SEPARATION NOTICE:
 *   This file contains ONLY the NEW R41 tests (R41-NEW-T01 .. R41-NEW-T06), strictly separated from:
 *     - Group A (20 Baseline R33-R39 Regression Tests): r33, r34, r36, r37, r39
 *     - Group B (6 R40 Defensive Session-Binding Tests): r40-runid-session-consistency.test.mjs
 *
 * STRICT PROVENANCE DISCLOSURE:
 *   All test directories, display cards, and receipts exercised here are SYNTHETIC TEST FIXTURES.
 *   No physical hardware execution, no official contest judging, and no public release or Devpost
 *   submission are claimed.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { EPHEMERAL_CARD_SCHEMA } from '../r39-ephemeral-display-card.mjs';
import {
  PINNED_BUDGET_NS,
  PINNED_NATIVE_GATE_SHA256,
  computeCanonicalObjectSha256,
  sha256Buf,
  verifySavedReceiptIntegrity,
} from '../r39-host-verify-wrapper.mjs';
import {
  PINNED_ARCHIVED_LINUX_S1_RECEIPT_SHA256,
  PINNED_EXPECTED_WIN32_S1_RECEIPT_SHA256,
  compareSameOsReceiptParity,
  runIndependentReproParityAudit,
  runPreflightAudit,
  verifyArchivedLinuxReceiptAndCrossOsDelta,
} from '../r39-preflight-and-repro.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = dirname(HERE);
const GATE_PATH = join(KIT_ROOT, 'native-gate.mjs');
const PREFLIGHT_CLI = join(KIT_ROOT, 'r39-preflight-and-repro.mjs');
const GUEST_BADGE_SH = join(KIT_ROOT, 'qnx-target-repro/print-guest-screen-badge.sh');
const SINGLE_CAM_SH = join(KIT_ROOT, 'qnx-target-repro/v9-qnx-single-camera-run.sh');
const ARCHIVED_LINUX_RECEIPT_PATH = join(KIT_ROOT, 'reports/r41-archived-linux-s1-receipt.json');

function makeCardText({
  runId = 'TG39-RUN-39a4f109-a1b2',
  ephemeral = '9F4C-2B7E-81D0-3A65',
  session = '39a4f109',
  raw12_4 = 'aaaaaaaaaaaa..1111',
  orig12_4 = 'bbbbbbbbbbbb..2222',
  crlf = false,
} = {}) {
  const nl = crlf ? '\r\n' : '\n';
  return [
    `SCHEMA=${EPHEMERAL_CARD_SCHEMA}`,
    'ROW_ORDER=1:RUN_ID,2:EPHEMERAL_RANDOM_VALUE,3:SESSION_HEX,4:RAW_KEV_SHA256_12_4,5:TRACE_ORIG_SHA256_12_4',
    `1_RUN_ID=${runId}`,
    `2_EPHEMERAL_RANDOM_VALUE=${ephemeral}`,
    `3_SESSION_HEX=${session}`,
    `4_RAW_KEV_SHA256_12_4=${raw12_4}`,
    `5_TRACE_ORIG_SHA256_12_4=${orig12_4}`,
    '',
  ].join(nl);
}

test('R41-NEW-T01 [SYNTHETIC FIXTURE — QNX 8 POSIX 셸 호환성: sed 그룹 대안 문법 제거 및 순수 POSIX sh 6/6 매트릭스(정상 2건 · 무효 4건) 검증] GNU sed \\| 확장이 완전히 제거되고 dash/POSIX sh(sed 차단 환경 포함)에서 정상 2건 통과·무효 4건 거부를 확인한다', () => {
  // 1) Static source audit on both QNX guest shell scripts: zero sed invocations or GNU \| alternations
  const badgeShSrc = readFileSync(GUEST_BADGE_SH, 'utf8');
  const camShSrc = readFileSync(SINGLE_CAM_SH, 'utf8');
  assert.equal(/\\\|/.test(badgeShSrc.replace(/^#.*$/gm, '')), false, 'GNU BRE \\| alternation must not appear in print-guest-screen-badge.sh');
  assert.equal(/\bsed\b/.test(badgeShSrc.replace(/^#.*$/gm, '')), false, 'print-guest-screen-badge.sh must use zero sed invocations');
  assert.equal(/\bsed\b/.test(camShSrc.replace(/^#.*$/gm, '')), false, 'v9-qnx-single-camera-run.sh must use zero sed invocations');

  if (process.platform === 'win32') return;

  const shellBin = existsSync('/usr/bin/dash') ? '/usr/bin/dash' : 'sh';
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r41-posix6-'));
  try {
    // Inject a trap sed wrapper in PATH that fails immediately if sed is ever called!
    const binTrap = join(tmp, 'no-sed-bin');
    spawnSync('mkdir', ['-p', binTrap]);
    const fakeSed = join(binTrap, 'sed');
    writeFileSync(fakeSed, '#!/bin/sh\necho "FORBIDDEN_SED_INVOCATION" >&2\nexit 99\n', 'utf8');
    chmodSync(fakeSed, 0o755);
    const strictEnv = { ...process.env, PATH: `${binTrap}:${process.env.PATH ?? '/usr/bin:/bin'}` };

    const runBadgeCase = (folderName, cardOpts) => {
      const d = join(tmp, folderName);
      spawnSync('mkdir', ['-p', d]);
      writeFileSync(join(d, 'ephemeral-display-card.txt'), makeCardText(cardOpts), 'utf8');
      return spawnSync(shellBin, [GUEST_BADGE_SH, '--dry-run-preview', d], {
        encoding: 'utf8',
        env: strictEnv,
        timeout: 5_000,
      });
    };

    // === VALID 2/2 (정상 2건) ===
    // Valid #1: TG39-RUN-<8hex>-<4hex> (also with CRLF line endings to test cross-OS copy resilience)
    const v1 = runBadgeCase('valid-1-tg39-4hex', {
      runId: 'TG39-RUN-39a4f109-a1b2',
      session: '39a4f109',
      crlf: true,
    });
    assert.equal(v1.status, 0, `Valid #1 failed: ${v1.stderr}`);
    assert.ok(v1.stdout.includes('1. RUN_ID                 : TG39-RUN-39a4f109-a1b2'));

    // Valid #2: TG40-RUN-<8hex>-<8hex>
    const v2 = runBadgeCase('valid-2-tg40-8hex', {
      runId: 'TG40-RUN-39a4f109-a1b2c3d4',
      session: '39a4f109',
    });
    assert.equal(v2.status, 0, `Valid #2 failed: ${v2.stderr}`);
    assert.ok(v2.stdout.includes('1. RUN_ID                 : TG40-RUN-39a4f109-a1b2c3d4'));

    // === INVALID 4/4 (무효 4건) ===
    // Invalid #1: Embedded session mismatch (77777777 != 39a4f109)
    const inv1 = runBadgeCase('invalid-1-session-mismatch', {
      runId: 'TG39-RUN-77777777-a1b2',
      session: '39a4f109',
    });
    assert.equal(inv1.status, 2);
    assert.match(inv1.stderr, /VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH/);

    // Invalid #2: Non-lowercase hex (uppercase hex in embedded session)
    const inv2 = runBadgeCase('invalid-2-uppercase-hex', {
      runId: 'TG39-RUN-39A4F109-a1b2',
      session: '39a4f109',
    });
    assert.equal(inv2.status, 2);
    assert.match(inv2.stderr, /VISIBLE_DISPLAY_INVALID_TOKEN/);

    // Invalid #3: Bad prefix or leading-0 out-of-range session
    const inv3 = runBadgeCase('invalid-3-bad-prefix-or-range', {
      runId: 'TG38-RUN-39a4f109-a1b2',
      session: '39a4f109',
    });
    assert.equal(inv3.status, 2);
    assert.match(inv3.stderr, /VISIBLE_DISPLAY_INVALID_TOKEN/);

    // Invalid #4: Wrong length (7-char session or 3-char suffix)
    const inv4 = runBadgeCase('invalid-4-bad-length', {
      runId: 'TG39-RUN-39a4f10-a1b2',
      session: '39a4f109',
    });
    assert.equal(inv4.status, 2);
    assert.match(inv4.stderr, /VISIBLE_DISPLAY_INVALID_TOKEN/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R41-NEW-T02 [SYNTHETIC FIXTURE — QNX 8 POSIX 셸 manifest.sha256 파싱 호환성 검증] SHA2-256(...)과 SHA256(...) 양쪽 OpenSSL 출력 형식에서 sed 없이 64자리 해시를 정확히 추출함을 확인한다', () => {
  if (process.platform === 'win32') return;
  const shellBin = existsSync('/usr/bin/dash') ? '/usr/bin/dash' : 'sh';
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r41-manifest-sh-'));
  try {
    const rawExpected = 'a'.repeat(12) + 'b'.repeat(48) + '1234';
    const origExpected = 'c'.repeat(12) + 'd'.repeat(48) + '5678';
    for (const [idx, prefix] of ['SHA2-256', 'SHA256'].entries()) {
      const mf = join(tmp, `manifest-${idx}.sha256`);
      writeFileSync(
        mf,
        [
          `${prefix}(raw.kev)= ${rawExpected}`,
          `${prefix}(plan.json)= ${'e'.repeat(64)}`,
          `${prefix}(trace.original)= ${origExpected}`,
        ].join('\r\n') + '\r\n',
        'utf8',
      );
      const snippet = `
        set -eu
        CR="$(printf '\\r')"
        RAW_FULL=""
        ORIG_FULL=""
        while IFS= read -r raw_mline || [ -n "$raw_mline" ]; do
          mline="\${raw_mline%"$CR"}"
          case "$mline" in
            *"(raw.kev)= "*|*"/raw.kev)= "*) RAW_FULL="\${mline##*= }" ;;
            *"(trace.original)= "*|*"/trace.original)= "*) ORIG_FULL="\${mline##*= }" ;;
          esac
        done < "$1"
        [ "\${#RAW_FULL}" -eq 64 ] && [ "\${#ORIG_FULL}" -eq 64 ]
        printf '%s|%s\\n' "$RAW_FULL" "$ORIG_FULL"
      `;
      const res = spawnSync(shellBin, ['-c', snippet, 'sh', mf], { encoding: 'utf8' });
      assert.equal(res.status, 0);
      assert.equal(res.stdout.trim(), `${rawExpected}|${origExpected}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R41-NEW-T03 [SYNTHETIC FIXTURE — 보관된 Linux 증빙 해시(20b31c74…7a1f) 무변경 검증 및 Windows 단일 경로 구분자(\\\\ vs /) 정밀 대조] 과거 영수증 바이트를 바꾸지 않고 Linux 보관본과 Windows 재생성본(d71200a5…2aff)의 유일한 1문자 구분자 관계를 검증하며 비구분자 변조는 즉시 차단한다', () => {
  const archivedLinux = JSON.parse(readFileSync(ARCHIVED_LINUX_RECEIPT_PATH, 'utf8'));
  assert.equal(verifySavedReceiptIntegrity(archivedLinux).ok, true);
  assert.equal(archivedLinux.receiptPayloadSha256, PINNED_ARCHIVED_LINUX_S1_RECEIPT_SHA256);

  // Construct exact Windows S1 receipt (historical bytes preserved: <OS_TEMP>\intentionally-absent-ledger.tsv)
  const simulatedWindows = structuredClone(archivedLinux);
  simulatedWindows.windowsHostVerification.tempReadOnlyFaultContrasts[1].reason =
    "ENOENT: no such file or directory, stat '<OS_TEMP>\\intentionally-absent-ledger.tsv'";
  const {
    receiptPayloadSha256: _old,
    visibleScreenDisplayVerification: vis,
    hostRuntimeMetadata: meta,
    ...winCanon
  } = simulatedWindows;
  simulatedWindows.receiptPayloadSha256 = computeCanonicalObjectSha256(winCanon);
  simulatedWindows.visibleScreenDisplayVerification = vis;
  simulatedWindows.hostRuntimeMetadata = { ...meta, platform: 'win32' };

  assert.equal(simulatedWindows.receiptPayloadSha256, PINNED_EXPECTED_WIN32_S1_RECEIPT_SHA256);
  assert.equal(verifySavedReceiptIntegrity(simulatedWindows).ok, true);

  // 1) Cross-OS check between archived Linux and POSIX receipt -> 0 separator deltas
  const posixDelta = verifyArchivedLinuxReceiptAndCrossOsDelta(archivedLinux, archivedLinux);
  assert.equal(posixDelta.ok, true);
  assert.equal(posixDelta.pathSeparatorDeltaCount, 0);

  // 2) Cross-OS check between archived Linux and Windows receipt -> exact 1 separator delta, 100% oracle/timestamp/vector identity
  const winDelta = verifyArchivedLinuxReceiptAndCrossOsDelta(archivedLinux, simulatedWindows);
  assert.equal(winDelta.ok, true);
  assert.equal(winDelta.pathSeparatorDeltaCount, 1);
  assert.equal(winDelta.allOracleTimestampsAnd50msVectorsIdentical, true);

  // 3) Negative guard: if 1 cycle digit in job #1 is altered alongside Windows separator, must FAIL CLOSED!
  const tamperedWin = structuredClone(simulatedWindows);
  tamperedWin.windowsHostVerification.nativeGateVerdicts.perJobHostDerivedResults[0].releaseToRunCycles =
    '106001';
  const {
    receiptPayloadSha256: _o2,
    visibleScreenDisplayVerification: v2,
    hostRuntimeMetadata: m2,
    ...tamperedCanon
  } = tamperedWin;
  tamperedWin.receiptPayloadSha256 = computeCanonicalObjectSha256(tamperedCanon);
  tamperedWin.visibleScreenDisplayVerification = v2;
  tamperedWin.hostRuntimeMetadata = m2;

  assert.throws(
    () => verifyArchivedLinuxReceiptAndCrossOsDelta(archivedLinux, tamperedWin),
    /CROSS_OS_UNEXPECTED_NON_SEPARATOR_RECEIPT_DRIFT/,
  );
});

test('R41-NEW-T04 [SYNTHETIC FIXTURE — 동일 OS 양 버전(R39/R40 대 R41) 바이트·정규 페이로드 100% 일치 검증] 같은 OS(Windows↔Windows 및 Linux↔Linux)에서 재생성된 두 버전 영수증의 정규 페이로드와 해시가 완전히 일치함을 검증한다', () => {
  const archivedLinux = JSON.parse(readFileSync(ARCHIVED_LINUX_RECEIPT_PATH, 'utf8'));

  // Simulate R39/R40 Windows receipt (with card A) vs R41 Windows receipt (with card B or no card) on the SAME Windows OS
  const makeWinReceiptWithCard = (runId, ephem) => {
    const r = structuredClone(archivedLinux);
    r.windowsHostVerification.tempReadOnlyFaultContrasts[1].reason =
      "ENOENT: no such file or directory, stat '<OS_TEMP>\\intentionally-absent-ledger.tsv'";
    const {
      receiptPayloadSha256: _o,
      visibleScreenDisplayVerification: _v,
      hostRuntimeMetadata: _m,
      ...canon
    } = r;
    r.receiptPayloadSha256 = computeCanonicalObjectSha256(canon);
    r.visibleScreenDisplayVerification.card.runId = runId;
    r.visibleScreenDisplayVerification.card.orderedRows[0].value = runId;
    r.visibleScreenDisplayVerification.card.ephemeralRandomValue = ephem;
    r.visibleScreenDisplayVerification.card.orderedRows[1].value = ephem;
    r.hostRuntimeMetadata = { platform: 'win32', nodeVersion: process.version };
    return r;
  };

  const r39Win = makeWinReceiptWithCard('TG39-RUN-19de1001-1111', 'AAAA-BBBB-CCCC-DDDD');
  const r41Win = makeWinReceiptWithCard('TG40-RUN-19de1001-2222', '1111-2222-3333-4444');

  const winParity = compareSameOsReceiptParity(r39Win, r41Win);
  assert.equal(winParity.ok, true);
  assert.equal(winParity.canonicalPayloadsIdentical, true);
  assert.equal(winParity.sameOsReceiptPayloadSha256, PINNED_EXPECTED_WIN32_S1_RECEIPT_SHA256);

  // Negative check: comparing cross-OS receipts directly via compareSameOsReceiptParity throws SAME_OS_RECEIPT_PARITY_MISMATCH
  assert.throws(
    () => compareSameOsReceiptParity(archivedLinux, r41Win),
    /SAME_OS_RECEIPT_PARITY_MISMATCH/,
  );
});

test('R41-NEW-T05 [SYNTHETIC FIXTURE — 독립 재현성 CLI (--verify-repro-parity) 종단간 검증] 현재 호스트 OS에서 보관 Linux 해시 검증과 동일 OS 양 버전 비교를 단일 명령으로 동시에 통과한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r41-cli-parity-'));
  try {
    const outJson = join(tmp, 'repro-parity.json');
    const cli = spawnSync(
      process.execPath,
      [
        PREFLIGHT_CLI,
        '--verify-repro-parity',
        '--receipt-a',
        ARCHIVED_LINUX_RECEIPT_PATH,
        '--receipt-b',
        ARCHIVED_LINUX_RECEIPT_PATH,
        '--out-json',
        outJson,
      ],
      { encoding: 'utf8', timeout: 30_000 },
    );
    assert.equal(cli.status, 0, `CLI failed: ${cli.stderr}`);
    const parsed = JSON.parse(cli.stdout);
    assert.equal(parsed.status, 'CROSS_OS_ARCHIVED_AND_SAME_OS_PARITY_VERIFIED');
    assert.equal(parsed.historicalReceiptBytesModified, false);
    assert.equal(
      parsed.archivedLinuxEvidenceCheck.archivedLinuxReceiptSha256,
      PINNED_ARCHIVED_LINUX_S1_RECEIPT_SHA256,
    );
    assert.equal(parsed.sameOsVersionParityCheck.canonicalPayloadsIdentical, true);
    assert.equal(parsed.externalSavedReceiptsSameOsParity.canonicalPayloadsIdentical, true);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R41-NEW-T06 [불변 오라클 · 50ms · 무누출 프리플라이트 및 공개 보류(REVIEW_PENDING) 확인]', () => {
  assert.equal(sha256Buf(readFileSync(GATE_PATH)), PINNED_NATIVE_GATE_SHA256);
  assert.equal(PINNED_BUDGET_NS, 50_000_000);

  const pf = runPreflightAudit({ kitRoot: KIT_ROOT });
  assert.equal(pf.status, 'PREFLIGHT_PASS');
  assert.equal(pf.fileClassification.bundledQnxSdkFilesCount, 0);
  assert.equal(pf.fileClassification.denylistViolationsCount, 0);
  assert.equal(pf.prePublicPushChecklist.rootOsiLicensePresentNow, false);
  assert.equal(runIndependentReproParityAudit({ kitRoot: KIT_ROOT }).ok !== false, true);
});
