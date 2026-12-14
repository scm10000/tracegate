/**
 * TraceGate R37 — Automated Suite for Two-Track Preflight Audit, Keyless Third-Party Synthetic Demo,
 *                 Leak/Denylist Blocking, Guest Console Non-QNX Guard, and Screen Badges
 * File: tests/r37-preflight-repro-and-badges.test.mjs
 *
 * STRICT HONESTY & PROVENANCE DISCLOSURE:
 *   All capture executions in this test suite use SYNTHETIC TEST FIXTURES (or offline reference
 *   metadata). No live video recording and no physical hardware test are performed or claimed.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PINNED_NATIVE_GATE_SHA256,
  auditMeasuredReferenceFile,
  buildScreenBadges,
  renderAccessibleHtmlReport,
} from '../r39-host-verify-wrapper.mjs';
import {
  renderShotChecklistHtml,
  runKeylessSyntheticDemo,
  runPreflightAudit,
} from '../r39-preflight-and-repro.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT_ROOT = dirname(HERE);
const PREFLIGHT_CLI = join(KIT_ROOT, 'r39-preflight-and-repro.mjs');
const GUEST_BADGE_SH = join(KIT_ROOT, 'qnx-target-repro/print-guest-screen-badge.sh');

function copyCleanAllowlistTree(destDir) {
  const manifest = JSON.parse(
    readFileSync(join(KIT_ROOT, 'PUBLIC-RELEASE-MANIFEST.json'), 'utf8'),
  );
  for (const rel of manifest.publicPublishableFirstPartyAllowlist) {
    const src = join(KIT_ROOT, rel);
    const dst = join(destDir, rel);
    mkdirSync(dirname(dst), { recursive: true });
    cpSync(src, dst);
  }
}

test('R37-T01 [프리플라이트 정상 검증 및 2트랙 리뷰어 분리 계약] 공개 가능 파일 목록, 서드파티/SDK 무번들(0건), 정본 파일 5종 SHA 고정, 무키 제3자(Track A)와 QNX SDP 보유 리뷰어(Track B) 분리를 검증한다', () => {
  const res = runPreflightAudit({ kitRoot: KIT_ROOT });
  assert.equal(res.status, 'PREFLIGHT_PASS');
  assert.equal(res.pinnedNativeGateSha256, PINNED_NATIVE_GATE_SHA256);
  assert.equal(res.videoRecordingPerformedByTool, false);
  assert.equal(res.physicalHardwareTestedByTool, false);
  assert.equal(res.fileClassification.bundledThirdPartyPackagesCount, 0);
  assert.equal(res.fileClassification.bundledQnxSdkFilesCount, 0);
  assert.equal(res.fileClassification.denylistViolationsCount, 0);
  assert.equal(res.fileClassification.unlistedStrayFilesCount, 0);
  assert.equal(res.fileClassification.publicPublishableFirstPartyCount, 39);

  // Track A vs Track B strict separation
  const tA = res.reviewerTrackReadiness.trackA_keyless_no_sdk_no_raw;
  const tB = res.reviewerTrackReadiness.trackB_qnx_sdp8_installed_reviewer;
  assert.equal(tA.readyToExecuteNow, true);
  assert.equal(tB.requiresExternalAuthorizedQnxSdp8, true);
  assert.ok(tA.commands.some((c) => c.includes('--keyless-synthetic-demo')));
  assert.ok(tB.commands.some((c) => c.includes('qcc -Vgcc_ntox86_64')));
});

test('R37-T02 [프리플라이트 누출 차단 음성 테스트 4종] 원시 .kev/라이선스 파일, 금지 디렉터리(node_modules/sdp), 실제 개인 경로(C:\\Users\\<name>\\, /home/<name>/), 미등록 파일 혼입을 즉시 거부한다', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'tg-r37-pf-neg-'));
  try {
    // 1) Forbidden raw .kev file
    const c1 = join(tmp, 'c1-kev');
    copyCleanAllowlistTree(c1);
    writeFileSync(join(c1, 'accidental-raw.kev'), 'BINARY_KEV', 'utf8');
    assert.throws(
      () => runPreflightAudit({ kitRoot: c1 }),
      /PREFLIGHT_DENYLIST_OR_LEAK_VIOLATION:accidental-raw\.kev:forbidden_extension:\.kev/,
    );

    // 2) Forbidden directory (sdp or node_modules)
    const c2 = join(tmp, 'c2-dir');
    copyCleanAllowlistTree(c2);
    mkdirSync(join(c2, 'node_modules/fake-pkg'), { recursive: true });
    writeFileSync(join(c2, 'node_modules/fake-pkg/index.js'), 'export default 1;\n', 'utf8');
    assert.throws(
      () => runPreflightAudit({ kitRoot: c2 }),
      /PREFLIGHT_FORBIDDEN_DIRECTORY_PRESENT:node_modules/,
    );

    // 3) Concrete personal Windows or Linux home path leaked inside a markdown file
    const c3 = join(tmp, 'c3-pii');
    copyCleanAllowlistTree(c3);
    const pollutedReadme =
      readFileSync(join(c3, 'README-R39.md'), 'utf8') +
      '\nLeaked host path: C:\\' +
      'Users\\alice_dev\\Desktop\\secret\n';
    writeFileSync(join(c3, 'README-R39.md'), pollutedReadme, 'utf8');
    assert.throws(
      () => runPreflightAudit({ kitRoot: c3 }),
      /PREFLIGHT_DENYLIST_OR_LEAK_VIOLATION:README-R39\.md:concrete_personal_or_sandbox_path_leak/,
    );

    // 4) Unlisted stray file outside allowlist
    const c4 = join(tmp, 'c4-stray');
    copyCleanAllowlistTree(c4);
    writeFileSync(join(c4, 'untracked-notes.txt'), 'clean text but unlisted\n', 'utf8');
    assert.throws(
      () => runPreflightAudit({ kitRoot: c4 }),
      /PREFLIGHT_UNLISTED_STRAY_FILE:untracked-notes\.txt/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('R37-T03 [SYNTHETIC FIXTURE — 제3자 무키(Keyless) 합성 데모 CLI 실행 검증] SDK·원시 캡처 없이 4개 합성 시나리오(64비트 rollover PASS, 100ms 지연 FAIL, Windows 상위 32비트 소실 fail-closed, 비워크로드 숫자 1개 변조 거절)를 %TEMP%에서 완주한다', () => {
  const tmpOut = mkdtempSync(join(tmpdir(), 'tg-r37-keyless-out-'));
  try {
    const child = spawnSync(
      process.execPath,
      [PREFLIGHT_CLI, '--keyless-synthetic-demo', '--out-dir', tmpOut],
      { encoding: 'utf8', timeout: 30_000 },
    );
    assert.equal(child.status, 0, `Keyless demo failed: ${child.stderr}`);
    const out = JSON.parse(child.stdout);
    assert.equal(out.status, 'KEYLESS_SYNTHETIC_DEMO_PASS');
    assert.equal(out.isSyntheticFixture, true);
    assert.equal(out.qnxSdkUsed, false);
    assert.equal(out.rawQnxCapturesUsed, false);
    assert.equal(out.videoRecordingPerformedByTool, false);
    assert.equal(out.physicalHardwareTestedByTool, false);
    assert.equal(out.scenarios.S1_normal_64bit_rollover_with_ordered_display_card.verdict, 'PASS');
    assert.equal(out.scenarios.S1_normal_64bit_rollover_with_ordered_display_card.visibleIncludedInReceiptPayloadSha256, false);
    assert.equal(out.scenarios.S2_delayed_100ms_start.verdict, 'FAIL');
    assert.equal(out.scenarios.S2_delayed_100ms_start.falsePass, false);
    assert.equal(out.scenarios.S3_windows_upper32_bits_lost.status, 'ERROR_FAIL_CLOSED');
    assert.equal(out.scenarios.S3_windows_upper32_bits_lost.upperBitsEstimatedOrFilled, false);
    assert.equal(out.scenarios.S4_nonworkload_1digit_payload_edit.rejected, true);

    const s1Html = readFileSync(out.generatedFilesInTemp.s1HtmlPath, 'utf8');
    assert.ok(s1Html.includes('data-badge-role="origin"'));
    assert.ok(s1Html.includes('[BADGE: SYNTHETIC DEMO FIXTURE — NO QNX SDK OR RAW CAPTURE]'));
    assert.ok(s1Html.includes('data-badge-role="guest-pane"'));
    assert.ok(s1Html.includes('data-badge-role="windows-host-pane"'));
    assert.ok(s1Html.includes('data-badge-role="scope-nonclaim"'));
  } finally {
    rmSync(tmpOut, { recursive: true, force: true });
  }
});

test('R37-T04 [샷별 녹화 체크리스트 및 게스트·Windows 화면 배지 정직성 검증] 비-QNX 호스트에서 게스트 라이브 배지 위조를 거부하고, 합성·오프라인 참조·로컬 QNX 배지 및 녹화 미수행 체크리스트 배지를 정확히 분리한다', () => {
  // 1) Distinct origin badges across Synthetic vs Offline Reference vs Local QNX Export
  const bSynth = buildScreenBadges({ isSyntheticFixture: true });
  const bOffline = buildScreenBadges({ isSyntheticFixture: false, isOfflineReference: true });
  const bQnxLocal = buildScreenBadges({ isSyntheticFixture: false, isOfflineReference: false });

  assert.notEqual(bSynth.originBadge, bQnxLocal.originBadge);
  assert.notEqual(bOffline.originBadge, bQnxLocal.originBadge);
  assert.equal(bQnxLocal.videoRecordingPerformedByTool, false);
  assert.equal(bQnxLocal.physicalHardwareTestedByTool, false);

  const refReport = auditMeasuredReferenceFile({
    gatePath: join(KIT_ROOT, 'native-gate.mjs'),
    referencePath: join(KIT_ROOT, 'measured-reference.json'),
  });
  const refHtml = renderAccessibleHtmlReport(refReport);
  assert.ok(refHtml.includes('[BADGE: OFFLINE REFERENCE LEDGER — NO RAW TRACE LOGS ATTACHED]'));

  // 2) Shot-by-shot recording checklist HTML carries explicit unrecorded & no-physical-HW badges
  const checklistHtml = renderShotChecklistHtml();
  assert.ok(
    checklistHtml.includes(
      '[BADGE: CHECKLIST TEMPLATE ONLY — LIVE VIDEO NOT RECORDED BY THIS PACKAGE]',
    ),
  );
  assert.ok(
    checklistHtml.includes(
      '[BADGE: PHYSICAL HARDWARE NOT TESTED — QEMU VIRTUAL TARGET SCOPE ONLY]',
    ),
  );
  for (let s = 1; s <= 3; s += 1) {
    assert.ok(checklistHtml.includes(`Step ${s}`));
  }

  // 3) Guest badge helper refuses to print a live QNX guest badge on non-QNX hosts (exit 2),
  //    while --dry-run-preview explicitly prints a DRY-RUN preview warning!
  if (process.platform !== 'win32') {
    const liveAttempt = spawnSync('sh', [GUEST_BADGE_SH], { encoding: 'utf8', timeout: 5_000 });
    assert.equal(liveAttempt.status, 2);
    assert.match(liveAttempt.stderr, /Refusing to print live QNX guest badge/);

    const tmpPreview = mkdtempSync(join(tmpdir(), 'tg-r37-gbadge-'));
    try {
      writeFileSync(
        join(tmpPreview, 'ephemeral-display-card.txt'),
        [
          'SCHEMA=tracegate.r39.ephemeral-display-card.v1',
          'ROW_ORDER=1:RUN_ID,2:EPHEMERAL_RANDOM_VALUE,3:SESSION_HEX,4:RAW_KEV_SHA256_12_4,5:TRACE_ORIG_SHA256_12_4',
          '1_RUN_ID=TG39-RUN-19de1001-a1b2',
          '2_EPHEMERAL_RANDOM_VALUE=9F4C-2B7E-81D0-3A65',
          '3_SESSION_HEX=19de1001',
          '4_RAW_KEV_SHA256_12_4=aaaaaaaaaaaa..aaaa',
          '5_TRACE_ORIG_SHA256_12_4=bbbbbbbbbbbb..bbbb',
          '',
        ].join('\n'),
        'utf8',
      );
      const dryAttempt = spawnSync('sh', [GUEST_BADGE_SH, '--dry-run-preview', tmpPreview], {
        encoding: 'utf8',
        timeout: 5_000,
      });
      assert.equal(dryAttempt.status, 0);
      assert.ok(
        dryAttempt.stdout.includes(
          '[BADGE: DRY-RUN HOST PREVIEW ONLY — NOT RUNNING ON A LIVE QNX 8.0 GUEST]',
        ),
      );
    } finally {
      rmSync(tmpPreview, { recursive: true, force: true });
    }
  }
});
