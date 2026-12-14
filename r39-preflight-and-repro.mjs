/**
 * TraceGate R39 — Keyless Synthetic Demo, Public/Third-Party Preflight Auditor,
 *                 Two-Track Reviewer Separator & Ordered 1..5 Visible Screen Preview Generator
 * File: r39-preflight-and-repro.mjs
 *
 * Strictly Enforces:
 *   1. Immutable 50ms Oracle: native-gate.mjs SHA-256 = 7765b10d...a35f (10,062 B, untouched).
 *   2. Keyless Synthetic Demo (--keyless-synthetic-demo): Runs deterministic synthetic scenarios
 *      in %TEMP% WITHOUT QNX SDP 8.0, keys, or raw captures, including:
 *        - Positive ordered 1..5 Guest & Windows visible display card match (RUN_ID + EPHEMERAL_RANDOM_VALUE)
 *          strictly separated from KEV/receipt cryptographic byte linkage,
 *        - Synthetic negative check for DIFFERENT RUN_ID (VISIBLE_DISPLAY_RUN_ID_MISMATCH),
 *        - Synthetic negative check for MISSING VISIBLE DISPLAY (VISIBLE_DISPLAY_MISSING).
 *   3. Two-Track Preflight (--preflight): Verifies public-safe allowlist, zero bundled QNX SDK/keys/raw logs,
 *      and zero personal/sandbox path leaks.
 */

import { spawnSync } from 'node:child_process';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatOrderedVisibleScreenCardAscii,
  mintEphemeralRunIdentity,
  parseAndValidateOrderedDisplayCard,
  serializeOrderedEphemeralDisplayCard,
} from './r39-ephemeral-display-card.mjs';
import {
  PINNED_BUDGET_NS,
  buildSingleCaptureReceipt,
  computeCanonicalObjectSha256,
  formatSingleCaseTerminalReceipt,
  renderSingleCaseCompareHtml,
  sha256Buf,
  verifyPinnedNativeGate,
  verifySavedReceiptIntegrity,
} from './r39-host-verify-wrapper.mjs';
import {
  renderContinuityAuditHtml,
  verifyLiveRunContinuity,
} from './r39-live-run-continuity-verifier.mjs';

export const R39_PREFLIGHT_SCHEMA = 'tracegate.r39.preflight-audit.v1';
export const R39_KEYLESS_DEMO_SCHEMA = 'tracegate.r39.keyless-synthetic-demo.v1';
export const R41_REPRO_PARITY_SCHEMA = 'tracegate.r41.cross-os-and-same-os-repro-parity.v1';
export const PINNED_ARCHIVED_LINUX_S1_RECEIPT_SHA256 =
  '20b31c7464fbfbb692d06047a05f97eaa71129b657db0a78033c3277993a7a1f';
export const PINNED_EXPECTED_WIN32_S1_RECEIPT_SHA256 =
  'd71200a501f9ee1c8ca23a6f774609942de912847a6f7c03af14ad1807a82aff';
export const R38_PREFLIGHT_SCHEMA = R39_PREFLIGHT_SCHEMA;
export const R38_KEYLESS_DEMO_SCHEMA = R39_KEYLESS_DEMO_SCHEMA;

const SANDBOX_SEG = ['working', 'dir'].join('_');
const CONCRETE_PERSONAL_PATH_RE = new RegExp(
  '(?:[A-Za-z]:\\\\Users\\\\(?!<|\\.\\.\\.|PUBLIC\\b)[A-Za-z0-9._-]{2,}\\\\)|(?:\\/home\\/(?!<|\\.\\.\\.)[A-Za-z0-9._-]{2,}\\/)|(?:\\/' +
    SANDBOX_SEG +
    '\\/)',
);

const SECRET_BLOCK_RE =
  /-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----|QNX_LICENSE_KEY\s*=\s*[A-Za-z0-9-]{8,}/;

function walkRelativeFiles(rootDir, curDir = rootDir, acc = [], badDirs = [], forbiddenDirSet = new Set()) {
  for (const entry of readdirSync(curDir, { withFileTypes: true })) {
    const full = join(curDir, entry.name);
    const rel = relative(rootDir, full).replace(/\\/g, '/');
    if (entry.isDirectory()) {
      if (forbiddenDirSet.has(entry.name)) {
        badDirs.push(rel);
      }
      walkRelativeFiles(rootDir, full, acc, badDirs, forbiddenDirSet);
    } else if (entry.isFile()) {
      acc.push(rel);
    }
  }
  return { files: acc.sort(), badDirs: badDirs.sort() };
}

function probeBinaryInPathReadOnly(binName) {
  const cmd = process.platform === 'win32' ? 'where' : 'which';
  const res = spawnSync(cmd, [binName], { encoding: 'utf8', timeout: 3_000 });
  return res.status === 0;
}

export function runPreflightAudit({
  kitRoot,
  enforceCompleteAllowlist = true,
  allowExtraDerivedReports = true,
}) {
  const root = resolve(kitRoot);
  const manifestPath = join(root, 'PUBLIC-RELEASE-MANIFEST.json');
  if (!existsSync(manifestPath)) {
    throw new Error('PREFLIGHT_MISSING_MANIFEST:PUBLIC-RELEASE-MANIFEST.json');
  }
  const relManifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

  const gatePath = join(root, relManifest.pinnedOracle.file);
  const gateSha = verifyPinnedNativeGate(gatePath);
  const gateBytes = lstatSync(gatePath).size;
  if (
    gateSha !== relManifest.pinnedOracle.sha256 ||
    gateBytes !== relManifest.pinnedOracle.bytes ||
    relManifest.pinnedOracle.budgetNs !== PINNED_BUDGET_NS
  ) {
    throw new Error('PREFLIGHT_PINNED_ORACLE_MISMATCH');
  }

  const verifiedTargetFiles = {};
  for (const [relPath, expectedSha] of Object.entries(relManifest.pinnedCanonicalTargetFiles)) {
    const abs = join(root, relPath);
    if (!existsSync(abs)) {
      throw new Error(`PREFLIGHT_MISSING_CANONICAL_TARGET_FILE:${relPath}`);
    }
    const actualSha = sha256Buf(readFileSync(abs));
    if (actualSha !== expectedSha) {
      throw new Error(`PREFLIGHT_CANONICAL_TARGET_HASH_MISMATCH:${relPath}`);
    }
    verifiedTargetFiles[relPath] = actualSha;
  }

  const allowSet = new Set(relManifest.publicPublishableFirstPartyAllowlist);
  const optionalSet = new Set(relManifest.optionalDerivedAuditArtifacts);
  if (enforceCompleteAllowlist) {
    for (const reqRel of allowSet) {
      const abs = join(root, reqRel);
      if (!existsSync(abs) || lstatSync(abs).size === 0) {
        throw new Error(`PREFLIGHT_MISSING_OR_EMPTY_ALLOWLIST_FILE:${reqRel}`);
      }
    }
  }

  const forbiddenExts = new Set(
    (relManifest.neverPublishDenylist.forbiddenExtensions ?? []).map((e) => e.toLowerCase()),
  );
  const forbiddenDirs = new Set(relManifest.neverPublishDenylist.forbiddenDirectoryNames ?? []);
  const { files: allFiles, badDirs } = walkRelativeFiles(
    root,
    root,
    [],
    [],
    forbiddenDirs,
  );

  if (badDirs.length > 0) {
    throw new Error(`PREFLIGHT_FORBIDDEN_DIRECTORY_PRESENT:${badDirs.join(',')}`);
  }

  const denylistViolations = [];
  const unlistedFiles = [];

  for (const rel of allFiles) {
    const ext = extname(rel).toLowerCase();
    if (forbiddenExts.has(ext)) {
      denylistViolations.push({ file: rel, reason: `forbidden_extension:${ext}` });
      continue;
    }

    const isKnown =
      allowSet.has(rel) ||
      optionalSet.has(rel) ||
      (allowExtraDerivedReports && (rel.startsWith('reports/') || rel.startsWith('logs/')));
    if (!isKnown) {
      unlistedFiles.push(rel);
    }

    const txt = readFileSync(join(root, rel), 'utf8');
    if (CONCRETE_PERSONAL_PATH_RE.test(txt)) {
      denylistViolations.push({ file: rel, reason: 'concrete_personal_or_sandbox_path_leak' });
    }
    if (SECRET_BLOCK_RE.test(txt)) {
      denylistViolations.push({ file: rel, reason: 'private_key_or_license_secret_leak' });
    }
  }

  if (denylistViolations.length > 0) {
    const first = denylistViolations[0];
    throw new Error(`PREFLIGHT_DENYLIST_OR_LEAK_VIOLATION:${first.file}:${first.reason}`);
  }
  if (unlistedFiles.length > 0) {
    throw new Error(`PREFLIGHT_UNLISTED_STRAY_FILE:${unlistedFiles[0]}`);
  }

  const trackA = relManifest.reviewerTracks?.trackA_keyless_third_party;
  const trackB = relManifest.reviewerTracks?.trackB_qnx_sdp8_installed_reviewer;
  if (
    !trackA ||
    !trackB ||
    trackA.requiresQnxSdk !== false ||
    trackA.requiresRawCaptures !== false ||
    trackB.requiresQnxSdk !== true ||
    trackB.redistributesQnxSdkInPackage !== false ||
    !Array.isArray(trackA.commands) ||
    trackA.commands.length === 0 ||
    !Array.isArray(trackB.commands) ||
    trackB.commands.length === 0
  ) {
    throw new Error('PREFLIGHT_REVIEWER_TRACK_SEPARATION_INVALID');
  }

  const nodeMajor = Number(process.versions.node.split('.')[0]);
  if (nodeMajor < 18) {
    throw new Error(`PREFLIGHT_NODE_VERSION_TOO_OLD:${process.versions.node}`);
  }

  return {
    schema: R39_PREFLIGHT_SCHEMA,
    status: 'PREFLIGHT_PASS',
    videoRecordingPerformedByTool: false,
    physicalHardwareTestedByTool: false,
    reencodedVideoDetectionClaimedByFileHash: false,
    pinnedNativeGateSha256: gateSha,
    budgetNs: PINNED_BUDGET_NS,
    verifiedCanonicalTargetFiles: verifiedTargetFiles,
    fileClassification: {
      publicPublishableFirstPartyCount: [...allowSet].filter((f) => existsSync(join(root, f)))
        .length,
      optionalDerivedAuditArtifactsCount: allFiles.filter((f) => !allowSet.has(f)).length,
      bundledThirdPartyPackagesCount: 0,
      bundledQnxSdkFilesCount: 0,
      denylistViolationsCount: 0,
      unlistedStrayFilesCount: 0,
    },
    prePublicPushChecklist: {
      rootOsiLicensePresentNow: existsSync(join(root, 'LICENSE')),
      note: 'Add a root OSI LICENSE under author copyright before any public GitHub push; this offline kit performs no external publication or license edits.',
    },
    reviewerTrackReadiness: {
      trackA_keyless_no_sdk_no_raw: {
        readyToExecuteNow: true,
        nodeVersion: process.version,
        commands: trackA.commands.filter(command => command !== 'node r39-preflight-and-repro.mjs --verify-repro-parity'),
        archiveDependentCommands: [{
          command: 'node r39-preflight-and-repro.mjs --verify-repro-parity',
          availability: existsSync(join(root, 'reports', 'r41-archived-linux-s1-receipt.json'))
            ? 'ARCHIVE_PRESENT_VERIFY_ON_RUN'
            : 'UNAVAILABLE_IN_SOURCE_ONLY_ARCHIVE',
          requiredArtifact: 'reports/r41-archived-linux-s1-receipt.json',
        }],
        expectedResults: trackA.expectedResults,
      },
      trackB_qnx_sdp8_installed_reviewer: {
        requiresExternalAuthorizedQnxSdp8: true,
        localHostToolsDetectedReadOnly: {
          qccInPath: probeBinaryInPathReadOnly('qcc'),
          traceprinterInPath: probeBinaryInPathReadOnly('traceprinter'),
        },
        commands: trackB.commands,
        expectedResults: trackB.expectedResults,
      },
    },
  };
}

function buildKeylessSyntheticCaseDir(baseDir, folderName, opts = {}) {
  const dir = join(baseDir, folderName);
  mkdirSync(dir, { recursive: true });
  const session = opts.session ?? '19de1001';
  const pid = 4812;
  const baseCycle = opts.baseCycle ?? 0x00000015_f56fe000n;
  const zeroTraceUpper32 = Boolean(opts.zeroTraceUpper32);
  const lateJob8 = Boolean(opts.lateJob8);
  const tamperNonWorkloadDigit = Boolean(opts.tamperNonWorkloadDigit);

  const hex64 = (v, isTrace = false) =>
    (isTrace && zeroTraceUpper32 ? v & 0xffffffffn : v).toString(16).padStart(16, '0');

  const planTxt = `{"session":"${session}","count":8,"budgetNs":50000000}\n`;
  const hdr = [
    'TRACEPRINTER version 1.02',
    'TRACEPARSER LIBRARY version 1.02',
    ' -- HEADER FILE INFORMATION --',
    `     TRACE_FILE_NAME:: /dev/shmem/${folderName}.kev`,
    '     TRACE_BOOT_DATE:: Sun Dec 13 18:30:00 2026',
    'TRACE_CYCLES_PER_SEC:: 1000000000',
    '       TRACE_CPU_NUM:: 1',
    '       TRACE_SYSNAME:: QNX',
    '   TRACE_SYS_RELEASE:: 8.0.0',
    ' -- KERNEL EVENTS --',
  ];

  const orig = [
    ...hdr,
    `c:0x${hex64(baseCycle + 100n, true)} CPU:00 CONTROL         :BUFFER             sequence = 1, num_events = 64`,
    `c:0x${hex64(baseCycle + 200n, true)} CPU:00 PROCESS         :PROCCREATE_NAME   `,
    '     ppid:1',
    `     pid:${pid}`,
    '     name:./tracegate-workload',
    `c:0x${hex64(baseCycle + 250n, true)} CPU:00 KER_CALL        :NANOSLEEP/14      `,
    '     rqtp:0x7f001000 rmtp:0x00000000',
    `c:0x${hex64(baseCycle + 300n, true)} CPU:00 USREVENT        :EVENT:160         , d0:0x${session} d1:8`,
  ];

  const nwRqtp = tamperNonWorkloadDigit ? '0x7f001001' : '0x7f001000';
  const nowrap = [
    ...hdr,
    `c:0x${hex64(baseCycle + 100n, true)} CPU:00 CONTROL         :BUFFER sequence = 1, num_events = 64`,
    `c:0x${hex64(baseCycle + 200n, true)} CPU:00 PROCESS         :PROCCREATE_NAME ppid:1 pid:${pid} name:./tracegate-workload`,
    `c:0x${hex64(baseCycle + 250n, true)} CPU:00 KER_CALL        :NANOSLEEP/14 rqtp:${nwRqtp} rmtp:0x00000000`,
    `c:0x${hex64(baseCycle + 300n, true)} CPU:00 USREVENT        :EVENT:160, d0:0x${session} d1:8`,
  ];

  const ledger = [`TG9 QNX8 ${session} ${pid} 1 2 8`];
  let cur = baseCycle + 10_000n;
  for (let j = 1; j <= 8; j += 1) {
    orig.push(`c:0x${hex64(cur, true)} CPU:00 THREAD          :THSEM              pid:${pid} tid:2`);
    nowrap.push(`c:0x${hex64(cur, true)} CPU:00 THREAD          :THSEM pid:${pid} tid:2`);
    cur += 5_000n;
    const rel = cur;
    cur += 1_000n;
    orig.push(
      `c:0x${hex64(cur, true)} CPU:00 USREVENT        :EVENT:161         , d0:0x${session} d1:${j}`,
    );
    nowrap.push(`c:0x${hex64(cur, true)} CPU:00 USREVENT        :EVENT:161, d0:0x${session} d1:${j}`);

    const waitDelta = j === 8 ? (lateJob8 ? 100_000_000n : 1_500_000n) : 80_000n;
    cur += waitDelta;
    orig.push(
      `c:0x${hex64(cur, true)} CPU:00 THREAD          :THREADY            pid:${pid} tid:2`,
    );
    nowrap.push(`c:0x${hex64(cur, true)} CPU:00 THREAD          :THREADY pid:${pid} tid:2`);

    cur += 20_000n;
    orig.push(
      `c:0x${hex64(cur, true)} CPU:00 THREAD          :THRUNNING          pid:${pid} tid:2`,
    );
    nowrap.push(`c:0x${hex64(cur, true)} CPU:00 THREAD          :THRUNNING pid:${pid} tid:2`);

    cur += 5_000n;
    const fw = cur;
    cur += 2_000n;
    orig.push(
      `c:0x${hex64(cur, true)} CPU:00 USREVENT        :EVENT:162         , d0:0x${session} d1:${j}`,
    );
    nowrap.push(`c:0x${hex64(cur, true)} CPU:00 USREVENT        :EVENT:162, d0:0x${session} d1:${j}`);
    ledger.push(`JOB ${j} ${hex64(rel, false)} START ${hex64(fw, false)}`);
    cur += 25_200_000n;
  }

  orig.push(
    `c:0x${hex64(cur + 2_000n, true)} CPU:00 USREVENT        :EVENT:163         , d0:0x${session} d1:8`,
  );
  nowrap.push(
    `c:0x${hex64(cur + 2_000n, true)} CPU:00 USREVENT        :EVENT:163, d0:0x${session} d1:8`,
  );
  ledger.push(`END ${session} 8`);

  const files = {
    'raw.kev': `SYNTHETIC_KEV_KEYLESS_R39_${folderName}\n`,
    'plan.json': planTxt,
    'ledger.original': `${ledger.join('\n')}\n`,
    'trace.original': `${orig.join('\n')}\n`,
    'format-z.nowrap': `${nowrap.join('\n')}\n`,
  };

  const manifestLines = [];
  for (const [fn, content] of Object.entries(files)) {
    writeFileSync(join(dir, fn), content, 'utf8');
    manifestLines.push(`SHA2-256(${fn})= ${sha256Buf(content)}`);
  }
  writeFileSync(join(dir, 'manifest.sha256'), `${manifestLines.join('\n')}\n`, 'utf8');

  if (opts.withVisibleDisplayCard) {
    const rawSha = sha256Buf(files['raw.kev']);
    const origSha = sha256Buf(files['trace.original']);
    const id = opts.overrideIdentity ?? mintEphemeralRunIdentity(session);
    const cardTxt = serializeOrderedEphemeralDisplayCard({
      runId: id.runId,
      ephemeralRandomValue: id.ephemeralRandomValue,
      sessionHex: session,
      rawKevSha256: rawSha,
      traceOriginalSha256: origSha,
    });
    writeFileSync(join(dir, 'ephemeral-display-card.txt'), cardTxt, 'utf8');
  }

  return dir;
}

export function renderShotChecklistHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TraceGate R39 — Ordered 1..5 Visible Screen Display &amp; Private Demo Checklist (Unrecorded Template)</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 20px; line-height: 1.45; }
    main { max-width: 1200px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 20px 24px; }
    h1 { font-size: 1.26rem; margin: 0 0 8px; }
    h2 { font-size: 1.03rem; margin: 18px 0 8px; border-bottom: 2px solid #e2e8f0; padding-bottom: 4px; }
    .badge-row { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
    .pill { padding: 4px 10px; border-radius: 5px; font-size: 0.78rem; font-weight: 800; }
    .notice { background: #fffbeb; border-left: 6px solid #b45309; color: #78350f; padding: 10px 14px; border-radius: 6px; font-size: 0.89rem; margin-bottom: 14px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
    th, td { border: 1px solid #cbd5e1; padding: 7px 9px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 700; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; }
  </style>
</head>
<body>
  <main aria-label="TraceGate R39 Ordered Visible Screen Display Checklist">
    <h1>TraceGate R39 — Ordered 1..5 Per-Run Visible Display &amp; Private Demo Checklist</h1>
    <div class="badge-row" aria-label="Checklist Status Badges">
      <span class="pill" data-badge-role="checklist-status" style="background:#fef3c7;color:#78350f;border:2px solid #b45309;">[BADGE: CHECKLIST TEMPLATE ONLY — LIVE VIDEO NOT RECORDED BY THIS PACKAGE]</span>
      <span class="pill" data-badge-role="hardware-status" style="background:#f1f5f9;color:#334155;border:1px solid #64748b;">[BADGE: PHYSICAL HARDWARE NOT TESTED — QEMU VIRTUAL TARGET SCOPE ONLY]</span>
      <span class="pill" data-badge-role="oracle-lock" style="background:#dcfce7;color:#14532d;border:1px solid #0d652d;">[BADGE: ORACLE LOCKED — native-gate.mjs 7765b10d..a35f (50ms)]</span>
    </div>
    <div class="notice" role="status">
      <strong>Strict Honesty Notice:</strong> Generating this template does NOT mean filming or physical hardware testing occurred, and file hashes do NOT detect re-encoded video playback. The single pre-release visual check compares Rows <code>#1 &rarr; #5</code> (<code>1_RUN_ID</code>, <code>2_EPHEMERAL_RANDOM_VALUE</code>, <code>3_SESSION_HEX</code>, <code>4_RAW_KEV_SHA256_12_4</code>, <code>5_TRACE_ORIG_SHA256_12_4</code>) in identical top-to-bottom order across the QNX Guest screen and Windows Verification screen, strictly separated from KEV/receipt cryptographic byte linkage.
    </div>

    <h2>Single-Run Ordered 1..5 Screen Check Sequence</h2>
    <table>
      <thead>
        <tr>
          <th scope="col">Check</th>
          <th scope="col">Step</th>
          <th scope="col">Active Screen</th>
          <th scope="col">Command</th>
          <th scope="col">Ordered Visible Check vs. Cryptographic Separation</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><code>[ ]</code></td>
          <td><strong>Step 1</strong></td>
          <td>QNX 8.0 Guest Screen (Left)</td>
          <td><code>sh ./v9-qnx-single-camera-run.sh cam_run1 /proc/boot/traceprinter</code></td>
          <td>Mints fresh one-time <code>1_RUN_ID</code> + <code>2_EPHEMERAL_RANDOM_VALUE</code> and displays Rows <code>#1 &rarr; #5</code> in fixed order without altering <code>raw.kev</code> or 50ms workload</td>
        </tr>
        <tr>
          <td><code>[ ]</code></td>
          <td><strong>Step 2</strong></td>
          <td>Windows Host Terminal &amp; Browser (Right)</td>
          <td><code>.\run-windows-demo.ps1 -SingleCaseDir D:\...\cam_run1 -RequireVisibleDisplay -OpenReport</code></td>
          <td>Displays identical Rows <code>#1 &rarr; #5</code> in top card (Layer V), visually and cryptographically separated from <code>receiptPayloadSha256</code> (Layer C)</td>
        </tr>
        <tr>
          <td><code>[ ]</code></td>
          <td><strong>Step 3</strong></td>
          <td>Windows Read-Only Continuity Check</td>
          <td><code>.\run-windows-demo.ps1 -VerifyLiveContinuity -SingleCaseDir D:\...\cam_run1 -OpenReport</code></td>
          <td>Independently verifies Layer V (<code>1..5</code> row order &amp; values) and Layer C (<code>raw.kev</code>/manifest/dual-trace/ledger/50ms receipt) with zero writes to capture folder</td>
        </tr>
      </tbody>
    </table>
  </main>
</body>
</html>
`;
}

export function runKeylessSyntheticDemo({ kitRoot, outDir = null }) {
  const root = resolve(kitRoot);
  const gatePath = join(root, 'native-gate.mjs');
  const gateSha = verifyPinnedNativeGate(gatePath);

  const targetOutDir = resolve(outDir ?? join(tmpdir(), 'tracegate-r39-keyless-demo'));
  mkdirSync(targetOutDir, { recursive: true });

  const scratch = mkdtempSync(join(tmpdir(), 'tg-r39-keyless-work-'));
  try {
    // S1: Normal 64-bit rollover PASS + per-run ordered 1..5 visible display card
    const s1Dir = buildKeylessSyntheticCaseDir(scratch, 's1-synthetic-64bit-rollover-pass', {
      session: '19de1001',
      baseCycle: 0x00000015_f56fe000n,
      withVisibleDisplayCard: true,
    });
    const s1Receipt = buildSingleCaptureReceipt({
      gatePath,
      caseDir: s1Dir,
      requireVisibleDisplayCard: true,
      forceSyntheticLabel: true,
    });
    verifySavedReceiptIntegrity(s1Receipt);
    if (
      s1Receipt.windowsHostVerification.nativeGateVerdicts.qnxDefault.verdict !== 'PASS' ||
      s1Receipt.windowsHostVerification.nativeGateVerdicts.strictZ?.verdict !== 'PASS' ||
      !s1Receipt.visibleScreenDisplayVerification?.present
    ) {
      throw new Error('KEYLESS_DEMO_S1_UNEXPECTED_RESULT');
    }

    // S2: Late job #8 (100ms > 50ms) -> FAIL (exit 1, 0 false passes)
    const s2Dir = buildKeylessSyntheticCaseDir(scratch, 's2-synthetic-100ms-delay-fail', {
      session: '19de2001',
      baseCycle: 0x00000015_10000000n,
      lateJob8: true,
    });
    const s2Receipt = buildSingleCaptureReceipt({
      gatePath,
      caseDir: s2Dir,
      tempContrasts: [],
      forceSyntheticLabel: true,
    });
    if (
      s2Receipt.windowsHostVerification.nativeGateVerdicts.qnxDefault.verdict !== 'FAIL' ||
      s2Receipt.windowsHostVerification.nativeGateVerdicts.qnxDefault.exitCode !== 1
    ) {
      throw new Error('KEYLESS_DEMO_S2_UNEXPECTED_RESULT');
    }

    // S3: Windows upper 32 bits zeroed -> ERROR_FAIL_CLOSED
    const s3Dir = buildKeylessSyntheticCaseDir(scratch, 's3-synthetic-win-upper32-zeroed', {
      session: '19de1002',
      baseCycle: 0x00000015_10000000n,
      zeroTraceUpper32: true,
    });
    const s3ErrorReceipt = buildSingleCaptureReceipt({
      gatePath,
      caseDir: s3Dir,
      forceSyntheticLabel: true,
      allowErrorReceiptObject: true,
    });
    if (
      s3ErrorReceipt.status !== 'ERROR_FAIL_CLOSED' ||
      s3ErrorReceipt.errorCode !== 'TRACE_UPPER_32_BITS_LOST_ZEROED_VS_LEDGER'
    ) {
      throw new Error('KEYLESS_DEMO_S3_UNEXPECTED_RESULT');
    }

    // S4: 1-digit non-workload KER_CALL payload tamper -> rejected
    const s4Dir = buildKeylessSyntheticCaseDir(scratch, 's4-synthetic-1digit-nonworkload-tamper', {
      session: '19de1003',
      baseCycle: 0x00000015_20000000n,
      tamperNonWorkloadDigit: true,
    });
    let s4BlockedError = null;
    try {
      buildSingleCaptureReceipt({ gatePath, caseDir: s4Dir, forceSyntheticLabel: true });
    } catch (err) {
      s4BlockedError = String(err.message ?? err);
    }
    if (!s4BlockedError || !s4BlockedError.includes('CROSS_FORMAT_EVENT_PAYLOAD_MISMATCH')) {
      throw new Error('KEYLESS_DEMO_S4_FAILED_TO_REJECT_1DIGIT_NONWORKLOAD_EDIT');
    }

    const s1HtmlPath = join(targetOutDir, 's1-synthetic-pass-compare.html');
    const s1JsonPath = join(targetOutDir, 's1-synthetic-pass-receipt.json');
    const s1GuestScreenTxtPath = join(targetOutDir, 's1-synthetic-guest-screen-card.txt');
    const s1WinScreenTxtPath = join(targetOutDir, 's1-synthetic-windows-screen-card.txt');
    const s3HtmlPath = join(targetOutDir, 's3-synthetic-upperbit-fail-compare.html');
    const s3JsonPath = join(targetOutDir, 's3-synthetic-upperbit-fail-receipt.json');
    const s5JsonPath = join(targetOutDir, 's5-synthetic-continuity-audit.json');
    const s5HtmlPath = join(targetOutDir, 's5-synthetic-continuity-audit.html');
    const checklistHtmlPath = join(targetOutDir, 'shot-by-shot-recording-checklist.html');
    const summaryJsonPath = join(targetOutDir, 'keyless-synthetic-demo-summary.json');

    const guestCardParsed = parseAndValidateOrderedDisplayCard(
      readFileSync(join(s1Dir, 'ephemeral-display-card.txt'), 'utf8'),
      'SYNTHETIC_GUEST',
    );
    const guestPreviewTxt = [
      '[SYNTHETIC FIXTURE PREVIEW — NOT PHYSICAL HARDWARE OR LIVE RECORDING]',
      formatOrderedVisibleScreenCardAscii(
        guestCardParsed,
        'QNX 8.0 GUEST SCREEN (SYNTHETIC PREVIEW)',
      ),
      '',
    ].join('\n');
    const winPreviewTxt = [
      '[SYNTHETIC FIXTURE PREVIEW — NOT PHYSICAL HARDWARE OR LIVE RECORDING]',
      formatSingleCaseTerminalReceipt(s1Receipt),
      '',
    ].join('\n');

    writeFileSync(s1GuestScreenTxtPath, guestPreviewTxt, 'utf8');
    writeFileSync(s1WinScreenTxtPath, winPreviewTxt, 'utf8');
    writeFileSync(s1JsonPath, `${JSON.stringify(s1Receipt, null, 2)}\n`, 'utf8');
    writeFileSync(s1HtmlPath, renderSingleCaseCompareHtml(s1Receipt), 'utf8');
    writeFileSync(s3JsonPath, `${JSON.stringify(s3ErrorReceipt, null, 2)}\n`, 'utf8');
    writeFileSync(s3HtmlPath, renderSingleCaseCompareHtml(s3ErrorReceipt), 'utf8');
    writeFileSync(checklistHtmlPath, renderShotChecklistHtml(), 'utf8');

    const histRef = existsSync(join(root, 'measured-reference.json'))
      ? join(root, 'measured-reference.json')
      : null;

    // S5: Positive ordered 1..5 visible display + separated crypto linkage continuity check
    const s5Continuity = verifyLiveRunContinuity({
      gatePath,
      caseDir: s1Dir,
      hostReceiptPath: s1JsonPath,
      historicalReferencePath: histRef,
      forceSyntheticLabel: true,
    });
    writeFileSync(s5JsonPath, `${JSON.stringify(s5Continuity, null, 2)}\n`, 'utf8');
    writeFileSync(s5HtmlPath, renderContinuityAuditHtml(s5Continuity), 'utf8');

    // S6 (Mandatory R39 Synthetic Negative #1): Different RUN_ID rejected even when KEV/receipt bytes match!
    const otherRunCardPath = join(scratch, 'different-run-id-card.txt');
    writeFileSync(
      otherRunCardPath,
      serializeOrderedEphemeralDisplayCard({
        runId: 'TG39-RUN-19de1001-ffff',
        ephemeralRandomValue: guestCardParsed.ephemeralRandomValue,
        sessionHex: guestCardParsed.sessionHex,
        rawKevSha256: guestCardParsed.rawKevSha12_4,
        traceOriginalSha256: guestCardParsed.traceOrigSha12_4,
      }),
      'utf8',
    );
    let s6DifferentRunIdError = null;
    try {
      verifyLiveRunContinuity({
        gatePath,
        caseDir: s1Dir,
        hostReceiptPath: s1JsonPath,
        hostDisplayCardPath: otherRunCardPath,
        historicalReferencePath: histRef,
        forceSyntheticLabel: true,
      });
    } catch (err) {
      s6DifferentRunIdError = String(err.message ?? err);
    }
    if (!s6DifferentRunIdError || !s6DifferentRunIdError.includes('VISIBLE_DISPLAY_RUN_ID_MISMATCH')) {
      throw new Error('KEYLESS_DEMO_S6_FAILED_TO_REJECT_DIFFERENT_RUN_ID');
    }

    // S7 (Mandatory R39 Synthetic Negative #2): Missing visible display rejected fail-closed!
    const s7NoCardDir = buildKeylessSyntheticCaseDir(scratch, 's7-synthetic-missing-display-card', {
      session: '19de1004',
      baseCycle: 0x00000015_30000000n,
      withVisibleDisplayCard: false,
    });
    const s7ReceiptNoCard = buildSingleCaptureReceipt({
      gatePath,
      caseDir: s7NoCardDir,
      forceSyntheticLabel: true,
    });
    const s7ReceiptPath = join(scratch, 's7-no-card-receipt.json');
    writeFileSync(s7ReceiptPath, `${JSON.stringify(s7ReceiptNoCard, null, 2)}\n`, 'utf8');
    let s7MissingDisplayError = null;
    try {
      verifyLiveRunContinuity({
        gatePath,
        caseDir: s7NoCardDir,
        hostReceiptPath: s7ReceiptPath,
        historicalReferencePath: histRef,
        forceSyntheticLabel: true,
      });
    } catch (err) {
      s7MissingDisplayError = String(err.message ?? err);
    }
    if (!s7MissingDisplayError || !s7MissingDisplayError.includes('VISIBLE_DISPLAY_MISSING')) {
      throw new Error('KEYLESS_DEMO_S7_FAILED_TO_REJECT_MISSING_DISPLAY');
    }

    // S8 (New R40 Defensive Mismatch Scenario — separated from existing S1..S7 baseline):
    // 1_RUN_ID embeds session 19de9999 while 3_SESSION_HEX declares 19de1001 -> rejected fail-closed!
    const s8MismatchedSessionCardPath = join(scratch, 's8-runid-session-mismatch-card.txt');
    writeFileSync(
      s8MismatchedSessionCardPath,
      serializeOrderedEphemeralDisplayCard({
        runId: 'TG39-RUN-19de9999-a1b2',
        ephemeralRandomValue: guestCardParsed.ephemeralRandomValue,
        sessionHex: guestCardParsed.sessionHex,
        rawKevSha256: guestCardParsed.rawKevSha12_4,
        traceOriginalSha256: guestCardParsed.traceOrigSha12_4,
        unsafeAllowMismatchedSessionForNegativeTest: true,
      }),
      'utf8',
    );
    let s8RunIdSessionMismatchError = null;
    try {
      buildSingleCaptureReceipt({
        gatePath,
        caseDir: s1Dir,
        displayCardPath: s8MismatchedSessionCardPath,
        requireVisibleDisplayCard: true,
        forceSyntheticLabel: true,
      });
    } catch (err) {
      s8RunIdSessionMismatchError = String(err.message ?? err);
    }
    if (
      !s8RunIdSessionMismatchError ||
      !s8RunIdSessionMismatchError.includes('VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH')
    ) {
      throw new Error('KEYLESS_DEMO_S8_FAILED_TO_REJECT_RUN_ID_EMBEDDED_SESSION_MISMATCH');
    }

    const summary = {
      schema: R39_KEYLESS_DEMO_SCHEMA,
      status: 'KEYLESS_SYNTHETIC_DEMO_PASS',
      originBadge: '[BADGE: SYNTHETIC DEMO FIXTURE — NO QNX SDK OR RAW CAPTURE]',
      isSyntheticFixture: true,
      qnxSdkUsed: false,
      rawQnxCapturesUsed: false,
      videoRecordingPerformedByTool: false,
      physicalHardwareTestedByTool: false,
      reencodedVideoDetectionClaimedByFileHash: false,
      pinnedNativeGateSha256: gateSha,
      budgetNs: PINNED_BUDGET_NS,
      scenarios: {
        S1_normal_64bit_rollover_with_ordered_display_card: {
          verdict: 'PASS',
          exitCode: 0,
          visibleRunId: guestCardParsed.runId,
          visibleEphemeralRandomValue: guestCardParsed.ephemeralRandomValue,
          visibleIncludedInReceiptPayloadSha256: false,
          receiptPayloadSha256: s1Receipt.receiptPayloadSha256,
        },
        S2_delayed_100ms_start: {
          verdict: s2Receipt.windowsHostVerification.nativeGateVerdicts.qnxDefault.verdict,
          exitCode: s2Receipt.windowsHostVerification.nativeGateVerdicts.qnxDefault.exitCode,
          falsePass: false,
        },
        S3_windows_upper32_bits_lost: {
          status: s3ErrorReceipt.status,
          errorCode: s3ErrorReceipt.errorCode,
          upperBitsEstimatedOrFilled: false,
        },
        S4_nonworkload_1digit_payload_edit: {
          rejected: true,
          errorCode: s4BlockedError,
        },
        S5_separated_visible_and_crypto_continuity_audit: {
          status: s5Continuity.status,
          visibleDisplayStatus: s5Continuity.visibleScreenDisplayVerification.status,
          matchedRowOrder: s5Continuity.visibleScreenDisplayVerification.matchedOrder,
          historicalArchiveHashesChecked:
            s5Continuity.cryptographicByteLinkage.historicalArchiveHashesChecked,
        },
        S6_different_run_id_negative_synthetic: {
          rejected: true,
          errorCode: s6DifferentRunIdError,
        },
        S7_missing_visible_display_negative_synthetic: {
          rejected: true,
          errorCode: s7MissingDisplayError,
        },
      },
      newR40DefensiveMismatchScenarios: {
        S8_run_id_embedded_session_vs_card_session_mismatch_negative_synthetic: {
          separatedFromExistingR39Scenarios: true,
          rejected: true,
          errorCode: s8RunIdSessionMismatchError,
        },
      },
      generatedFilesInTemp: {
        summaryJsonPath,
        s1GuestScreenTxtPath,
        s1WinScreenTxtPath,
        s1HtmlPath,
        s3HtmlPath,
        s5JsonPath,
        s5HtmlPath,
        checklistHtmlPath,
      },
    };

    writeFileSync(summaryJsonPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
    return summary;
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}


export function extractCanonicalReceiptPayload(receiptObj) {
  verifySavedReceiptIntegrity(receiptObj);
  const {
    receiptPayloadSha256,
    visibleScreenDisplayVerification: _vis,
    hostRuntimeMetadata: _meta,
    ...canonicalPart
  } = receiptObj;
  const recomputed = computeCanonicalObjectSha256(canonicalPart);
  if (recomputed !== receiptPayloadSha256) {
    throw new Error(
      `RECEIPT_CANONICAL_RECOMPUTE_MISMATCH:expected_${receiptPayloadSha256}_got_${recomputed}`,
    );
  }
  return { receiptPayloadSha256, canonicalPart };
}

/**
 * Check B (Same-OS Multi-Version Parity):
 * Verifies that two receipts generated on the SAME OS (e.g., R39/R40 vs R41 on Windows, or
 * R39/R40 vs R41 on Linux) have 100% identical canonical cryptographic payloads and SHA-256 digests,
 * preserving historical receipt bytes untouched.
 */
export function compareSameOsReceiptParity(receiptA, receiptB) {
  const a = extractCanonicalReceiptPayload(receiptA);
  const b = extractCanonicalReceiptPayload(receiptB);
  if (a.receiptPayloadSha256 !== b.receiptPayloadSha256) {
    throw new Error(
      `SAME_OS_RECEIPT_PARITY_MISMATCH:shaA=${a.receiptPayloadSha256}_vs_shaB=${b.receiptPayloadSha256}`,
    );
  }
  const canonHashA = computeCanonicalObjectSha256(a.canonicalPart);
  const canonHashB = computeCanonicalObjectSha256(b.canonicalPart);
  if (canonHashA !== canonHashB) {
    throw new Error('SAME_OS_RECEIPT_PARITY_MISMATCH:canonical_object_divergence');
  }
  return {
    ok: true,
    sameOsReceiptPayloadSha256: a.receiptPayloadSha256,
    canonicalPayloadsIdentical: true,
  };
}

/**
 * Check A (Archived Linux Evidence Hash + Exact Cross-OS Single Path-Separator Verification):
 *   1) Verifies the archived Linux S1 receipt artifact passes verifySavedReceiptIntegrity on ANY OS
 *      with untouched historical hash 20b31c7464fbfbb692d06047a05f97eaa71129b657db0a78033c3277993a7a1f.
 *   2) Compares it against a live S1 regeneration on the current OS, proving that either:
 *      - 0 bytes differ (POSIX '/'), OR
 *      - ONLY the single path separator ('/' vs '\\') in missing_ledger_in_temp.reason differs
 *        (Windows '\\' -> d71200a501f9ee1c8ca23a6f774609942de912847a6f7c03af14ad1807a82aff),
 *        while every oracle field, file SHA-256, 64-bit guest timestamp, and 50ms cycle vector is 100% identical.
 */
export function verifyArchivedLinuxReceiptAndCrossOsDelta(
  archivedLinuxReceipt,
  liveCurrentOsReceipt,
) {
  const arch = extractCanonicalReceiptPayload(archivedLinuxReceipt);
  if (arch.receiptPayloadSha256 !== PINNED_ARCHIVED_LINUX_S1_RECEIPT_SHA256) {
    throw new Error(
      `ARCHIVED_LINUX_RECEIPT_SHA_MISMATCH:expected_${PINNED_ARCHIVED_LINUX_S1_RECEIPT_SHA256}_got_${arch.receiptPayloadSha256}`,
    );
  }
  const live = extractCanonicalReceiptPayload(liveCurrentOsReceipt);

  if (live.receiptPayloadSha256 === arch.receiptPayloadSha256) {
    return {
      ok: true,
      archivedLinuxReceiptVerified: true,
      archivedLinuxReceiptSha256: arch.receiptPayloadSha256,
      liveCurrentOsReceiptSha256: live.receiptPayloadSha256,
      pathSeparatorDeltaCount: 0,
      soleDifferenceField: null,
      allOracleTimestampsAnd50msVectorsIdentical: true,
    };
  }

  // Project ONLY the single <OS_TEMP>/intentionally-absent-ledger.tsv -> <OS_TEMP>\intentionally-absent-ledger.tsv separator
  const projected = structuredClone(arch.canonicalPart);
  const contrasts = projected.windowsHostVerification?.tempReadOnlyFaultContrasts ?? [];
  const missingLedgerEntry = contrasts.find((c) => c.contrastKind === 'missing_ledger_in_temp');
  if (
    missingLedgerEntry &&
    typeof missingLedgerEntry.reason === 'string' &&
    missingLedgerEntry.reason.includes('<OS_TEMP>/intentionally-absent-ledger.tsv')
  ) {
    missingLedgerEntry.reason = missingLedgerEntry.reason.replace(
      '<OS_TEMP>/intentionally-absent-ledger.tsv',
      '<OS_TEMP>\\intentionally-absent-ledger.tsv',
    );
  }

  const projectedWinSha = computeCanonicalObjectSha256(projected);
  if (projectedWinSha !== live.receiptPayloadSha256) {
    throw new Error(
      `CROSS_OS_UNEXPECTED_NON_SEPARATOR_RECEIPT_DRIFT:live=${live.receiptPayloadSha256}_projectedWin=${projectedWinSha}`,
    );
  }

  return {
    ok: true,
    archivedLinuxReceiptVerified: true,
    archivedLinuxReceiptSha256: arch.receiptPayloadSha256,
    liveCurrentOsReceiptSha256: live.receiptPayloadSha256,
    pathSeparatorDeltaCount: 1,
    soleDifferenceField:
      'windowsHostVerification.tempReadOnlyFaultContrasts[missing_ledger_in_temp].reason (<OS_TEMP>/ vs <OS_TEMP>\\)',
    allOracleTimestampsAnd50msVectorsIdentical: true,
  };
}

export function runIndependentReproParityAudit({
  kitRoot,
  archivedLinuxReceiptPath = null,
  receiptAPath = null,
  receiptBPath = null,
}) {
  const root = resolve(kitRoot);
  const gatePath = join(root, 'native-gate.mjs');
  const gateSha = verifyPinnedNativeGate(gatePath);

  const effArchivedPath = archivedLinuxReceiptPath
    ? resolve(archivedLinuxReceiptPath)
    : join(root, 'reports/r41-archived-linux-s1-receipt.json');
  if (!existsSync(effArchivedPath)) {
    throw new Error(`MISSING_ARCHIVED_LINUX_RECEIPT:${effArchivedPath}`);
  }
  const archivedLinuxReceipt = JSON.parse(readFileSync(effArchivedPath, 'utf8'));

  const scratch = mkdtempSync(join(tmpdir(), 'tg-r41-repro-parity-'));
  try {
    // Build S1 capture once with visible card (R40/R41 mode) and once without visible card (R39 baseline mode) on the SAME current OS
    const s1WithCardDir = buildKeylessSyntheticCaseDir(scratch, 's1-synthetic-64bit-rollover-pass', {
      session: '19de1001',
      baseCycle: 0x00000015_f56fe000n,
      withVisibleDisplayCard: true,
    });
    const sameOsR41Receipt = buildSingleCaptureReceipt({
      gatePath,
      caseDir: s1WithCardDir,
      requireVisibleDisplayCard: true,
      forceSyntheticLabel: true,
    });

    const s1BaselineRoot = join(scratch, 'r39-baseline');
    const s1NoCardDir = buildKeylessSyntheticCaseDir(
      s1BaselineRoot,
      's1-synthetic-64bit-rollover-pass',
      {
        session: '19de1001',
        baseCycle: 0x00000015_f56fe000n,
        withVisibleDisplayCard: false,
      },
    );
    const sameOsR39BaselineReceipt = buildSingleCaptureReceipt({
      gatePath,
      caseDir: s1NoCardDir,
      forceSyntheticLabel: true,
    });

    // 1) Archived Linux receipt hash verification + cross-OS single-separator check
    const archivedLinuxCheck = verifyArchivedLinuxReceiptAndCrossOsDelta(
      archivedLinuxReceipt,
      sameOsR41Receipt,
    );

    // 2) Same-OS two-version comparison on current host OS (Windows==Windows, Linux==Linux)
    const sameOsBuiltInParity = compareSameOsReceiptParity(
      sameOsR39BaselineReceipt,
      sameOsR41Receipt,
    );

    // 3) Optional external saved receipt pair comparison on same OS (e.g., saved R39/R40 Windows receipt vs R41 Windows receipt)
    let externalPairParity = null;
    if (receiptAPath || receiptBPath) {
      if (!receiptAPath || !receiptBPath) {
        throw new Error('Pass BOTH --receipt-a and --receipt-b when comparing external saved receipts');
      }
      const extA = JSON.parse(readFileSync(resolve(receiptAPath), 'utf8'));
      const extB = JSON.parse(readFileSync(resolve(receiptBPath), 'utf8'));
      externalPairParity = compareSameOsReceiptParity(extA, extB);
    }

    return {
      schema: R41_REPRO_PARITY_SCHEMA,
      status: 'CROSS_OS_ARCHIVED_AND_SAME_OS_PARITY_VERIFIED',
      hostPlatform: process.platform,
      pinnedNativeGateSha256: gateSha,
      budgetNs: PINNED_BUDGET_NS,
      historicalReceiptBytesModified: false,
      archivedLinuxEvidenceCheck: archivedLinuxCheck,
      sameOsVersionParityCheck: sameOsBuiltInParity,
      ...(externalPairParity ? { externalSavedReceiptsSameOsParity: externalPairParity } : {}),
    };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

function isExecutedAsMain(metaUrl, argv1) {
  if (!argv1) return false;
  const normDrive = (p) => p.replace(/^([A-Za-z]):/, (_, d) => `${d.toUpperCase()}:`);
  try {
    return normDrive(resolve(fileURLToPath(metaUrl))) === normDrive(resolve(argv1));
  } catch {
    return false;
  }
}

if (isExecutedAsMain(import.meta.url, process.argv[1])) {
  const here = dirname(fileURLToPath(import.meta.url));
  const args = process.argv.slice(2);
  let mode = null;
  let outJson = null;
  let outDir = null;
  let checklistHtmlOut = null;
  function selectMode(value) {
    if (mode !== null) {
      console.error('MULTIPLE_MODES: choose exactly one operation');
      process.exit(64);
    }
    return value;
  }
  let archivedLinuxReceiptPath = null;
  let receiptAPath = null;
  let receiptBPath = null;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--preflight') mode = selectMode('preflight');
    else if (a === '--keyless-synthetic-demo') mode = selectMode('keyless-demo');
    else if (a === '--verify-repro-parity') mode = selectMode('repro-parity');
    else if (a === '--archived-linux-receipt' && args[i + 1]) archivedLinuxReceiptPath = args[++i];
    else if (a === '--receipt-a' && args[i + 1]) receiptAPath = args[++i];
    else if (a === '--receipt-b' && args[i + 1]) receiptBPath = args[++i];
    else if (a === '--render-shot-checklist' && args[i + 1]) {
      mode = selectMode('checklist');
      checklistHtmlOut = args[++i];
    } else if (a === '--out-json' && args[i + 1]) outJson = args[++i];
    else if (a === '--out-dir' && args[i + 1]) outDir = args[++i];
    else {
      console.error(`Unknown option: ${a}`);
      process.exit(64);
    }
  }

  try {
    if (mode === 'preflight') {
      const res = runPreflightAudit({ kitRoot: here });
      if (outJson) {
        const p = resolve(outJson);
        mkdirSync(dirname(p), { recursive: true });
        writeFileSync(p, `${JSON.stringify(res, null, 2)}\n`, 'utf8');
      }
      console.log(JSON.stringify(res, null, 2));
      process.exit(0);
    }
    if (mode === 'keyless-demo') {
      const res = runKeylessSyntheticDemo({ kitRoot: here, outDir });
      if (outJson) {
        const p = resolve(outJson);
        mkdirSync(dirname(p), { recursive: true });
        writeFileSync(p, `${JSON.stringify(res, null, 2)}\n`, 'utf8');
      }
      console.log(JSON.stringify(res, null, 2));
      process.exit(0);
    }
    if (mode === 'repro-parity') {
      const res = runIndependentReproParityAudit({
        kitRoot: here,
        archivedLinuxReceiptPath,
        receiptAPath,
        receiptBPath,
      });
      if (outJson) {
        const p = resolve(outJson);
        mkdirSync(dirname(p), { recursive: true });
        writeFileSync(p, `${JSON.stringify(res, null, 2)}
`, 'utf8');
      }
      console.log(JSON.stringify(res, null, 2));
      process.exit(0);
    }
    if (mode === 'checklist') {
      const p = resolve(checklistHtmlOut);
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, renderShotChecklistHtml(), 'utf8');
      console.log(JSON.stringify({ ok: true, checklistHtmlPath: p, recordedByTool: false }, null, 2));
      process.exit(0);
    }

    console.error(
      [
        'Usage:',
        '  node r39-preflight-and-repro.mjs --preflight [--out-json <path>]',
        '  node r39-preflight-and-repro.mjs --keyless-synthetic-demo [--out-dir <tempDir>] [--out-json <path>]',
        '  node r39-preflight-and-repro.mjs --render-shot-checklist <out.html>',
      ].join('\n'),
    );
    process.exit(64);
  } catch (err) {
    console.error(String(err.message ?? err));
    process.exit(1);
  }
}
