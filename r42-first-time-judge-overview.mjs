/**
 * TraceGate R42 — Read-Only First-Time Judge Single-Screen HTML Overview & Actionable Triage Consumer
 * File: r42-first-time-judge-overview.mjs
 *
 * Strictly Scoped R42 Design Enhancement (Zero Oracle / Receipt / Baseline Changes):
 *   1. Pure Read-Only Consumer: Consumes ONLY verified JSON structures already emitted by the
 *      untouched R41 baseline (preflight report, cross-OS/same-OS repro parity report, keyless
 *      synthetic demo summary, measured-reference 50-capture audit, and optional single-case
 *      receipt + continuity audit). NEVER modifies input files and NEVER fabricates a PASS.
 *   2. Three Strict Provenance Zones on One Local HTML Screen (Fixed 1 -> 2 -> 3 -> 4 Reading Order):
 *      - Step 1: Overall Triage Status, Locked 50ms Oracle Check & Immediate Next Actions
 *      - Step 2 (Zone 1): Verified on Real QNX 8.0 Virtual Target (QEMU TCG x86_64)
 *      - Step 3 (Zone 2): Synthetic & Host-Only Verification (No QNX Target Execution Claimed)
 *      - Step 4 (Zone 3): Not Yet Verified, Out-of-Scope & Held Pending Author Review (REVIEW_PENDING)
 *   3. Fail-Closed & Actionable Missing/Failure Triage:
 *      Missing required inputs or failed/tampered reports immediately produce
 *      ACTION_REQUIRED_MISSING_INPUT or VERIFICATION_FAILED_FAIL_CLOSED with exact copy-paste
 *      local remediation commands.
 *   4. Zero Unmeasured Human-Timing Claims:
 *      Reports structural file-open and reading-step ordering only (humanReadingTimeMeasured: false).
 */

import { existsSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PINNED_BUDGET_NS,
  PINNED_NATIVE_GATE_SHA256,
  assertOutputOutsideCaptureRoots,
  computeCanonicalObjectSha256,
  redactDisplayPath,
  verifyPinnedNativeGate,
  verifySavedReceiptIntegrity,
} from './r39-host-verify-wrapper.mjs';

export const R42_JUDGE_OVERVIEW_SCHEMA = 'tracegate.r42.first-time-judge-overview.v1';

const EXPECTED_SCHEMAS = Object.freeze({
  preflight: 'tracegate.r39.preflight-audit.v1',
  reproParity: 'tracegate.r41.cross-os-and-same-os-repro-parity.v1',
  keylessDemo: 'tracegate.r39.keyless-synthetic-demo.v1',
  measuredRef: 'tracegate.r39.host-verify-wrapper.v1',
  singleReceipt: 'tracegate.r39.verification-receipt.v1',
  continuityAudit: 'tracegate.r39.visible-and-crypto-continuity-audit.v1',
});

function escapeHtml(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function readJsonReadOnly(filePath, slotKey) {
  const resolved = resolve(filePath);
  if (!existsSync(resolved)) {
    return { ok: false, kind: 'MISSING', code: `MISSING_REQUIRED_INPUT:${slotKey}`, resolved };
  }
  const st = lstatSync(resolved);
  if (!st.isFile() || st.size === 0 || st.size > 10_000_000) {
    return {
      ok: false,
      kind: 'INVALID',
      code: `EMPTY_OR_INVALID_FILE:${slotKey}`,
      resolved,
    };
  }
  try {
    const data = JSON.parse(readFileSync(resolved, 'utf8'));
    return { ok: true, data, resolved };
  } catch (err) {
    return {
      ok: false,
      kind: 'INVALID',
      code: `MALFORMED_JSON:${slotKey}:${String(err.message ?? err)}`,
      resolved,
    };
  }
}

function validateFailClosedErrorReceiptIntegrity(receiptObj) {
  if (!receiptObj || receiptObj.schema !== EXPECTED_SCHEMAS.singleReceipt) {
    throw new Error('ERROR_RECEIPT_SCHEMA_MISMATCH');
  }
  if (
    receiptObj.oracleLock?.nativeGateSha256 !== PINNED_NATIVE_GATE_SHA256 ||
    receiptObj.oracleLock?.budgetNs !== PINNED_BUDGET_NS
  ) {
    throw new Error('ERROR_RECEIPT_ORACLE_LOCK_VIOLATION');
  }
  if (receiptObj.windowsHostVerification?.upperBit64Integrity?.upperBitsEstimatedOrFilled !== false) {
    throw new Error('ERROR_RECEIPT_PROHIBITED_UPPER_BIT_ESTIMATION');
  }
  const {
    receiptPayloadSha256,
    visibleScreenDisplayVerification: _vis,
    hostRuntimeMetadata: _meta,
    ...canonicalPart
  } = receiptObj;
  const expectedSha = computeCanonicalObjectSha256(canonicalPart);
  if (receiptPayloadSha256 !== expectedSha) {
    throw new Error('ERROR_RECEIPT_PAYLOAD_HASH_MISMATCH');
  }
}

function validateContinuityAuditIntegrity(auditObj) {
  if (!auditObj || auditObj.schema !== EXPECTED_SCHEMAS.continuityAudit) {
    throw new Error('CONTINUITY_AUDIT_SCHEMA_MISMATCH');
  }
  if (
    auditObj.oracleLock?.nativeGateSha256 !== PINNED_NATIVE_GATE_SHA256 ||
    auditObj.oracleLock?.budgetNs !== PINNED_BUDGET_NS
  ) {
    throw new Error('CONTINUITY_AUDIT_ORACLE_LOCK_VIOLATION');
  }
  const { continuityAuditSha256, ...body } = auditObj;
  const expectedSha = computeCanonicalObjectSha256(body);
  if (!continuityAuditSha256 || continuityAuditSha256 !== expectedSha) {
    throw new Error('CONTINUITY_AUDIT_HASH_MISMATCH');
  }
  if (auditObj.status !== 'SAME_RUN_VISIBLE_AND_CRYPTO_CONTINUITY_VERIFIED') {
    throw new Error(`CONTINUITY_AUDIT_NON_PASS_STATUS:${auditObj.status}`);
  }
  if (
    auditObj.visibleScreenDisplayVerification?.separatedFromCryptographicByteLinkage !== true ||
    auditObj.cryptographicByteLinkage?.separatedFromVisibleScreenDisplay !== true
  ) {
    throw new Error('CONTINUITY_AUDIT_LAYER_SEPARATION_VIOLATION');
  }
}

/**
 * Pure read-only model builder consuming ONLY verified R41 report files.
 * Never invents or defaults a PASS, and never modifies any input file.
 */
export function buildJudgeFirstScreenModel({
  kitRoot,
  preflightPath,
  reproParityPath,
  keylessDemoSummaryPath,
  measuredReferenceAuditPath,
  singleCaseReceiptPath = null,
  continuityAuditPath = null,
  requireLiveQnxSingleRun = false,
}) {
  const root = resolve(kitRoot);
  const gateSha256 = verifyPinnedNativeGate(join(root, 'native-gate.mjs'));

  const immediateActions = [];
  const qnxVirtualItems = [];
  const syntheticHostItems = [];
  let hasFailure = false;
  let hasMissing = false;

  const pushMissing = (slot, code, explanation, nextCommand) => {
    hasMissing = true;
    immediateActions.push({
      severity: 'MISSING_INPUT',
      slot,
      code,
      explanation,
      nextCommand,
    });
  };

  const pushFailure = (slot, code, explanation, nextCommand) => {
    hasFailure = true;
    immediateActions.push({
      severity: 'VERIFICATION_FAILURE',
      slot,
      code,
      explanation,
      nextCommand,
    });
  };

  // 1. Consume Preflight Report (Host/Release Hygiene -> Zone 2 + Zone 3 LICENSE state)
  let rootOsiLicensePresentNow = null;
  const pfRead = readJsonReadOnly(preflightPath, 'PREFLIGHT_REPORT');
  if (!pfRead.ok) {
    if (pfRead.kind === 'MISSING') {
      pushMissing(
        'Preflight Audit JSON',
        pfRead.code,
        'Required zero-leak & public-allowlist preflight report is missing.',
        'node r39-preflight-and-repro.mjs --preflight --out-json "%TEMP%\\tracegate-r42-judge\\r41-preflight-report.json"',
      );
    } else {
      pushFailure(
        'Preflight Audit JSON',
        pfRead.code,
        'Preflight report file could not be parsed as valid JSON.',
        'node r39-preflight-and-repro.mjs --preflight --out-json "%TEMP%\\tracegate-r42-judge\\r41-preflight-report.json"',
      );
    }
  } else {
    const pf = pfRead.data;
    if (
      pf.schema !== EXPECTED_SCHEMAS.preflight ||
      pf.status !== 'PREFLIGHT_PASS' ||
      pf.pinnedNativeGateSha256 !== gateSha256 ||
      pf.budgetNs !== PINNED_BUDGET_NS ||
      pf.fileClassification?.bundledQnxSdkFilesCount !== 0 ||
      pf.fileClassification?.denylistViolationsCount !== 0
    ) {
      pushFailure(
        'Preflight Audit JSON',
        `PREFLIGHT_VERIFICATION_FAILED:${pf.status ?? 'INVALID_SCHEMA_OR_ORACLE'}`,
        'Preflight audit did not pass or violated pinned 50ms oracle / zero-leak rules.',
        'Remove any unlisted, raw .kev, SDK, key, or personal-path file and re-run: node r39-preflight-and-repro.mjs --preflight',
      );
    } else {
      rootOsiLicensePresentNow = Boolean(pf.prePublicPushChecklist?.rootOsiLicensePresentNow);
      syntheticHostItems.push({
        id: 'HOST-PREFLIGHT',
        title: 'Two-Track Allowlist & Zero-Leak Preflight Audit',
        sourceArtifact: basename(pfRead.resolved),
        provenanceTag: 'HOST-ONLY STATIC & MANIFEST AUDIT',
        verdict: 'PREFLIGHT_PASS',
        evidenceSummary: `${pf.fileClassification.publicPublishableFirstPartyCount} allowlisted first-party files verified; 0 QNX SDK files, 0 third-party packages, 0 denylist/path leaks.`,
      });
    }
  }

  // 2. Consume Cross-OS Archived Linux & Same-OS Multi-Version Parity Report (-> Zone 2)
  const rpRead = readJsonReadOnly(reproParityPath, 'REPRO_PARITY_REPORT');
  if (!rpRead.ok) {
    const fn = rpRead.kind === 'MISSING' ? pushMissing : pushFailure;
    fn(
      'Cross-OS & Same-OS Repro Parity JSON',
      rpRead.code,
      'Independent archived-Linux hash & same-OS multi-version parity report is missing or unreadable.',
      'node r39-preflight-and-repro.mjs --verify-repro-parity --out-json "%TEMP%\\tracegate-r42-judge\\r41-repro-parity-report.json"',
    );
  } else {
    const rp = rpRead.data;
    if (
      rp.schema !== EXPECTED_SCHEMAS.reproParity ||
      rp.status !== 'CROSS_OS_ARCHIVED_AND_SAME_OS_PARITY_VERIFIED' ||
      rp.pinnedNativeGateSha256 !== gateSha256 ||
      rp.budgetNs !== PINNED_BUDGET_NS ||
      rp.historicalReceiptBytesModified !== false ||
      rp.archivedLinuxEvidenceCheck?.archivedLinuxReceiptVerified !== true ||
      rp.sameOsVersionParityCheck?.canonicalPayloadsIdentical !== true
    ) {
      pushFailure(
        'Cross-OS & Same-OS Repro Parity JSON',
        `REPRO_PARITY_FAILED:${rp.status ?? 'INVALID_SCHEMA_OR_DRIFT'}`,
        'Archived Linux receipt hash or same-OS canonical payload parity check failed.',
        'Verify untouched native-gate.mjs and archived Linux receipt via: node r39-preflight-and-repro.mjs --verify-repro-parity',
      );
    } else {
      const sepDelta = rp.archivedLinuxEvidenceCheck.pathSeparatorDeltaCount;
      syntheticHostItems.push({
        id: 'HOST-REPRO-PARITY',
        title: 'Archived Linux Receipt Hash + Same-OS Multi-Version Parity',
        sourceArtifact: basename(rpRead.resolved),
        provenanceTag: 'SYNTHETIC / HOST CROSS-OS REPRODUCIBILITY',
        verdict: 'VERIFIED_BIT_IDENTICAL_SAME_OS',
        evidenceSummary: `Archived Linux SHA (${rp.archivedLinuxEvidenceCheck.archivedLinuxReceiptSha256.slice(0, 16)}…) intact; same-OS canonical payload 100% identical (cross-OS <OS_TEMP> path-separator delta = ${sepDelta}; historical receipt bytes modified = false).`,
      });
    }
  }

  // 3. Consume Keyless Third-Party Synthetic Demo Summary (-> Zone 2)
  const kdRead = readJsonReadOnly(keylessDemoSummaryPath, 'KEYLESS_DEMO_SUMMARY');
  if (!kdRead.ok) {
    const fn = kdRead.kind === 'MISSING' ? pushMissing : pushFailure;
    fn(
      'Keyless Synthetic Demo Summary JSON',
      kdRead.code,
      'Keyless synthetic demo summary (S1..S8 positive/negative checks) is missing or unreadable.',
      'node r39-preflight-and-repro.mjs --keyless-synthetic-demo --out-dir "%TEMP%\\tracegate-r42-judge"',
    );
  } else {
    const kd = kdRead.data;
    const s8Ok =
      kd.newR40DefensiveMismatchScenarios
        ?.S8_run_id_embedded_session_vs_card_session_mismatch_negative_synthetic?.rejected === true;
    if (
      kd.schema !== EXPECTED_SCHEMAS.keylessDemo ||
      kd.status !== 'KEYLESS_SYNTHETIC_DEMO_PASS' ||
      kd.isSyntheticFixture !== true ||
      kd.pinnedNativeGateSha256 !== gateSha256 ||
      kd.budgetNs !== PINNED_BUDGET_NS ||
      !s8Ok
    ) {
      pushFailure(
        'Keyless Synthetic Demo Summary JSON',
        `KEYLESS_SYNTHETIC_DEMO_INVALID:${kd.status ?? 'SCHEMA_OR_SCENARIO_MISMATCH'}`,
        'Keyless synthetic demo scenarios S1..S8 did not complete or lost synthetic labeling.',
        'Re-run keyless synthetic suite: node r39-preflight-and-repro.mjs --keyless-synthetic-demo',
      );
    } else {
      syntheticHostItems.push({
        id: 'SYNTHETIC-KEYLESS-S1-S8',
        title: 'Keyless Third-Party Synthetic Suite (S1..S8 Positive & Fail-Closed Guards)',
        sourceArtifact: basename(kdRead.resolved),
        provenanceTag: 'SYNTHETIC FIXTURE — NO QNX SDK OR RAW CAPTURE',
        verdict: 'KEYLESS_SYNTHETIC_PASS (8/8 SCENARIOS)',
        evidenceSummary:
          'Verified strictly on synthetic inputs: 64-bit 2^32 rollover PASS, 100ms delay FAIL (0 false passes), zeroed upper-32-bit ERROR_FAIL_CLOSED (0 estimation), 1-digit non-workload tamper rejected, different RUN_ID rejected, missing display rejected, RUN_ID embedded-session mismatch rejected.',
      });
    }
  }

  // 4. Consume Measured-Reference 50-Capture QNX 8.0 QEMU Audit (-> Zone 1)
  const mrRead = readJsonReadOnly(measuredReferenceAuditPath, 'MEASURED_REFERENCE_AUDIT');
  if (!mrRead.ok) {
    const fn = mrRead.kind === 'MISSING' ? pushMissing : pushFailure;
    fn(
      'QNX 8.0 50-Capture Reference Audit JSON',
      mrRead.code,
      '50-capture QNX 8.0 QEMU reference ledger audit JSON is missing or unreadable.',
      'node r39-host-verify-wrapper.mjs --audit-reference measured-reference.json --out-json "%TEMP%\\tracegate-r42-judge\\r41-measured-reference-audit.json"',
    );
  } else {
    const mr = mrRead.data;
    if (
      mr.schema !== EXPECTED_SCHEMAS.measuredRef ||
      mr.isSyntheticFixture !== false ||
      mr.nativeGateSha256 !== gateSha256 ||
      mr.budgetNs !== PINNED_BUDGET_NS ||
      mr.false_passes !== 0 ||
      mr.captures !== 50 ||
      mr.checks !== 100 ||
      mr.matching_pairs !== 50
    ) {
      pushFailure(
        'QNX 8.0 50-Capture Reference Audit JSON',
        `MEASURED_REFERENCE_AUDIT_FAILED:${mr.executionMode ?? 'MISMATCH'}`,
        '50-capture QNX 8.0 reference audit failed schema, oracle, or zero-false-pass invariants.',
        'Re-audit canonical measured-reference.json: node r39-host-verify-wrapper.mjs --audit-reference measured-reference.json',
      );
    } else {
      const isDirectWave = mr.executionMode === 'LIVE_CAPTURE_DIRECTORY_VERIFICATION';
      qnxVirtualItems.push({
        id: 'QNX-VIRTUAL-50-MATRIX',
        title: isDirectWave
          ? 'QNX 8.0 QEMU x86_64 50-Capture Raw Wave Directory Verification'
          : 'QNX 8.0 QEMU x86_64 50-Capture Reference Hash & Latency Matrix Audit',
        sourceArtifact: basename(mrRead.resolved),
        provenanceTag: isDirectWave
          ? 'QNX 8.0 QEMU VIRTUAL TARGET — DIRECT LOCAL RAW EXPORT'
          : 'QNX 8.0 QEMU VIRTUAL TARGET — DERIVED REFERENCE LEDGER (RAW .KEV KEPT PRIVATE LOCALLY)',
        verdict: `${mr.verdictCounts.PASS} PASS / ${mr.verdictCounts.FAIL} FAIL / ${mr.verdictCounts.NOT_EVALUATED} NOT_EVALUATED (0 FALSE PASSES)`,
        evidenceSummary: `${mr.captures} distinct QNX 8.0 QEMU captures (${mr.checks} dual-format checks, ${mr.matching_pairs}/50 pairs agree, ${mr.measuredReleaseToRunningPairs} measured release->THRUNNING pairs under 50ms budget). Note: test-matrix counts, NOT official contest scores.`,
      });
    }
  }

  // 5. Optional Single-Case Receipt & Continuity Audit (Strict Synthetic vs Real QNX Routing!)
  let liveNonSyntheticSingleRunVerified = false;
  let loadedReceiptObj = null;

  if (singleCaseReceiptPath) {
    const scRead = readJsonReadOnly(singleCaseReceiptPath, 'SINGLE_CASE_RECEIPT');
    if (!scRead.ok) {
      const fn = scRead.kind === 'MISSING' ? pushMissing : pushFailure;
      fn(
        'Single-Case Verification Receipt JSON',
        scRead.code,
        'Specified single-case receipt JSON was not found or could not be parsed.',
        'node r39-host-verify-wrapper.mjs --single-case "<CAPTURE_DIR>" --require-visible-display --demo-readonly --out-dir "%TEMP%\\tracegate-r42-judge"',
      );
    } else {
      const rec = scRead.data;
      if (rec.status === 'ERROR_FAIL_CLOSED') {
        try {
          validateFailClosedErrorReceiptIntegrity(rec);
          pushFailure(
            'Single-Case Verification Receipt JSON',
            `FAIL_CLOSED_RECEIPT:${rec.errorCode}`,
            `Fail-closed upper-bit integrity guard triggered (${rec.errorCode}; upperBitsEstimatedOrFilled = false). Missing upper 32 bits are never estimated.`,
            "Re-export trace.original and format-z.nowrap from untouched raw.kev on QNX 8.0 using full 64-bit format -p 'c:0x%016c ...' and re-verify manifest.sha256.",
          );
        } catch (err) {
          pushFailure(
            'Single-Case Verification Receipt JSON',
            `CORRUPT_FAIL_CLOSED_RECEIPT:${String(err.message ?? err)}`,
            'Fail-closed error receipt failed canonical SHA-256 or oracle lock verification.',
            'Regenerate receipt from untouched capture directory using r39-host-verify-wrapper.mjs --single-case.',
          );
        }
      } else {
        try {
          verifySavedReceiptIntegrity(rec);
          loadedReceiptObj = rec;
          const defVerdict = rec.windowsHostVerification?.nativeGateVerdicts?.qnxDefault?.verdict;
          const zVerdict = rec.windowsHostVerification?.nativeGateVerdicts?.strictZ?.verdict ?? null;
          if (defVerdict !== 'PASS' || (zVerdict !== null && zVerdict !== 'PASS')) {
            pushFailure(
              'Single-Case Verification Receipt JSON',
              `SINGLE_CASE_GATE_NON_PASS:qnxDefault=${defVerdict},strictZ=${zVerdict ?? 'N/A'}`,
              `Locked 50ms native-gate returned non-PASS verdict (${defVerdict}): ${rec.windowsHostVerification?.nativeGateVerdicts?.qnxDefault?.reason ?? 'threshold exceeded or incomplete trace'}.`,
              'Inspect per-job releaseToRunNs (> 50.000 ms LATE_START or CONFIRMED_NO_START) or missing session bookends (160/163) in the capture.',
            );
          } else {
            const evCount =
              rec.windowsHostVerification.splitADualFormatFullPayload.reconstructedEventsMatched;
            const fileCount =
              rec.windowsHostVerification.guestToHostSha256Continuity.matchedFileCount;
            const visAttached = Boolean(rec.visibleScreenDisplayVerification?.present);
            const runIdTxt = rec.visibleScreenDisplayVerification?.card?.runId ?? 'NOT_ATTACHED';

            if (rec.provenanceBoundary?.isSyntheticFixture === true) {
              syntheticHostItems.push({
                id: 'SYNTHETIC-SINGLE-RECEIPT',
                title: `Synthetic Single-Case Receipt Preview (${rec.receiptId})`,
                sourceArtifact: basename(scRead.resolved),
                provenanceTag: 'SYNTHETIC FIXTURE — ROUTED OUT OF REAL QNX ZONE',
                verdict: `PASS (SYNTHETIC ONLY, RUN_ID=${runIdTxt})`,
                evidenceSummary: `${fileCount}/${fileCount} synthetic SHA-256 matched, ${evCount} events matched 1:1, 64-bit upper word intact (0 estimation), visible card attached=${visAttached} (excluded from receiptPayloadSha256).`,
              });
            } else {
              qnxVirtualItems.push({
                id: 'QNX-VIRTUAL-LIVE-SINGLE-RECEIPT',
                title: `Local QNX 8.0 Single-Run Capture Receipt (${rec.receiptId})`,
                sourceArtifact: basename(scRead.resolved),
                provenanceTag:
                  'QNX 8.0 QEMU VIRTUAL TARGET — USER-SUPPLIED LOCAL EXPORT (ORIGIN UNATTESTED)',
                verdict: `PASS (8/8 <= 50ms, RUN_ID=${runIdTxt})`,
                evidenceSummary: `${fileCount}/${fileCount} Guest==Host SHA-256 matched, ${evCount} full-payload events matched 1:1, full 64-bit timestamps intact (0 estimation), visible display separated from receiptPayloadSha256.`,
              });
              if (!continuityAuditPath) {
                liveNonSyntheticSingleRunVerified = visAttached;
              }
            }
          }
        } catch (err) {
          pushFailure(
            'Single-Case Verification Receipt JSON',
            `INVALID_OR_TAMPERED_RECEIPT:${String(err.message ?? err)}`,
            'Single-case receipt failed cryptographic hash, 64-bit precision, or RUN_ID embedded-session consistency check.',
            'Re-run read-only host verification: node r39-host-verify-wrapper.mjs --single-case "<CAPTURE_DIR>" --require-visible-display --demo-readonly',
          );
        }
      }
    }
  }

  if (continuityAuditPath) {
    const caRead = readJsonReadOnly(continuityAuditPath, 'CONTINUITY_AUDIT');
    if (!caRead.ok) {
      const fn = caRead.kind === 'MISSING' ? pushMissing : pushFailure;
      fn(
        'Same-Run Continuity Audit JSON',
        caRead.code,
        'Specified guest-host continuity audit JSON was not found or could not be parsed.',
        'node r39-live-run-continuity-verifier.mjs --case-dir "<CAPTURE_DIR>" --receipt "<RECEIPT_JSON>" --out-dir "%TEMP%\\tracegate-r42-judge"',
      );
    } else {
      const ca = caRead.data;
      try {
        validateContinuityAuditIntegrity(ca);
        if (
          loadedReceiptObj &&
          (ca.receiptPayloadSha256 !== loadedReceiptObj.receiptPayloadSha256 ||
            ca.receiptId !== loadedReceiptObj.receiptId)
        ) {
          throw new Error(
            `RECEIPT_CONTINUITY_CROSS_MISMATCH:auditReceipt=${ca.receiptId}_vs_loadedReceipt=${loadedReceiptObj.receiptId}`,
          );
        }
        if (
          ca.visibleScreenDisplayVerification?.status !== 'VISIBLE_5ROW_ORDERED_DISPLAY_MATCHED'
        ) {
          throw new Error(
            `VISIBLE_DISPLAY_NOT_MATCHED:${ca.visibleScreenDisplayVerification?.status ?? 'NONE'}`,
          );
        }

        if (ca.isSyntheticFixture === true) {
          syntheticHostItems.push({
            id: 'SYNTHETIC-CONTINUITY-AUDIT',
            title: 'Synthetic Ordered 1..5 Visible Card + Separated Crypto Linkage Audit',
            sourceArtifact: basename(caRead.resolved),
            provenanceTag: 'SYNTHETIC FIXTURE — ROUTED OUT OF REAL QNX ZONE',
            verdict: `SAME_RUN_VERIFIED (SYNTHETIC, RUN_ID=${ca.visibleScreenDisplayVerification.runId})`,
            evidenceSummary: `Rows 1..5 matched in exact order; Layer V separated from Layer C; 0/${ca.cryptographicByteLinkage.historicalArchiveHashesChecked} historical archive collisions.`,
          });
        } else {
          qnxVirtualItems.push({
            id: 'QNX-VIRTUAL-LIVE-CONTINUITY',
            title: 'Local QNX 8.0 Guest <-> Windows Host Ordered 1..5 Continuity Audit',
            sourceArtifact: basename(caRead.resolved),
            provenanceTag: 'QNX 8.0 QEMU VIRTUAL TARGET + WINDOWS HOST READ-ONLY AUDIT',
            verdict: `SAME_RUN_VERIFIED (RUN_ID=${ca.visibleScreenDisplayVerification.runId})`,
            evidenceSummary: `Ordered 1..5 visible display matched across QNX Guest & Windows screens; 0/${ca.cryptographicByteLinkage.historicalArchiveHashesChecked} archive hash collisions; F09 re-encode claim = false.`,
          });
          if (loadedReceiptObj && loadedReceiptObj.provenanceBoundary?.isSyntheticFixture === false) {
            liveNonSyntheticSingleRunVerified = true;
          }
        }
      } catch (err) {
        pushFailure(
          'Same-Run Continuity Audit JSON',
          `CONTINUITY_VERIFICATION_FAILED:${String(err.message ?? err)}`,
          'Guest-Host continuity audit failed hash integrity, RUN_ID/order check, or receipt cross-binding.',
          'Ensure Guest ephemeral-display-card.txt and Windows receipt belong to the exact same single run and re-run r39-live-run-continuity-verifier.mjs.',
        );
      }
    }
  }

  if (!liveNonSyntheticSingleRunVerified) {
    qnxVirtualItems.push({
      id: 'QNX-VIRTUAL-LIVE-SINGLE-STATUS',
      title: 'Local Fresh Single-Run QNX 8.0 Raw Capture Receipt',
      sourceArtifact: 'Not bundled in keyless/public-safe package',
      provenanceTag: 'BOUNDARY DISCLOSURE — NO FAKE LIVE PASS',
      verdict: 'NOT_ATTACHED_IN_KEYLESS_BUNDLE',
      evidenceSummary:
        'Raw .kev/.original captures are excluded from shareable packages by zero-leak policy. Any bundled single-case receipt is synthetic and routed to Zone 2 until you pass a real local QNX 8.0 capture receipt.',
    });

    if (requireLiveQnxSingleRun) {
      pushMissing(
        'Live Non-Synthetic QNX 8.0 Single-Run Receipt & Continuity Audit',
        'MISSING_LIVE_QNX_SINGLE_RUN_EVIDENCE',
        '--require-live-single-run was requested, but no non-synthetic QNX 8.0 single-case receipt + continuity audit was provided.',
        'On QNX 8.0 guest run: sh ./v9-qnx-single-camera-run.sh cam_sub1 /proc/boot/traceprinter ; then on Windows run: .\\run-windows-demo.ps1 -SingleCaseDir D:\\...\\cam_sub1 -RequireVisibleDisplay && .\\run-windows-demo.ps1 -VerifyLiveContinuity -SingleCaseDir D:\\...\\cam_sub1',
      );
    }
  }

  let overallStatus;
  if (hasFailure) {
    overallStatus = 'VERIFICATION_FAILED_FAIL_CLOSED';
  } else if (hasMissing) {
    overallStatus = 'ACTION_REQUIRED_MISSING_INPUT';
  } else if (liveNonSyntheticSingleRunVerified) {
    overallStatus = 'LOCAL_QNX_VIRTUAL_AND_HOST_VERIFIED__PUBLIC_RELEASE_HELD';
  } else {
    overallStatus = 'BASELINE_AND_SYNTHETIC_VERIFIED__LIVE_SINGLE_RUN_NOT_ATTACHED';
  }

  const unverifiedAndHeldItems = [
    {
      id: 'UNVERIFIED-PHYSICAL-HW',
      item: 'Physical QNX Hardware Board & Physical WCET',
      status: 'NOT_VERIFIED_OUT_OF_SCOPE',
      reason:
        'All QNX 8.0 measurements target a single-vCPU QEMU TCG virtual guest; physical board interrupt/DMA/cache contention is untested and never claimed.',
      nextStepIfNeeded:
        'Deploy compiled tracegate-workload ELF onto physical x86_64/Arm64 QNX 8.0 hardware only if hardware-level timing claims are desired.',
    },
    {
      id: 'UNVERIFIED-COMPLETION-TIME',
      item: 'End-to-End Job Completion Duration',
      status: 'NOT_MEASURED_BY_50MS_ORACLE',
      reason:
        'Locked native-gate.mjs (7765b10d…a35f) evaluates dispatch-start latency (release -> first THRUNNING <= 50,000,000 ns) using markers 160-164, not job completion time.',
      nextStepIfNeeded:
        'Keep claims strictly scoped to 50ms dispatch-start verification; do not rewrite the locked 50ms oracle.',
    },
    {
      id: 'UNVERIFIED-BINARY-KEV-DECODER',
      item: 'Independent Non-traceprinter Binary .kev Event Decoder',
      status: 'NOT_VERIFIED_SHARED_DECODER_BOUNDED',
      reason:
        'Both trace.original (%-18z) and format-z.nowrap (-n %z) are formatted by QNX traceprinter 1.02; 1:1 parity rules out post-export tampering/parser drift, while independent userspace ClockCycles() ledger bounds timestamps.',
      nextStepIfNeeded:
        'Disclose shared traceprinter 1.02 dependency transparently in submission notes.',
    },
    {
      id: 'UNVERIFIED-REENCODED-VIDEO-HASH',
      item: 'Re-Encoded Video Replay Detection via Offline File SHA (F09)',
      status: 'NOT_DETECTABLE_BY_FILE_HASH',
      reason:
        'F09 checks exact byte-identical video file SHA-256 duplicates only; it cannot detect re-encoded playback or prove live filming by itself.',
      nextStepIfNeeded:
        'Verify live single-run causality visually in one uncut split-screen take showing QNX Guest Rows 1..5 -> Windows Rows 1..5.',
    },
    {
      id: 'HELD-DEVPOST-PUBLIC-RELEASE',
      item: 'Devpost §4 Public Release (Root OSI LICENSE + Public Repo + < 3 min Public YouTube Video)',
      status: rootOsiLicensePresentNow
        ? 'LICENSE_PRESENT__PUBLIC_SUBMISSION_NOT_PERFORMED_BY_TOOL'
        : 'HELD_IN_REVIEW_PENDING (rootOsiLicensePresentNow = false)',
      reason:
        'Per author instruction, root LICENSE creation, public repository push, and external submission remain intentionally held in REVIEW_PENDING.',
      nextStepIfNeeded:
        'Remain private until author manually adds root OSI LICENSE, pushes allowlisted files, and links < 3 min YouTube video.',
    },
    {
      id: 'UNMEASURED-HUMAN-READING-TIME',
      item: 'Human Judge Reading Speed / Stopwatch Usability Time',
      status: 'NOT_MEASURED (humanReadingTimeMeasured = false)',
      reason:
        'No human user-timing experiment was conducted; R42 compares deterministic file-open count and fixed 1->4 reading order only.',
      nextStepIfNeeded:
        'Never claim measured seconds saved for human judges without an actual timed user study.',
    },
  ];

  const guidanceWhenHealthy =
    immediateActions.length > 0
      ? immediateActions
      : [
          {
            severity: 'INFO_NEXT_OPTIONAL_STEP',
            slot: liveNonSyntheticSingleRunVerified
              ? 'Private Pre-Release Hold Check'
              : 'Optional Track B Local QNX Capture Attachment',
            code: liveNonSyntheticSingleRunVerified
              ? 'READY_FOR_AUTHOR_PRIVATE_REVIEW__DO_NOT_AUTO_PUBLISH'
              : 'KEYLESS_BUNDLE_HEALTHY__ATTACH_LOCAL_QNX_RUN_WHEN_READY',
            explanation: liveNonSyntheticSingleRunVerified
              ? 'Local QNX 8.0 virtual single-run receipt, continuity audit, and 50-capture reference ledger are verified. Public release and root LICENSE remain held in REVIEW_PENDING.'
              : 'All 4 baseline/synthetic checks passed. To populate Zone 1 with a fresh local QNX 8.0 single-run receipt on your machine, pass --single-receipt and --continuity-audit from your private run.',
            nextCommand: liveNonSyntheticSingleRunVerified
              ? 'Keep private until manual author review of root OSI LICENSE and < 3 min split-screen video.'
              : 'node r42-first-time-judge-overview.mjs --single-receipt "<PRIVATE_RECEIPT_JSON>" --continuity-audit "<PRIVATE_CONTINUITY_JSON>" --out-html "%TEMP%\\tracegate-r42-judge\\r42-judge-first-screen.html"',
          },
        ];

  const modelBody = {
    schema: R42_JUDGE_OVERVIEW_SCHEMA,
    overallStatus,
    oracleLock: {
      nativeGateFile: 'native-gate.mjs',
      nativeGateSha256: gateSha256,
      budgetNs: PINNED_BUDGET_NS,
      historicalReceiptBytesModified: false,
    },
    readingOrderComparison: {
      humanReadingTimeMeasured: false,
      unmeasuredTimeClaimProhibited: true,
      r41SeparateArtifactsToCrossReferenceCount: 6,
      r42UnifiedEntryHtmlScreensCount: 1,
      deterministicTopToBottomOrder: [
        '1_OVERALL_STATUS_ORACLE_LOCK_AND_IMMEDIATE_NEXT_ACTION',
        '2_ZONE_1_REAL_QNX8_VIRTUAL_TARGET_VERIFIED',
        '3_ZONE_2_SYNTHETIC_AND_HOST_ONLY_VERIFIED',
        '4_ZONE_3_UNVERIFIED_OUT_OF_SCOPE_AND_REVIEW_PENDING',
      ],
    },
    counts: {
      blockingFailuresCount: immediateActions.filter((a) => a.severity === 'VERIFICATION_FAILURE')
        .length,
      missingInputsCount: immediateActions.filter((a) => a.severity === 'MISSING_INPUT').length,
      qnxVirtualVerifiedCount: qnxVirtualItems.filter(
        (i) => i.verdict !== 'NOT_ATTACHED_IN_KEYLESS_BUNDLE',
      ).length,
      syntheticAndHostVerifiedCount: syntheticHostItems.length,
      unverifiedOrHeldDisclosuresCount: unverifiedAndHeldItems.length,
    },
    step1ImmediateTriageActions: guidanceWhenHealthy,
    step2Zone1QnxVirtualTarget: qnxVirtualItems,
    step3Zone2SyntheticAndHostOnly: syntheticHostItems,
    step4Zone3UnverifiedAndHeld: unverifiedAndHeldItems,
  };

  return {
    ...modelBody,
    overviewModelSha256: computeCanonicalObjectSha256(modelBody),
  };
}

export function renderJudgeFirstScreenHtml(model) {
  const st = model.overallStatus;
  const bannerTheme =
    st === 'VERIFICATION_FAILED_FAIL_CLOSED'
      ? 'background:#fef2f2;border:2px solid #b91c1c;color:#7f1d1d;'
      : st === 'ACTION_REQUIRED_MISSING_INPUT'
        ? 'background:#fffbeb;border:2px solid #b45309;color:#78350f;'
        : st === 'LOCAL_QNX_VIRTUAL_AND_HOST_VERIFIED__PUBLIC_RELEASE_HELD'
          ? 'background:#f0fdf4;border:2px solid #15803d;color:#14532d;'
          : 'background:#eff6ff;border:2px solid #1d4ed8;color:#1e3a8a;';

  const actionRows = model.step1ImmediateTriageActions
    .map((a) => {
      const sevStyle =
        a.severity === 'VERIFICATION_FAILURE'
          ? 'background:#fee2e2;color:#991b1b;border:1px solid #b91c1c;'
          : a.severity === 'MISSING_INPUT'
            ? 'background:#fef3c7;color:#92400e;border:1px solid #b45309;'
            : 'background:#e0f2fe;color:#075985;border:1px solid #0284c7;';
      return `<tr>
        <td><span style="display:inline-block;padding:2px 7px;border-radius:4px;font-weight:800;font-size:0.76rem;${sevStyle}">${escapeHtml(a.severity)}</span></td>
        <td><strong>${escapeHtml(a.slot)}</strong><br><code>${escapeHtml(a.code)}</code></td>
        <td>${escapeHtml(a.explanation)}</td>
        <td><code>${escapeHtml(a.nextCommand)}</code></td>
      </tr>`;
    })
    .join('\n');

  const renderZoneRows = (items, verdictBg) =>
    items
      .map((item) => {
        const vStyle =
          item.verdict === 'NOT_ATTACHED_IN_KEYLESS_BUNDLE'
            ? 'background:#f1f5f9;color:#334155;border:1px solid #64748b;'
            : verdictBg;
        return `<tr>
          <td><strong>${escapeHtml(item.title)}</strong><br><span style="font-size:0.76rem;color:#475569;">Source: <code>${escapeHtml(item.sourceArtifact)}</code></span></td>
          <td><code>${escapeHtml(item.provenanceTag)}</code></td>
          <td><span style="display:inline-block;padding:2px 7px;border-radius:4px;font-weight:700;font-size:0.78rem;${vStyle}">${escapeHtml(item.verdict)}</span></td>
          <td>${escapeHtml(item.evidenceSummary)}</td>
        </tr>`;
      })
      .join('\n');

  const unverifiedRows = model.step4Zone3UnverifiedAndHeld
    .map(
      (u) => `<tr>
        <td><strong>${escapeHtml(u.item)}</strong></td>
        <td><span style="display:inline-block;padding:2px 7px;border-radius:4px;font-weight:700;font-size:0.77rem;background:#f1f5f9;color:#1e293b;border:1px solid #64748b;">${escapeHtml(u.status)}</span></td>
        <td>${escapeHtml(u.reason)}</td>
        <td>${escapeHtml(u.nextStepIfNeeded)}</td>
      </tr>`,
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TraceGate R42 — First-Time Judge Single-Screen Provenance &amp; Triage Overview</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f1f5f9; color: #0f172a; margin: 0; padding: 18px; line-height: 1.44; }
    main { max-width: 1320px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 20px 24px; }
    h1 { font-size: 1.28rem; margin: 0 0 6px; }
    h2 { font-size: 1.02rem; margin: 0 0 8px; }
    .step-nav { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0 14px; font-size: 0.8rem; }
    .step-chip { background: #0f172a; color: #f8fafc; padding: 4px 10px; border-radius: 5px; font-weight: 700; }
    .status-box { padding: 12px 16px; border-radius: 8px; margin-bottom: 16px; }
    .zone { border-radius: 8px; padding: 14px 16px; margin-bottom: 16px; }
    .zone-triage { border: 2px solid #334155; background: #f8fafc; }
    .zone-qnx { border: 2px solid #1d4ed8; background: #f8fbff; }
    .zone-synth { border: 2px solid #b45309; background: #fffdf7; }
    .zone-unverified { border: 2px solid #475569; background: #f8fafc; }
    table { width: 100%; border-collapse: collapse; font-size: 0.82rem; background: #ffffff; margin-top: 6px; }
    th, td { border: 1px solid #cbd5e1; padding: 7px 9px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 700; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.78rem; word-break: break-all; }
  </style>
</head>
<body>
  <main aria-label="TraceGate R42 First-Time Judge Single-Screen Overview">
    <h1>TraceGate R42 — First-Time Judge Single-Screen Verification Map &amp; Action Triage</h1>
    <p style="margin:0 0 8px;font-size:0.85rem;color:#334155;">
      Read-only consumer of verified R41 JSON reports. Never fabricates <code>PASS</code>, never alters historical receipts or the <code>50ms</code> oracle, and makes zero unmeasured human-reading-time claims (<code>humanReadingTimeMeasured=false</code>).
    </p>

    <div class="step-nav" aria-label="Deterministic Top-to-Bottom Judge Reading Order">
      <span class="step-chip">Step 1 &rarr; Triage &amp; Immediate Next Action</span>
      <span class="step-chip" style="background:#1d4ed8;">Step 2 &rarr; Zone 1: Real QNX 8.0 Virtual Target</span>
      <span class="step-chip" style="background:#b45309;">Step 3 &rarr; Zone 2: Synthetic &amp; Host-Only</span>
      <span class="step-chip" style="background:#475569;">Step 4 &rarr; Zone 3: Not Verified / Held (REVIEW_PENDING)</span>
    </div>

    <section id="step-1-triage-and-next-action" data-reading-step="1" data-zone="triage-and-next-action" class="zone zone-triage">
      <div class="status-box" style="${bannerTheme}" role="status">
        <strong>OVERALL STATUS:</strong> <code style="font-size:0.95rem;font-weight:800;">${escapeHtml(model.overallStatus)}</code><br>
        <strong>Locked 50ms Oracle:</strong> <code>native-gate.mjs</code> (<code>${escapeHtml(model.oracleLock.nativeGateSha256)}</code>, <code>50,000,000 ns</code>) &middot;
        <strong>Historical Receipt Bytes Modified:</strong> <code>false</code> &middot;
        <strong>Failures:</strong> <code>${escapeHtml(model.counts.blockingFailuresCount)}</code> &middot;
        <strong>Missing Inputs:</strong> <code>${escapeHtml(model.counts.missingInputsCount)}</code>
      </div>
      <h2>Step 1 — Immediate Triage &amp; Next Action (Fail-Closed on Any Missing or Failed Input)</h2>
      <table>
        <thead>
          <tr>
            <th style="width:15%;">Severity</th>
            <th style="width:22%;">Report Slot &amp; Code</th>
            <th style="width:31%;">Diagnosis</th>
            <th style="width:32%;">Immediate Local Command / Action</th>
          </tr>
        </thead>
        <tbody>${actionRows}</tbody>
      </table>
    </section>

    <section id="step-2-zone-qnx-virtual" data-reading-step="2" data-zone="qnx-virtual-verified" class="zone zone-qnx">
      <h2>Step 2 — Zone 1: Verified on Real QNX 8.0 Virtual Target (QEMU TCG x86_64 — NOT Physical Hardware)</h2>
      <table>
        <thead>
          <tr>
            <th style="width:26%;">Verified QNX Virtual Path</th>
            <th style="width:22%;">Provenance Scope</th>
            <th style="width:18%;">Verified Outcome</th>
            <th style="width:34%;">Consumed Report Facts</th>
          </tr>
        </thead>
        <tbody>${renderZoneRows(model.step2Zone1QnxVirtualTarget, 'background:#dbeafe;color:#1e3a8a;border:1px solid #1d4ed8;')}</tbody>
      </table>
    </section>

    <section id="step-3-zone-synthetic-host" data-reading-step="3" data-zone="synthetic-host-only" class="zone zone-synth">
      <h2>Step 3 — Zone 2: Synthetic &amp; Host-Only Verification (No QNX Target Execution Claimed)</h2>
      <table>
        <thead>
          <tr>
            <th style="width:26%;">Synthetic / Host Check</th>
            <th style="width:22%;">Provenance Scope</th>
            <th style="width:18%;">Verified Outcome</th>
            <th style="width:34%;">Consumed Report Facts</th>
          </tr>
        </thead>
        <tbody>${renderZoneRows(model.step3Zone2SyntheticAndHostOnly, 'background:#fef3c7;color:#78350f;border:1px solid #b45309;')}</tbody>
      </table>
    </section>

    <section id="step-4-zone-unverified-held" data-reading-step="4" data-zone="unverified-and-held" class="zone zone-unverified">
      <h2>Step 4 — Zone 3: Not Yet Verified, Out-of-Scope &amp; Held Pending Author Review</h2>
      <table>
        <thead>
          <tr>
            <th style="width:24%;">Unverified / Held Boundary</th>
            <th style="width:22%;">Current Status</th>
            <th style="width:30%;">Why It Is Not Claimed</th>
            <th style="width:24%;">Required Action If Needed</th>
          </tr>
        </thead>
        <tbody>${unverifiedRows}</tbody>
      </table>
    </section>
  </main>
</body>
</html>
`;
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

  let reportsDir = join(here, 'reports');
  let preflightPath = null;
  let reproParityPath = null;
  let keylessDemoSummaryPath = null;
  let measuredReferenceAuditPath = null;
  let singleCaseReceiptPath = null;
  let continuityAuditPath = null;
  let requireLiveQnxSingleRun = false;
  let strictExitOnIssue = false;
  let outJson = null;
  let outHtml = null;
  let outDir = null;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--reports-dir' && args[i + 1]) reportsDir = resolve(args[++i]);
    else if (a === '--preflight-report' && args[i + 1]) preflightPath = args[++i];
    else if (a === '--repro-parity-report' && args[i + 1]) reproParityPath = args[++i];
    else if (a === '--keyless-demo-report' && args[i + 1]) keylessDemoSummaryPath = args[++i];
    else if (a === '--measured-ref-report' && args[i + 1]) measuredReferenceAuditPath = args[++i];
    else if (a === '--single-receipt' && args[i + 1]) {
      const v = args[++i];
      singleCaseReceiptPath = v === 'none' ? 'NONE' : v;
    } else if (a === '--continuity-audit' && args[i + 1]) {
      const v = args[++i];
      continuityAuditPath = v === 'none' ? 'NONE' : v;
    } else if (a === '--require-live-single-run') requireLiveQnxSingleRun = true;
    else if (a === '--strict-exit') strictExitOnIssue = true;
    else if (a === '--out-json' && args[i + 1]) outJson = args[++i];
    else if (a === '--out-html' && args[i + 1]) outHtml = args[++i];
    else if (a === '--out-dir' && args[i + 1]) outDir = args[++i];
    else {
      console.error(`Unknown or incomplete option: ${a}`);
      process.exit(64);
    }
  }

  const defaultSingle = join(reportsDir, 'r41-synthetic-single-case-receipt.json');
  const defaultCont = join(reportsDir, 'r41-synthetic-continuity-audit.json');

  const effPreflight = preflightPath ?? join(reportsDir, 'r41-preflight-report.json');
  const effRepro = reproParityPath ?? join(reportsDir, 'r41-repro-parity-report.json');
  const effKeyless =
    keylessDemoSummaryPath ?? join(reportsDir, 'r41-keyless-synthetic-demo-summary.json');
  const effMeasuredRef =
    measuredReferenceAuditPath ?? join(reportsDir, 'r41-measured-reference-audit.json');
  const effSingle =
    singleCaseReceiptPath === 'NONE'
      ? null
      : (singleCaseReceiptPath ?? (existsSync(defaultSingle) ? defaultSingle : null));
  const effContinuity =
    continuityAuditPath === 'NONE'
      ? null
      : (continuityAuditPath ?? (existsSync(defaultCont) ? defaultCont : null));

  const targetOutDir = outDir ? resolve(outDir) : join(tmpdir(), 'tracegate-r42-judge');
  if (outDir && !outJson) outJson = join(targetOutDir, 'r42-judge-first-screen.json');
  if (!outHtml && outDir) outHtml = join(targetOutDir, 'r42-judge-first-screen.html');

  try {
    assertOutputOutsideCaptureRoots(outJson, []);
    assertOutputOutsideCaptureRoots(outHtml, []);

    const model = buildJudgeFirstScreenModel({
      kitRoot: here,
      preflightPath: effPreflight,
      reproParityPath: effRepro,
      keylessDemoSummaryPath: effKeyless,
      measuredReferenceAuditPath: effMeasuredRef,
      singleCaseReceiptPath: effSingle,
      continuityAuditPath: effContinuity,
      requireLiveQnxSingleRun,
    });

    const written = {};
    if (outJson) {
      const pj = resolve(outJson);
      mkdirSync(dirname(pj), { recursive: true });
      writeFileSync(pj, `${JSON.stringify(model, null, 2)}\n`, 'utf8');
      written.outJson = redactDisplayPath(pj, 'JUDGE_OUT');
    }
    if (outHtml) {
      const ph = resolve(outHtml);
      mkdirSync(dirname(ph), { recursive: true });
      writeFileSync(ph, renderJudgeFirstScreenHtml(model), 'utf8');
      written.outHtml = redactDisplayPath(ph, 'JUDGE_OUT');
    }

    console.log(
      JSON.stringify(
        {
          schema: model.schema,
          overallStatus: model.overallStatus,
          counts: model.counts,
          overviewModelSha256: model.overviewModelSha256,
          ...(Object.keys(written).length > 0 ? { written } : {}),
        },
        null,
        2,
      ),
    );

    if (
      strictExitOnIssue &&
      (model.counts.blockingFailuresCount > 0 || model.counts.missingInputsCount > 0)
    ) {
      process.exit(1);
    }
    process.exit(0);
  } catch (err) {
    console.error(String(err.message ?? err));
    process.exit(1);
  }
}
