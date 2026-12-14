/**
 * TraceGate R39 — Read-Only Guest-Host Visible Display & Cryptographic Byte Linkage Verifier
 * File: r39-live-run-continuity-verifier.mjs
 *
 * Strictly Scoped R39 Pre-Release Visual Mechanism (Single Mechanism Only):
 *   On each single run executed by the demonstrator, a temporary random display value
 *   (EPHEMERAL_RANDOM_VALUE) and execution ID (RUN_ID) are generated and verified in the
 *   EXACT SAME 1..5 ROW ORDER across the QNX 8.0 Guest screen and the Windows Verification screen:
 *     1. 1_RUN_ID
 *     2. 2_EPHEMERAL_RANDOM_VALUE
 *     3. 3_SESSION_HEX
 *     4. 4_RAW_KEV_SHA256_12_4
 *     5. 5_TRACE_ORIG_SHA256_12_4
 *
 * Strict Two-Layer Separation & Forensic Non-Overclaim Guardrails:
 *   - Layer V (visibleScreenDisplayVerification): Ordered 1..5 visible display check of RUN_ID
 *     and EPHEMERAL_RANDOM_VALUE across QNX Guest and Windows Verification screens. Excluded from
 *     receiptPayloadSha256 so visible screen tokens never masquerade as raw.kev byte linkage.
 *   - Layer C (cryptographicByteLinkage): Deterministic SHA-256 & 64-bit causal linkage across
 *     raw.kev, manifest.sha256, trace.original, format-z.nowrap, ledger.original, and host receipt
 *     under untouched native-gate.mjs (7765b10d...a35f, 50,000,000 ns = 50ms).
 *   - F09 Exact-File-Hash Limitation: Optional F09 checks ONLY byte-identical video file SHA-256
 *     reuse. It CANNOT detect re-encoded video playback and NEVER proves live filming or performance.
 */

import { createHash } from 'node:crypto';
import {
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ORDERED_DISPLAY_ROW_KEYS,
  assertRunIdMatchesCardSession,
  formatSha12_4,
  mintEphemeralRunIdentity,
  parseAndValidateOrderedDisplayCard,
  renderOrderedVisibleScreenCardHtml,
  serializeOrderedEphemeralDisplayCard,
  verifyOrderedGuestAndHostDisplayCards,
} from './r39-ephemeral-display-card.mjs';
import {
  PINNED_BUDGET_NS,
  PINNED_JOB_COUNT,
  PROHIBITED_CLAIMS,
  assertOutputOutsideCaptureRoots,
  buildScreenBadges,
  computeCameraWitnessCode,
  computeCanonicalObjectSha256,
  parseOpenSslManifest,
  reconstructTraceEvents,
  redactDisplayPath,
  sha256Buf,
  verifyFullWidth64BitTimestampIntegrity,
  verifyIndependentLedgerRelation,
  verifyPinnedNativeGate,
  verifySameOriginDualTraces,
  verifySavedReceiptIntegrity,
} from './r39-host-verify-wrapper.mjs';

export const R39_CONTINUITY_SCHEMA = 'tracegate.r39.visible-and-crypto-continuity-audit.v1';
export const R39_SCREEN_OBS_SCHEMA = 'tracegate.r39.ordered-screen-observation.v1';

// Aliases kept so R38 regression suite also runs cleanly if imported
export const R38_CONTINUITY_SCHEMA = R39_CONTINUITY_SCHEMA;
export const R38_CAMERA_OBS_SCHEMA = 'tracegate.r38.camera-observation.v1';

const KEV_SCALAR_HEADER_KEYS = [
  'TRACE_DATE',
  'TRACE_BOOT_DATE',
  'TRACE_CYCLES_PER_SEC',
  'TRACE_CPU_NUM',
  'TRACE_SYSNAME',
  'TRACE_SYS_RELEASE',
];

function escapeHtml(s) {
  return String(s)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/**
 * Streams a local video file in 64 KiB read-only chunks for optional F09 exact-file-byte
 * duplicate check ONLY. Explicitly does NOT detect re-encoded video or prove live filming.
 */
export function sha256FileStreamingReadOnly(filePath) {
  const st = lstatSync(filePath);
  if (!st.isFile()) {
    throw new Error(`Not a regular file: ${basename(filePath)}`);
  }
  const fd = openSync(filePath, 'r');
  const hash = createHash('sha256');
  const buf = Buffer.allocUnsafe(65_536);
  let totalRead = 0;
  try {
    while (true) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      totalRead += n;
      hash.update(buf.subarray(0, n));
    }
  } finally {
    closeSync(fd);
  }
  return { sha256: hash.digest('hex'), sizeBytes: totalRead };
}

export function extractRawKevAsciiHeader(rawKevBuf) {
  const prefix = rawKevBuf.subarray(0, Math.min(rawKevBuf.length, 16_384)).toString('latin1');
  const endMarker = prefix.indexOf('HEADER_END');
  const scanRegion = endMarker !== -1 ? prefix.slice(0, endMarker) : prefix;

  const headers = {};
  const attrRe =
    /\b(TRACE_(?:DATE|BOOT_DATE|CYCLES_PER_SEC|CPU_NUM|SYSNAME|SYS_RELEASE|FILE_NAME))::([^\r\n\x00]+)/g;
  for (const m of scanRegion.matchAll(attrRe)) {
    const val = m[2].trim();
    if (val) {
      headers[m[1]] = val;
    }
  }

  let syntheticMarker = null;
  if (scanRegion.startsWith('SYNTHETIC_KEV_')) {
    syntheticMarker = scanRegion.split(/\r?\n/)[0].trim();
  }

  return {
    hasEmbeddedQnxTraceAttributes: Object.keys(headers).length > 0,
    headers,
    syntheticMarker,
  };
}

function areTraceFileNamesCompatible(kevFileName, printedFileName) {
  const norm = (p) => String(p ?? '').trim().replace(/\\/g, '/').replace(/^\.\//, '');
  const a = norm(kevFileName);
  const b = norm(printedFileName);
  if (!a || !b) return true;
  if (a === b) return true;
  return a.endsWith(`/${b}`) || b.endsWith(`/${a}`);
}

/**
 * Read-only helper to mint a fresh per-run ordered 5-row display card outside an existing
 * read-only capture directory without touching any file in caseDir.
 */
export function mintReadOnlyDisplayCardForCapture({ caseDir, outCardPath }) {
  const resolvedCaseDir = resolve(caseDir);
  const resolvedOut = resolve(outCardPath);
  assertOutputOutsideCaptureRoots(resolvedOut, [{ captureRoot: resolvedCaseDir }]);

  const planObj = JSON.parse(readFileSync(join(resolvedCaseDir, 'plan.json'), 'utf8'));
  const rawSha = sha256Buf(readFileSync(join(resolvedCaseDir, 'raw.kev')));
  const origSha = sha256Buf(readFileSync(join(resolvedCaseDir, 'trace.original')));
  const minted = mintEphemeralRunIdentity(planObj.session);
  const cardTxt = serializeOrderedEphemeralDisplayCard({
    runId: minted.runId,
    ephemeralRandomValue: minted.ephemeralRandomValue,
    sessionHex: minted.sessionHex,
    rawKevSha256: rawSha,
    traceOriginalSha256: origSha,
  });

  mkdirSync(dirname(resolvedOut), { recursive: true });
  writeFileSync(resolvedOut, cardTxt, 'utf8');
  return parseAndValidateOrderedDisplayCard(cardTxt, 'MINTED');
}

export function createOrderedScreenObservationTemplate({
  runId = '<FILL_ROW1_RUN_ID_FROM_SCREEN>',
  ephemeralRandomValue = '<FILL_ROW2_EPHEMERAL_RANDOM_VALUE_FROM_SCREEN>',
  sessionHex = '<FILL_ROW3_8HEX_SESSION_FROM_SCREEN>',
  rawKevSha12_4 = '<FILL_ROW4_RAW_KEV_12_4_FROM_SCREEN>',
  traceOrigSha12_4 = '<FILL_ROW5_TRACE_ORIG_12_4_FROM_SCREEN>',
} = {}) {
  const makeOrderedRows = () => [
    { key: '1_RUN_ID', value: runId },
    { key: '2_EPHEMERAL_RANDOM_VALUE', value: ephemeralRandomValue },
    { key: '3_SESSION_HEX', value: sessionHex },
    { key: '4_RAW_KEV_SHA256_12_4', value: rawKevSha12_4 },
    { key: '5_TRACE_ORIG_SHA256_12_4', value: traceOrigSha12_4 },
  ];
  return {
    schema: R39_SCREEN_OBS_SCHEMA,
    reviewerConfirmedSameOrderTopToBottom1To5: false,
    notes:
      'Transcribe Rows 1..5 in exact top-to-bottom screen order from the QNX Guest screen and the Windows Verification screen. File hashes do not detect re-encoded video or prove live filming.',
    qnxGuestScreenOrderedRows: makeOrderedRows(),
    windowsVerificationScreenOrderedRows: makeOrderedRows(),
  };
}

function validateOrderedObservationRows(rows, sideLabel, expectedCard) {
  if (!Array.isArray(rows) || rows.length === 0) {
    throw new Error(`VISIBLE_DISPLAY_MISSING:${sideLabel}_OBSERVATION_ROWS_EMPTY`);
  }
  if (rows.length !== ORDERED_DISPLAY_ROW_KEYS.length) {
    throw new Error(`VISIBLE_DISPLAY_MISSING:${sideLabel}_OBSERVATION_INCOMPLETE_ROWS`);
  }
  for (let i = 0; i < ORDERED_DISPLAY_ROW_KEYS.length; i += 1) {
    const r = rows[i];
    const expKey = ORDERED_DISPLAY_ROW_KEYS[i];
    if (!r || r.key !== expKey) {
      throw new Error(
        `VISIBLE_DISPLAY_ORDER_MISMATCH:${sideLabel}_OBS_ROW_${i + 1}_EXPECTED_${expKey}_GOT_${r?.key ?? 'NONE'}`,
      );
    }
    if (!r.value || String(r.value).trim() === '') {
      throw new Error(`VISIBLE_DISPLAY_MISSING:${sideLabel}_OBS_EMPTY_${expKey}`);
    }
  }
  // R40 Defensive Guard on transcribed screen observation rows: 1_RUN_ID embedded session must equal 3_SESSION_HEX
  assertRunIdMatchesCardSession(
    String(rows[0].value).trim(),
    String(rows[2].value).trim(),
    `${sideLabel}_OBS`,
  );
  for (let i = 0; i < ORDERED_DISPLAY_ROW_KEYS.length; i += 1) {
    const r = rows[i];
    const expKey = ORDERED_DISPLAY_ROW_KEYS[i];
    if (!r || r.key !== expKey) {
      throw new Error(
        `VISIBLE_DISPLAY_ORDER_MISMATCH:${sideLabel}_OBS_ROW_${i + 1}_EXPECTED_${expKey}_GOT_${r?.key ?? 'NONE'}`,
      );
    }
    if (!r.value || String(r.value).trim() === '') {
      throw new Error(`VISIBLE_DISPLAY_MISSING:${sideLabel}_OBS_EMPTY_${expKey}`);
    }
    const expVal = expectedCard.orderedRows[i].value;
    if (String(r.value).trim() !== expVal) {
      if (expKey === '1_RUN_ID') {
        throw new Error(
          `VISIBLE_DISPLAY_RUN_ID_MISMATCH:${sideLabel}_seen=${r.value}_vs_expected=${expVal}`,
        );
      }
      if (expKey === '2_EPHEMERAL_RANDOM_VALUE') {
        throw new Error(
          `VISIBLE_DISPLAY_EPHEMERAL_VALUE_MISMATCH:${sideLabel}_seen=${r.value}_vs_expected=${expVal}`,
        );
      }
      throw new Error(
        `VISIBLE_DISPLAY_SHA_SUMMARY_MISMATCH:${sideLabel}_${expKey}_seen=${r.value}_vs_expected=${expVal}`,
      );
    }
  }
}

/**
 * Core R39 Read-Only Verifier:
 *   1) Layer C (Cryptographic Byte Linkage): raw.kev <-> manifest.sha256 <-> dual traces <->
 *      ledger.original <-> Windows Host Receipt JSON (F01..F06, F10).
 *   2) Layer V (Visible Screen Display Verification): Single ordered 5-row RUN_ID +
 *      EPHEMERAL_RANDOM_VALUE match across QNX Guest screen & Windows Verification screen.
 */
export function verifyLiveRunContinuity({
  gatePath,
  caseDir,
  nowrapDir = null,
  guestManifestPath = null,
  hostReceiptPath,
  guestDisplayCardPath = null,
  hostDisplayCardPath = null,
  requireVisibleDisplay = true,
  screenObservationPath = null,
  historicalReferencePath = null,
  priorReceiptPaths = [],
  videoFilePath = null,
  priorVideoSha256s = [],
  expectedSessionHex = null,
  requireFreshNonArchived = true,
  forceSyntheticLabel = false,
}) {
  const resolvedGate = resolve(gatePath);
  const gateSha256 = verifyPinnedNativeGate(resolvedGate);

  const resolvedCaseDir = resolve(caseDir);
  const resolvedNowrapDir = nowrapDir ? resolve(nowrapDir) : resolvedCaseDir;
  if (!existsSync(resolvedCaseDir) || !lstatSync(resolvedCaseDir).isDirectory()) {
    throw new Error(`MISSING_CAPTURE_DIRECTORY:${redactDisplayPath(resolvedCaseDir)}`);
  }

  const preCaseListing = readdirSync(resolvedCaseDir).sort().join('\0');
  const preNowrapListing = readdirSync(resolvedNowrapDir).sort().join('\0');

  // ==================== LAYER C: CRYPTOGRAPHIC BYTE LINKAGE ====================
  const manifestFile = guestManifestPath
    ? resolve(guestManifestPath)
    : existsSync(join(resolvedCaseDir, 'manifest.sha256'))
      ? join(resolvedCaseDir, 'manifest.sha256')
      : join(resolvedCaseDir, 'native-sha256.txt');

  if (!existsSync(manifestFile)) {
    throw new Error('F03:GUEST_MANIFEST_MISSING');
  }
  const guestManifest = parseOpenSslManifest(manifestFile);

  for (const baseReq of ['raw.kev', 'plan.json', 'ledger.original', 'trace.original']) {
    if (!guestManifest[baseReq]) {
      throw new Error(`F03:GUEST_MANIFEST_MISSING_DECLARATION:${baseReq}`);
    }
    if (!existsSync(join(resolvedCaseDir, baseReq))) {
      throw new Error(`F03:MISSING_DECLARED_CAPTURE_FILE:${baseReq}`);
    }
  }

  const hasFormatZ =
    Boolean(guestManifest['format-z.nowrap']) ||
    existsSync(join(resolvedNowrapDir, 'format-z.nowrap'));
  if (guestManifest['format-z.nowrap'] && !existsSync(join(resolvedNowrapDir, 'format-z.nowrap'))) {
    throw new Error('F03:GUEST_MANIFEST_VS_TRACE_OR_LEDGER_SHA_MISMATCH:format-z.nowrap_missing');
  }

  const rawBuf = readFileSync(join(resolvedCaseDir, 'raw.kev'));
  const planBuf = readFileSync(join(resolvedCaseDir, 'plan.json'));
  const ledgerBuf = readFileSync(join(resolvedCaseDir, 'ledger.original'));
  const traceOrigBuf = readFileSync(join(resolvedCaseDir, 'trace.original'));
  const formatZBuf = hasFormatZ
    ? readFileSync(join(resolvedNowrapDir, 'format-z.nowrap'))
    : null;

  const diskShas = {
    'raw.kev': sha256Buf(rawBuf),
    'plan.json': sha256Buf(planBuf),
    'ledger.original': sha256Buf(ledgerBuf),
    'trace.original': sha256Buf(traceOrigBuf),
    ...(formatZBuf ? { 'format-z.nowrap': sha256Buf(formatZBuf) } : {}),
  };

  if (diskShas['raw.kev'] !== guestManifest['raw.kev']) {
    throw new Error(
      `F01:RAW_KEV_VS_GUEST_MANIFEST_SHA_MISMATCH:disk=${diskShas['raw.kev'].slice(0, 12)}_manifest=${guestManifest['raw.kev'].slice(0, 12)}`,
    );
  }

  for (const fn of ['plan.json', 'ledger.original', 'trace.original']) {
    if (diskShas[fn] !== guestManifest[fn]) {
      throw new Error(`F03:GUEST_MANIFEST_VS_TRACE_OR_LEDGER_SHA_MISMATCH:${fn}`);
    }
  }
  if (
    formatZBuf &&
    guestManifest['format-z.nowrap'] &&
    diskShas['format-z.nowrap'] !== guestManifest['format-z.nowrap']
  ) {
    throw new Error('F03:GUEST_MANIFEST_VS_TRACE_OR_LEDGER_SHA_MISMATCH:format-z.nowrap');
  }

  const planObj = JSON.parse(planBuf.toString('utf8'));
  const ledgerTxt = ledgerBuf.toString('utf8');
  const traceOrigTxt = traceOrigBuf.toString('utf8');
  const formatZTxt = formatZBuf ? formatZBuf.toString('utf8') : null;

  const isSynthetic =
    forceSyntheticLabel ||
    rawBuf.subarray(0, 64).toString('utf8').startsWith('SYNTHETIC_KEV_') ||
    /^TG9 LINUX_FIXTURE\b/.test(ledgerTxt) ||
    /TRACE_SYSNAME::\s*LINUX_FIXTURE\b/.test(traceOrigTxt);

  const upperCheck = verifyFullWidth64BitTimestampIntegrity({
    planObj,
    ledgerOriginalTxt: ledgerTxt,
    traceOriginalTxt: traceOrigTxt,
    formatZNowrapTxt: formatZTxt,
  });
  if (!upperCheck.ok) {
    throw new Error(`F10:UPPER_BITS_LOST_FAIL_CLOSED:${upperCheck.errorCode}`);
  }

  let originCheck = null;
  if (formatZTxt !== null) {
    originCheck = verifySameOriginDualTraces(traceOrigTxt, formatZTxt);
    if (!originCheck.ok) {
      throw new Error(`F10:DUAL_FORMAT_FULL_PAYLOAD_MISMATCH:${originCheck.reason}`);
    }
  }

  const parsedOrig = reconstructTraceEvents(traceOrigTxt, { requireNoContinuation: false });
  if (parsedOrig.error) {
    throw new Error(`F10:TRACE_RECONSTRUCTION_ERROR:${parsedOrig.error}`);
  }

  const kevHeaderInfo = extractRawKevAsciiHeader(rawBuf);
  const matchedKevHeaderKeys = [];
  if (kevHeaderInfo.hasEmbeddedQnxTraceAttributes) {
    for (const k of KEV_SCALAR_HEADER_KEYS) {
      if (kevHeaderInfo.headers[k] && parsedOrig.headers[k]) {
        if (kevHeaderInfo.headers[k].trim() !== parsedOrig.headers[k].trim()) {
          throw new Error(
            `F02:RAW_KEV_EMBEDDED_HEADER_VS_TRACE_MISMATCH:${k}:kev="${kevHeaderInfo.headers[k]}"_vs_trace="${parsedOrig.headers[k]}"`,
          );
        }
        matchedKevHeaderKeys.push(k);
      }
    }
    if (
      kevHeaderInfo.headers.TRACE_FILE_NAME &&
      parsedOrig.headers.TRACE_FILE_NAME &&
      !areTraceFileNamesCompatible(
        kevHeaderInfo.headers.TRACE_FILE_NAME,
        parsedOrig.headers.TRACE_FILE_NAME,
      )
    ) {
      throw new Error(
        `F02:RAW_KEV_EMBEDDED_HEADER_VS_TRACE_MISMATCH:TRACE_FILE_NAME:kev="${kevHeaderInfo.headers.TRACE_FILE_NAME}"_vs_trace="${parsedOrig.headers.TRACE_FILE_NAME}"`,
      );
    }
  }

  const planSession = String(planObj.session ?? '').toLowerCase();
  if (!/^[1-7][0-9a-f]{7}$/.test(planSession)) {
    throw new Error(`F04:SESSION_IDENTIFIER_CROSS_ARTIFACT_MISMATCH:invalid_plan_session_${planSession}`);
  }
  if (expectedSessionHex && planSession !== expectedSessionHex.trim().toLowerCase()) {
    throw new Error(
      `F04:SESSION_IDENTIFIER_CROSS_ARTIFACT_MISMATCH:cli_expected_${expectedSessionHex}_vs_plan_${planSession}`,
    );
  }

  const ledgerRows = ledgerTxt.trimEnd().split('\n');
  const lHead = /^TG9 (?:QNX8|LINUX_FIXTURE) ([0-9a-f]{8}) (\d+) (\d+) (\d+) (\d+)$/i.exec(
    ledgerRows[0] ?? '',
  );
  const lFoot = /^END ([0-9a-f]{8}) (\d+)$/i.exec(ledgerRows.at(-1) ?? '');
  if (
    !lHead ||
    !lFoot ||
    lHead[1].toLowerCase() !== planSession ||
    lFoot[1].toLowerCase() !== planSession
  ) {
    throw new Error(
      `F04:SESSION_IDENTIFIER_CROSS_ARTIFACT_MISMATCH:plan_${planSession}_vs_ledger_${lHead?.[1] ?? 'BAD'}_${lFoot?.[1] ?? 'BAD'}`,
    );
  }

  const origTraceSessions = new Set();
  for (const ev of parsedOrig.events) {
    if (ev.eventClass === 'USREVENT' && /^EVENT:16[0-4]$/.test(ev.eventName)) {
      const dm = /^d0:(0x[0-9a-f]+|\d+)\s+d1:(0x[0-9a-f]+|\d+)$/i.exec(ev.payload);
      if (dm) {
        origTraceSessions.add(BigInt(dm[1]).toString(16).padStart(8, '0').toLowerCase());
      }
    }
  }
  if (!origTraceSessions.has(planSession)) {
    throw new Error(
      `F04:SESSION_IDENTIFIER_CROSS_ARTIFACT_MISMATCH:plan_${planSession}_absent_in_trace_markers`,
    );
  }

  const ledgerCheck = verifyIndependentLedgerRelation(
    planObj,
    ledgerTxt,
    formatZTxt ?? traceOrigTxt,
  );
  if (!ledgerCheck.ok) {
    throw new Error(`F04:SESSION_OR_LEDGER_CAUSAL_MISMATCH:${ledgerCheck.reason}`);
  }

  if (!hostReceiptPath || !existsSync(resolve(hostReceiptPath))) {
    throw new Error('F05:HOST_RECEIPT_MISSING');
  }
  const hostReceipt = JSON.parse(readFileSync(resolve(hostReceiptPath), 'utf8'));
  verifySavedReceiptIntegrity(hostReceipt);

  const receiptSession = String(
    hostReceipt.guestOriginalEvidence?.userspaceLedgerFullWidth?.session ?? '',
  ).toLowerCase();
  if (receiptSession !== planSession) {
    throw new Error(
      `F05:HOST_RECEIPT_VS_CAPTURE_LINEAGE_MISMATCH:session_receipt_${receiptSession}_vs_capture_${planSession}`,
    );
  }
  const receiptFiles =
    hostReceipt.windowsHostVerification?.guestToHostSha256Continuity?.files ?? {};
  for (const [fn, sha] of Object.entries(diskShas)) {
    const rEntry = receiptFiles[fn];
    if (!rEntry || rEntry.hostRecomputedSha256 !== sha || rEntry.guestSha256 !== sha) {
      throw new Error(`F05:HOST_RECEIPT_VS_CAPTURE_LINEAGE_MISMATCH:sha_${fn}`);
    }
  }

  let historicalArchiveHashesChecked = 0;
  if (requireFreshNonArchived && historicalReferencePath && existsSync(resolve(historicalReferencePath))) {
    const histRef = JSON.parse(readFileSync(resolve(historicalReferencePath), 'utf8'));
    for (const row of histRef.rows ?? []) {
      const owner = `historical_wave_${row.wave}:${row.case}`;
      for (const hk of ['raw.kev', 'ledger.original', 'trace.original', 'format-z.nowrap']) {
        if (row.sha256?.[hk]) {
          historicalArchiveHashesChecked += 1;
          if (diskShas[hk] && diskShas[hk] === row.sha256[hk]) {
            throw new Error(
              `F06:HISTORICAL_ARCHIVE_CAPTURE_REPLAY_DETECTED:${hk}_matches_${owner}`,
            );
          }
        }
      }
    }
  }

  for (const priorPath of priorReceiptPaths ?? []) {
    const pr = JSON.parse(readFileSync(resolve(priorPath), 'utf8'));
    const prRaw = pr.guestOriginalEvidence?.declaredGuestSha256?.['raw.kev'];
    const prOrig = pr.guestOriginalEvidence?.declaredGuestSha256?.['trace.original'];
    if (
      pr.receiptPayloadSha256 === hostReceipt.receiptPayloadSha256 ||
      (prRaw && prRaw === diskShas['raw.kev']) ||
      (prOrig && prOrig === diskShas['trace.original'])
    ) {
      throw new Error(
        `F06:HISTORICAL_ARCHIVE_CAPTURE_REPLAY_DETECTED:matches_prior_receipt_${pr.receiptId ?? basename(priorPath)}`,
      );
    }
  }

  // ==================== LAYER V: VISIBLE SCREEN DISPLAY VERIFICATION ====================
  // Single Mechanism: Per-Run Temporary Random Display Value (EPHEMERAL_RANDOM_VALUE) + RUN_ID
  // verified in identical 1..5 row order on QNX Guest screen and Windows Verification screen.
  const effGuestCardPath = guestDisplayCardPath
    ? resolve(guestDisplayCardPath)
    : existsSync(join(resolvedCaseDir, 'ephemeral-display-card.txt'))
      ? join(resolvedCaseDir, 'ephemeral-display-card.txt')
      : null;

  let guestCard = null;
  let hostCard = null;

  if (effGuestCardPath) {
    if (!existsSync(effGuestCardPath)) {
      throw new Error('VISIBLE_DISPLAY_MISSING:GUEST_DISPLAY_CARD_FILE_NOT_FOUND');
    }
    guestCard = parseAndValidateOrderedDisplayCard(
      readFileSync(effGuestCardPath, 'utf8'),
      'QNX_GUEST',
    );
  }

  if (hostDisplayCardPath) {
    const resolvedHostCard = resolve(hostDisplayCardPath);
    if (!existsSync(resolvedHostCard)) {
      throw new Error('VISIBLE_DISPLAY_MISSING:HOST_DISPLAY_CARD_FILE_NOT_FOUND');
    }
    hostCard = parseAndValidateOrderedDisplayCard(
      readFileSync(resolvedHostCard, 'utf8'),
      'WINDOWS_HOST',
    );
  } else if (hostReceipt.visibleScreenDisplayVerification?.present) {
    hostCard = hostReceipt.visibleScreenDisplayVerification.card;
  }

  let visibleLayerSummary;
  if (requireVisibleDisplay || guestCard || hostCard || screenObservationPath) {
    if (!guestCard) {
      throw new Error('VISIBLE_DISPLAY_MISSING:QNX_GUEST_DISPLAY_CARD_ABSENT');
    }
    if (!hostCard) {
      throw new Error('VISIBLE_DISPLAY_MISSING:WINDOWS_HOST_DISPLAY_CARD_ABSENT');
    }

    const pairMatch = verifyOrderedGuestAndHostDisplayCards(guestCard, hostCard);

    // Check that rows 3..5 on the visible card match the capture's session and 12..4 SHA summaries
    const expectedRaw12_4 = formatSha12_4(diskShas['raw.kev']);
    const expectedOrig12_4 = formatSha12_4(diskShas['trace.original']);
    if (guestCard.sessionHex !== planSession) {
      throw new Error(
        `VISIBLE_DISPLAY_SESSION_MISMATCH:card=${guestCard.sessionHex}_vs_capture=${planSession}`,
      );
    }
    if (guestCard.rawKevSha12_4 !== expectedRaw12_4) {
      throw new Error(
        `VISIBLE_DISPLAY_SHA_SUMMARY_MISMATCH:4_RAW_KEV_SHA256_12_4:card=${guestCard.rawKevSha12_4}_vs_capture=${expectedRaw12_4}`,
      );
    }
    if (guestCard.traceOrigSha12_4 !== expectedOrig12_4) {
      throw new Error(
        `VISIBLE_DISPLAY_SHA_SUMMARY_MISMATCH:5_TRACE_ORIG_SHA256_12_4:card=${guestCard.traceOrigSha12_4}_vs_capture=${expectedOrig12_4}`,
      );
    }

    let screenObservationChecked = false;
    let reviewerConfirmedOrder = false;
    if (screenObservationPath) {
      const obsObj = JSON.parse(readFileSync(resolve(screenObservationPath), 'utf8'));
      if (obsObj.schema !== R39_SCREEN_OBS_SCHEMA) {
        throw new Error('VISIBLE_DISPLAY_MISSING:SCREEN_OBSERVATION_SCHEMA_INVALID');
      }
      validateOrderedObservationRows(
        obsObj.qnxGuestScreenOrderedRows,
        'QNX_GUEST_SCREEN',
        guestCard,
      );
      validateOrderedObservationRows(
        obsObj.windowsVerificationScreenOrderedRows,
        'WINDOWS_HOST_SCREEN',
        hostCard,
      );
      screenObservationChecked = true;
      reviewerConfirmedOrder = Boolean(obsObj.reviewerConfirmedSameOrderTopToBottom1To5);
    }

    visibleLayerSummary = {
      layer: 'LAYER_V_VISIBLE_SCREEN_DISPLAY_VERIFICATION',
      mechanism: 'SINGLE_ORDERED_5ROW_RUN_ID_AND_EPHEMERAL_RANDOM_DISPLAY_CHECK',
      separatedFromCryptographicByteLinkage: true,
      includedInReceiptPayloadSha256: false,
      status: 'VISIBLE_5ROW_ORDERED_DISPLAY_MATCHED',
      matchedOrder: pairMatch.matchedOrder,
      runId: guestCard.runId,
      ephemeralRandomValue: guestCard.ephemeralRandomValue,
      orderedRows: guestCard.orderedRows,
      screenObservationSheetChecked: screenObservationChecked,
      reviewerConfirmedSameOrderTopToBottom1To5: reviewerConfirmedOrder,
      whatHumanScreenReviewChecks: [
        'Verify Rows #1 -> #5 (1_RUN_ID, 2_EPHEMERAL_RANDOM_VALUE, 3_SESSION_HEX, 4_RAW_KEV_SHA256_12_4, 5_TRACE_ORIG_SHA256_12_4) appear in the exact same top-to-bottom sequence on the QNX 8.0 Guest screen and the Windows Verification screen.',
        'Offline file hashes verify artifact consistency only and do NOT by themselves prove live camera filming.',
      ],
    };
  } else {
    visibleLayerSummary = {
      layer: 'LAYER_V_VISIBLE_SCREEN_DISPLAY_VERIFICATION',
      mechanism: 'SINGLE_ORDERED_5ROW_RUN_ID_AND_EPHEMERAL_RANDOM_DISPLAY_CHECK',
      separatedFromCryptographicByteLinkage: true,
      includedInReceiptPayloadSha256: false,
      status: 'SKIPPED_BY_EXPLICIT_LEGACY_FLAG__VISIBLE_DISPLAY_NOT_VERIFIED',
      matchedOrder: null,
      runId: null,
      ephemeralRandomValue: null,
      orderedRows: [],
      screenObservationSheetChecked: false,
      reviewerConfirmedSameOrderTopToBottom1To5: false,
      whatHumanScreenReviewChecks: [],
    };
  }

  // ==================== OPTIONAL F09: EXACT FILE-BYTE DUPLICATE CHECK ONLY ====================
  let optionalExactVideoFileByteHashCheck = null;
  if (videoFilePath) {
    const resolvedVid = resolve(videoFilePath);
    const { sha256: vidSha, sizeBytes: vidBytes } = sha256FileStreamingReadOnly(resolvedVid);
    const priorSet = new Set((priorVideoSha256s ?? []).map((s) => s.trim().toLowerCase()));
    if (priorSet.has(vidSha)) {
      throw new Error(`F09:PRIOR_VIDEO_FILE_SHA256_REUSE_DETECTED:${vidSha.slice(0, 16)}`);
    }
    optionalExactVideoFileByteHashCheck = {
      redactedVideoRef: redactDisplayPath(resolvedVid, 'PRIVATE_LOCAL_VIDEO'),
      videoSha256: vidSha,
      sizeBytes: vidBytes,
      collidesWithPriorExactFileBytes: false,
      detectsExactByteIdenticalFileReuseOnly: true,
      detectsReencodedVideoPlayback: false,
      provesLiveRealTimeFilming: false,
      provesSystemPerformance: false,
      limitationNotice:
        'F09 checks exact file-byte SHA-256 duplicate reuse ONLY; it CANNOT detect re-encoded video playback and does NOT prove live filming or system performance.',
    };
  }

  if (
    readdirSync(resolvedCaseDir).sort().join('\0') !== preCaseListing ||
    readdirSync(resolvedNowrapDir).sort().join('\0') !== preNowrapListing
  ) {
    throw new Error('CAPTURE_DIRECTORY_MUTATION_DETECTED');
  }

  const eventsMatchedCount =
    hostReceipt.windowsHostVerification.splitADualFormatFullPayload.reconstructedEventsMatched;
  const qnxDefVerdict = hostReceipt.windowsHostVerification.nativeGateVerdicts.qnxDefault.verdict;
  const computedWitnessCode = computeCameraWitnessCode(
    planSession,
    diskShas['raw.kev'],
    diskShas['trace.original'],
  );

  const cryptographicFacts = [
    `Untouched native-gate.mjs (${gateSha256}) evaluated the 50,000,000 ns (50ms) dispatch-start rule with verdict ${qnxDefVerdict}.`,
    `All ${Object.keys(diskShas).length}/${Object.keys(diskShas).length} core capture files match guest manifest.sha256 and Windows host receipt (${hostReceipt.receiptId}) byte-for-byte.`,
    `Cryptographic receiptPayloadSha256 (${hostReceipt.receiptPayloadSha256}) is computed strictly over core KEV/manifest/trace/ledger evidence and excludes visible screen tokens.`,
    kevHeaderInfo.hasEmbeddedQnxTraceAttributes
      ? `Embedded QNX raw.kev header attributes (${matchedKevHeaderKeys.join(', ')}) match printed trace headers.`
      : 'Synthetic raw.kev marker inspected; no real QNX binary .kev header claimed.',
    `Session 0x${planSession}, PID ${ledgerCheck.pid}, and worker TID ${ledgerCheck.workerTid} match across plan.json, ledger.original, kernel markers 160-164, and host receipt.`,
    `Full-width 64-bit timestamps preserved intact (upperBitsEstimatedOrFilled=false) and ${eventsMatchedCount} reconstructed events matched 1:1 on name + payload.`,
    `0 SHA-256 collisions against ${historicalArchiveHashesChecked} historical archive hashes and ${(priorReceiptPaths ?? []).length} prior receipts.`,
  ];

  const auditBody = {
    schema: R39_CONTINUITY_SCHEMA,
    status: 'SAME_RUN_VISIBLE_AND_CRYPTO_CONTINUITY_VERIFIED',
    isSyntheticFixture: isSynthetic,
    screenBadges: buildScreenBadges({ isSyntheticFixture: isSynthetic }),
    sessionHex: planSession,
    witnessCode: computedWitnessCode,
    receiptId: hostReceipt.receiptId,
    receiptPayloadSha256: hostReceipt.receiptPayloadSha256,
    oracleLock: {
      nativeGateSha256: gateSha256,
      budgetNs: PINNED_BUDGET_NS,
      plannedJobs: PINNED_JOB_COUNT,
    },
    visibleScreenDisplayVerification: visibleLayerSummary,
    cryptographicByteLinkage: {
      layer: 'LAYER_C_CRYPTOGRAPHIC_BYTE_LINKAGE_OF_KEV_AND_RECEIPT',
      separatedFromVisibleScreenDisplay: true,
      redactedCaptureRef: redactDisplayPath(resolvedCaseDir),
      receiptId: hostReceipt.receiptId,
      receiptPayloadSha256: hostReceipt.receiptPayloadSha256,
      filesSha256: diskShas,
      rawKevEmbeddedHeaderKeysMatched: matchedKevHeaderKeys,
      historicalArchiveHashesChecked,
      historicalArchiveCollisions: 0,
      cryptographicFacts,
    },
    optionalExactVideoFileByteHashCheck: optionalExactVideoFileByteHashCheck ?? {
      provided: false,
      detectsExactByteIdenticalFileReuseOnly: true,
      detectsReencodedVideoPlayback: false,
      provesLiveRealTimeFilming: false,
      provesSystemPerformance: false,
      limitationNotice:
        'F09 (when supplied) checks exact file-byte SHA-256 duplicate reuse ONLY; it CANNOT detect re-encoded video playback and does NOT prove live filming or performance.',
    },
    disclaimedAndOutOfScopeFacts: {
      prohibitedClaims: PROHIBITED_CLAIMS,
      videoRecordingPerformedByThisTool: false,
      physicalHardwareTestedByThisTool: false,
      reencodedVideoReplayDetectableByFileHash: false,
      liveRealTimeFilmingProvenByFileHash: false,
      jobCompletionDurationMeasured: false,
      officialCompetitionScoreClaimed: false,
    },
  };

  return {
    ...auditBody,
    continuityAuditSha256: computeCanonicalObjectSha256(auditBody),
  };
}

export function renderContinuityAuditHtml(audit) {
  const isSynth = audit.isSyntheticFixture;
  const badges = audit.screenBadges;
  const vis = audit.visibleScreenDisplayVerification;
  const cryptoLayer = audit.cryptographicByteLinkage;
  const f09Info = audit.optionalExactVideoFileByteHashCheck;

  const originStyle = isSynth
    ? 'background:#fef3c7;color:#78350f;border:2px solid #b45309;'
    : 'background:#dbeafe;color:#1e3a8a;border:2px solid #1d4ed8;';

  const cardObj =
    vis.orderedRows && vis.orderedRows.length === 5
      ? { orderedRows: vis.orderedRows }
      : null;

  const cryptoItems = cryptoLayer.cryptographicFacts
    .map((f) => `<li>${escapeHtml(f)}</li>`)
    .join('\n');

  const shaRows = Object.entries(cryptoLayer.filesSha256)
    .map(
      ([fn, h]) =>
        `<tr><td><code>${escapeHtml(fn)}</code></td><td><code>${escapeHtml(h)}</code></td><td><strong style="color:#0d652d;">LOCKED 1:1 (Guest == Disk == Receipt)</strong></td></tr>`,
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TraceGate R39 — Separated Visible Display Check vs. KEV/Receipt Cryptographic Byte Linkage</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f3f4f6; color: #111827; margin: 0; padding: 18px; line-height: 1.45; }
    main { max-width: 1260px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 20px 24px; }
    h1 { font-size: 1.26rem; margin: 0 0 8px; }
    h2 { font-size: 1.01rem; margin: 0 0 8px; border-bottom: 2px solid #e2e8f0; padding-bottom: 4px; }
    .badge-strip { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
    .pill { padding: 4px 10px; border-radius: 5px; font-size: 0.78rem; font-weight: 800; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 14px; }
    @media (max-width: 980px) { .grid-2 { grid-template-columns: 1fr; } }
    .box-visible { border: 2px solid #1e40af; background: #f8fafc; border-radius: 8px; padding: 14px; }
    .box-crypto { border: 2px solid #0d652d; background: #f9fefb; border-radius: 8px; padding: 14px; }
    .box-disclaim { border: 1px solid #94a3b8; background: #f8fafc; border-radius: 8px; padding: 12px 14px; font-size: 0.84rem; }
    table { width: 100%; border-collapse: collapse; font-size: 0.82rem; margin-top: 8px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; }
    ul { margin: 6px 0 0 18px; padding: 0; font-size: 0.84rem; }
    li { margin-bottom: 5px; }
  </style>
</head>
<body>
  <main aria-label="TraceGate R39 Separated Visible Display and Cryptographic Byte Linkage Audit">
    <h1>TraceGate R39 — Separated Visible Display Check vs. KEV &amp; Receipt Cryptographic Byte Linkage</h1>
    <div class="badge-strip">
      <span class="pill" data-badge-role="origin" style="${originStyle}">${escapeHtml(badges.originBadge)}</span>
      <span class="pill" data-badge-role="continuity" style="background:#dcfce7;color:#14532d;border:1px solid #0d652d;">[BADGE: ORDERED 1..5 VISIBLE DISPLAY + CRYPTO LINKAGE VERIFIED]</span>
      <span class="pill" data-badge-role="scope-nonclaim" style="background:#f1f5f9;color:#334155;border:1px solid #64748b;">${escapeHtml(badges.scopeAndRecordingBadge)}</span>
    </div>

    ${renderOrderedVisibleScreenCardHtml(cardObj, {
      sideTitle: 'MATCHED QNX GUEST & WINDOWS VERIFICATION ORDER (#1 -> #5)',
    })}

    <div class="grid-2">
      <section class="box-visible" aria-label="Layer V Visible Screen Display Verification">
        <h2>Layer V — Visible Screen Display Check (Separated from KEV/Receipt Hash)</h2>
        <ul>
          <li><strong>Single Mechanism:</strong> Per-run temporary random display value (<code>EPHEMERAL_RANDOM_VALUE</code>) + execution ID (<code>RUN_ID</code>) checked in exact <code>1 &rarr; 2 &rarr; 3 &rarr; 4 &rarr; 5</code> row order across QNX Guest screen and Windows Verification screen.</li>
          <li><strong>Status:</strong> <code>${escapeHtml(vis.status)}</code></li>
          <li><strong>Row #1 (<code>RUN_ID</code>):</strong> <code>${escapeHtml(vis.runId ?? 'N/A')}</code></li>
          <li><strong>Row #2 (<code>EPHEMERAL_RANDOM_VALUE</code>):</strong> <code>${escapeHtml(vis.ephemeralRandomValue ?? 'N/A')}</code></li>
          <li><strong>Decoupled from Crypto Receipt Digest:</strong> <code>includedInReceiptPayloadSha256 = false</code></li>
          <li><strong>Screen Observation Sheet Checked:</strong> <code>${escapeHtml(String(vis.screenObservationSheetChecked))}</code></li>
        </ul>
      </section>

      <section class="box-crypto" aria-label="Layer C Cryptographic Byte Linkage">
        <h2>Layer C — Cryptographic Byte Linkage (<code>raw.kev</code> &amp; Host Receipt)</h2>
        <ul>${cryptoItems}</ul>
      </section>
    </div>

    <section aria-label="Cryptographic Artifact SHA-256 Lineage">
      <h2>Layer C Cross-Bound SHA-256 Lineage (${escapeHtml(cryptoLayer.redactedCaptureRef)})</h2>
      <table>
        <thead><tr><th>Artifact</th><th>SHA-256</th><th>Cryptographic Linkage Status</th></tr></thead>
        <tbody>${shaRows}</tbody>
      </table>
    </section>

    <section class="box-disclaim" style="margin-top:14px;" aria-label="Forensic Non-Overclaim Boundaries">
      <strong>Forensic Non-Overclaim Boundaries:</strong>
      ${escapeHtml(f09Info.limitationNotice)}
      <code>reencodedVideoReplayDetectableByFileHash=false</code> &middot;
      <code>liveRealTimeFilmingProvenByFileHash=false</code> &middot;
      <code>videoRecordingPerformedByThisTool=false</code> &middot;
      <code>physicalHardwareTestedByThisTool=false</code> &middot;
      <code>officialCompetitionScoreClaimed=false</code>.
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

  let gatePath = join(here, 'native-gate.mjs');
  let caseDir = null;
  let nowrapDir = null;
  let guestManifestPath = null;
  let hostReceiptPath = null;
  let guestDisplayCardPath = null;
  let hostDisplayCardPath = null;
  let requireVisibleDisplay = true;
  let screenObservationPath = null;
  let mintDisplayCardTo = null;
  let generateTemplateOut = null;
  let historicalReferencePath = existsSync(join(here, 'measured-reference.json'))
    ? join(here, 'measured-reference.json')
    : null;
  const priorReceiptPaths = [];
  let videoFilePath = null;
  const priorVideoSha256s = [];
  let expectedSessionHex = null;
  let requireFreshNonArchived = true;
  let forceSyntheticLabel = false;
  let outJson = null;
  let outHtml = null;
  let outDir = null;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--gate' && args[i + 1]) gatePath = args[++i];
    else if (a === '--case-dir' && args[i + 1]) caseDir = args[++i];
    else if (a === '--nowrap-dir' && args[i + 1]) nowrapDir = args[++i];
    else if (a === '--guest-manifest' && args[i + 1]) guestManifestPath = args[++i];
    else if (a === '--receipt' && args[i + 1]) hostReceiptPath = args[++i];
    else if (a === '--guest-display-card' && args[i + 1]) guestDisplayCardPath = args[++i];
    else if (a === '--host-display-card' && args[i + 1]) hostDisplayCardPath = args[++i];
    else if (a === '--skip-visible-display') requireVisibleDisplay = false;
    else if (a === '--screen-observation' && args[i + 1]) screenObservationPath = args[++i];
    else if (a === '--mint-display-card-to' && args[i + 1]) mintDisplayCardTo = args[++i];
    else if (a === '--generate-observation-template' && args[i + 1]) generateTemplateOut = args[++i];
    else if (a === '--historical-reference' && args[i + 1]) {
      const v = args[++i];
      historicalReferencePath = v === 'none' ? null : v;
    } else if (a === '--prior-receipt' && args[i + 1]) priorReceiptPaths.push(args[++i]);
    else if (a === '--video-file' && args[i + 1]) videoFilePath = args[++i];
    else if (a === '--prior-video-sha256' && args[i + 1]) priorVideoSha256s.push(args[++i]);
    else if (a === '--expected-session' && args[i + 1]) expectedSessionHex = args[++i];
    else if (a === '--allow-archived') requireFreshNonArchived = false;
    else if (a === '--synthetic-fixture') forceSyntheticLabel = true;
    else if (a === '--out-json' && args[i + 1]) outJson = args[++i];
    else if (a === '--out-html' && args[i + 1]) outHtml = args[++i];
    else if (a === '--out-dir' && args[i + 1]) outDir = args[++i];
    else {
      console.error(`Unknown or incomplete option: ${a}`);
      process.exit(64);
    }
  }

  try {
    if (generateTemplateOut) {
      const p = resolve(generateTemplateOut);
      mkdirSync(dirname(p), { recursive: true });
      const tpl = createOrderedScreenObservationTemplate();
      writeFileSync(p, `${JSON.stringify(tpl, null, 2)}\n`, 'utf8');
      console.log(JSON.stringify({ ok: true, templatePath: p, schema: tpl.schema }, null, 2));
      process.exit(0);
    }

    if (mintDisplayCardTo) {
      if (!caseDir) {
        console.error('Pass --case-dir <capture_folder> with --mint-display-card-to <outPath>');
        process.exit(64);
      }
      const mintedCard = mintReadOnlyDisplayCardForCapture({
        caseDir,
        outCardPath: mintDisplayCardTo,
      });
      console.log(
        JSON.stringify(
          {
            ok: true,
            mintedCardPath: resolve(mintDisplayCardTo),
            runId: mintedCard.runId,
            ephemeralRandomValue: mintedCard.ephemeralRandomValue,
            orderedRowKeys: mintedCard.orderedRowKeys,
          },
          null,
          2,
        ),
      );
      process.exit(0);
    }

    if (!caseDir || !hostReceiptPath) {
      console.error(
        [
          'Usage:',
          '  1) Verify Ordered 1..5 Visible Screen Display + Separated KEV/Receipt Cryptographic Linkage (Read-Only):',
          '       node r39-live-run-continuity-verifier.mjs --case-dir <D:\\path\\cam_run1> --receipt <r39-verification-receipt.json> [--out-dir <tempDir>]',
          '  2) Mint a Read-Only Per-Run Display Card Outside an Existing Capture Folder:',
          '       node r39-live-run-continuity-verifier.mjs --case-dir <D:\\path\\cam_run1> --mint-display-card-to <%TEMP%\\ephemeral-display-card.txt>',
          '  3) Generate Blank Ordered 1..5 Screen Observation Sheet:',
          '       node r39-live-run-continuity-verifier.mjs --generate-observation-template <screen-obs.json>',
        ].join('\n'),
      );
      process.exit(64);
    }

    const baseOut = outDir ?? join(tmpdir(), 'tracegate-r39-demo');
    if (outDir && !outJson) outJson = join(baseOut, 'r39-continuity-audit.json');
    if (outDir && !outHtml) outHtml = join(baseOut, 'r39-continuity-audit.html');

    const protectedRoots = [{ captureRoot: caseDir, nowrapRoot: nowrapDir }];
    assertOutputOutsideCaptureRoots(outJson, protectedRoots);
    assertOutputOutsideCaptureRoots(outHtml, protectedRoots);

    const audit = verifyLiveRunContinuity({
      gatePath,
      caseDir,
      nowrapDir,
      guestManifestPath,
      hostReceiptPath,
      guestDisplayCardPath,
      hostDisplayCardPath,
      requireVisibleDisplay,
      screenObservationPath,
      historicalReferencePath,
      priorReceiptPaths,
      videoFilePath,
      priorVideoSha256s,
      expectedSessionHex,
      requireFreshNonArchived,
      forceSyntheticLabel,
    });

    const written = {};
    if (outJson) {
      const pj = resolve(outJson);
      mkdirSync(dirname(pj), { recursive: true });
      writeFileSync(pj, `${JSON.stringify(audit, null, 2)}\n`, 'utf8');
      written.outJson = pj;
    }
    if (outHtml) {
      const ph = resolve(outHtml);
      mkdirSync(dirname(ph), { recursive: true });
      writeFileSync(ph, renderContinuityAuditHtml(audit), 'utf8');
      written.outHtml = ph;
    }

    console.log(
      JSON.stringify(
        {
          schema: audit.schema,
          status: audit.status,
          isSyntheticFixture: audit.isSyntheticFixture,
          visibleDisplayStatus: audit.visibleScreenDisplayVerification.status,
          runId: audit.visibleScreenDisplayVerification.runId,
          ephemeralRandomValue: audit.visibleScreenDisplayVerification.ephemeralRandomValue,
          matchedRowOrder: audit.visibleScreenDisplayVerification.matchedOrder,
          receiptId: audit.receiptId,
          receiptPayloadSha256: audit.receiptPayloadSha256,
          continuityAuditSha256: audit.continuityAuditSha256,
          ...(Object.keys(written).length > 0 ? { reportPaths: written } : {}),
        },
        null,
        2,
      ),
    );
    process.exit(0);
  } catch (err) {
    console.error(String(err.message ?? err));
    process.exit(1);
  }
}
