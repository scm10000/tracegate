/**
 * TraceGate R39/R40 — Ordered Per-Run Ephemeral Random Display Value & Run ID Screen Card Module
 * File: r39-ephemeral-display-card.mjs
 *
 * Single Scoped Pre-Release Visual Mechanism:
 *   Generates and verifies a per-run temporary random display value (EPHEMERAL_RANDOM_VALUE)
 *   and execution identifier (RUN_ID) shown in the EXACT SAME 1..5 ROW ORDER on both the
 *   QNX 8.0 Guest screen and the Windows Verification screen.
 *
 * R40 Defensive Session-Binding Guard:
 *   Enforces strict internal consistency between the 8-hex session embedded inside 1_RUN_ID
 *   (TG39-RUN-<8hex_session>-<rand>) and the separate card row 3_SESSION_HEX across serialization,
 *   parsing, and Guest/Host card comparison (failing closed with VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH).
 *
 * Strict Epistemic Separation:
 *   This module handles ONLY visible screen display matching (Layer V). It is strictly separated
 *   from raw.kev / manifest.sha256 / receiptPayloadSha256 cryptographic byte linkage (Layer C),
 *   and never claims live filming proof, re-encoded video detection from file hashes, or physical
 *   hardware execution.
 */

import { randomBytes } from 'node:crypto';

export const EPHEMERAL_CARD_SCHEMA = 'tracegate.r39.ephemeral-display-card.v1';

export const ORDERED_DISPLAY_ROW_KEYS = Object.freeze([
  '1_RUN_ID',
  '2_EPHEMERAL_RANDOM_VALUE',
  '3_SESSION_HEX',
  '4_RAW_KEV_SHA256_12_4',
  '5_TRACE_ORIG_SHA256_12_4',
]);

const RUN_ID_PARSE_RE = /^TG(?:39|40|41)-RUN-([1-7][0-9a-f]{7})-([0-9a-f]{4,8})$/;

export function formatSha12_4(fullSha256) {
  const s = String(fullSha256 ?? '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(s)) {
    throw new Error(`Invalid 64-hex SHA-256 for 12..4 display: ${fullSha256}`);
  }
  return `${s.slice(0, 12)}..${s.slice(-4)}`;
}

/**
 * Extracts and validates the 8-hex session identifier embedded inside 1_RUN_ID.
 */
export function extractEmbeddedSessionFromRunId(runId, sideLabel = 'CARD') {
  const cleaned = String(runId ?? '').trim();
  const m = RUN_ID_PARSE_RE.exec(cleaned);
  if (!m) {
    throw new Error(`VISIBLE_DISPLAY_INVALID_TOKEN:${sideLabel}_BAD_RUN_ID_${cleaned}`);
  }
  return {
    embeddedSessionHex: m[1],
    randomSuffixHex: m[2],
  };
}

/**
 * Defensively asserts that the 8-hex session embedded in 1_RUN_ID equals the separate 3_SESSION_HEX field.
 */
export function assertRunIdMatchesCardSession(runId, sessionHex, sideLabel = 'CARD') {
  const { embeddedSessionHex } = extractEmbeddedSessionFromRunId(runId, sideLabel);
  const normSession = String(sessionHex ?? '').trim();
  if (!/^[1-7][0-9a-f]{7}$/.test(normSession)) {
    throw new Error(`VISIBLE_DISPLAY_INVALID_TOKEN:${sideLabel}_BAD_SESSION_HEX_${normSession}`);
  }
  if (embeddedSessionHex !== normSession) {
    throw new Error(
      `VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:${sideLabel}_RUN_ID_SESSION_${embeddedSessionHex}_VS_CARD_SESSION_${normSession}`,
    );
  }
  return embeddedSessionHex;
}

/**
 * Mints a fresh per-run (RUN_ID, EPHEMERAL_RANDOM_VALUE) pair using cryptographic randomness.
 */
export function mintEphemeralRunIdentity(sessionHex) {
  const sess = String(sessionHex ?? '').trim().toLowerCase();
  if (!/^[1-7][0-9a-f]{7}$/.test(sess)) {
    throw new Error(`Invalid 8-hex session for RUN_ID generation: ${sessionHex}`);
  }
  const rnd = randomBytes(10).toString('hex');
  const runSuffix = rnd.slice(0, 4).toLowerCase();
  const up = rnd.slice(4, 20).toUpperCase();
  let ephemeralRandomValue = `${up.slice(0, 4)}-${up.slice(4, 8)}-${up.slice(8, 12)}-${up.slice(12, 16)}`;
  if (ephemeralRandomValue === '0000-0000-0000-0000') {
    ephemeralRandomValue = 'A7F3-91C2-4E8B-D056';
  }
  return {
    runId: `TG39-RUN-${sess}-${runSuffix}`,
    ephemeralRandomValue,
    sessionHex: sess,
  };
}

export function serializeOrderedEphemeralDisplayCard({
  runId,
  ephemeralRandomValue,
  sessionHex,
  rawKevSha256,
  traceOriginalSha256,
  unsafeAllowMismatchedSessionForNegativeTest = false,
}) {
  const normSess = String(sessionHex ?? '').trim().toLowerCase();
  if (!unsafeAllowMismatchedSessionForNegativeTest) {
    assertRunIdMatchesCardSession(runId, normSess, 'SERIALIZE');
  }
  const raw12_4 = rawKevSha256.includes('..') ? rawKevSha256 : formatSha12_4(rawKevSha256);
  const orig12_4 = traceOriginalSha256.includes('..')
    ? traceOriginalSha256
    : formatSha12_4(traceOriginalSha256);
  return [
    `SCHEMA=${EPHEMERAL_CARD_SCHEMA}`,
    'ROW_ORDER=1:RUN_ID,2:EPHEMERAL_RANDOM_VALUE,3:SESSION_HEX,4:RAW_KEV_SHA256_12_4,5:TRACE_ORIG_SHA256_12_4',
    `1_RUN_ID=${runId}`,
    `2_EPHEMERAL_RANDOM_VALUE=${ephemeralRandomValue}`,
    `3_SESSION_HEX=${normSess}`,
    `4_RAW_KEV_SHA256_12_4=${raw12_4}`,
    `5_TRACE_ORIG_SHA256_12_4=${orig12_4}`,
    '',
  ].join('\n');
}

/**
 * Parses and strictly validates an ordered 5-row display card, rejecting missing rows,
 * empty/placeholder tokens, out-of-order rows (must appear strictly 1 -> 2 -> 3 -> 4 -> 5),
 * or any mismatch between the session embedded inside 1_RUN_ID and 3_SESSION_HEX.
 */
export function parseAndValidateOrderedDisplayCard(cardTxt, sideLabel = 'GUEST') {
  if (typeof cardTxt !== 'string' || !cardTxt.trim()) {
    throw new Error(`VISIBLE_DISPLAY_MISSING:${sideLabel}_DISPLAY_CARD_EMPTY`);
  }

  let schemaVal = null;
  const seenNumberedRows = [];

  for (const rawLine of cardTxt.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const k = line.slice(0, eq).trim();
    const v = line.slice(eq + 1).trim();
    if (k === 'SCHEMA') {
      schemaVal = v;
    } else if (/^[1-5]_/.test(k)) {
      seenNumberedRows.push({ key: k, value: v });
    }
  }

  if (schemaVal !== EPHEMERAL_CARD_SCHEMA) {
    throw new Error(`VISIBLE_DISPLAY_MISSING:${sideLabel}_SCHEMA_MISSING_OR_INVALID`);
  }

  for (const reqKey of ORDERED_DISPLAY_ROW_KEYS) {
    const found = seenNumberedRows.find((r) => r.key === reqKey);
    if (!found || !found.value) {
      throw new Error(`VISIBLE_DISPLAY_MISSING:${sideLabel}_MISSING_${reqKey}`);
    }
  }

  if (seenNumberedRows.length !== ORDERED_DISPLAY_ROW_KEYS.length) {
    throw new Error(`VISIBLE_DISPLAY_ORDER_MISMATCH:${sideLabel}_DUPLICATE_OR_EXTRA_ROWS`);
  }

  for (let i = 0; i < ORDERED_DISPLAY_ROW_KEYS.length; i += 1) {
    if (seenNumberedRows[i].key !== ORDERED_DISPLAY_ROW_KEYS[i]) {
      throw new Error(
        `VISIBLE_DISPLAY_ORDER_MISMATCH:${sideLabel}_ROW_${i + 1}_EXPECTED_${ORDERED_DISPLAY_ROW_KEYS[i]}_GOT_${seenNumberedRows[i].key}`,
      );
    }
  }

  const map = Object.fromEntries(seenNumberedRows.map((r) => [r.key, r.value]));
  const runId = map['1_RUN_ID'];
  const ephemeralRandomValue = map['2_EPHEMERAL_RANDOM_VALUE'];
  const sessionHex = map['3_SESSION_HEX'];
  const rawKevSha12_4 = map['4_RAW_KEV_SHA256_12_4'];
  const traceOrigSha12_4 = map['5_TRACE_ORIG_SHA256_12_4'];

  const { embeddedSessionHex } = extractEmbeddedSessionFromRunId(runId, sideLabel);

  if (
    !/^(?:[0-9A-F]{4}-){3}[0-9A-F]{4}$/.test(ephemeralRandomValue) ||
    ephemeralRandomValue === '0000-0000-0000-0000'
  ) {
    throw new Error(
      `VISIBLE_DISPLAY_INVALID_TOKEN:${sideLabel}_BAD_EPHEMERAL_RANDOM_VALUE_${ephemeralRandomValue}`,
    );
  }
  if (!/^[1-7][0-9a-f]{7}$/.test(sessionHex)) {
    throw new Error(`VISIBLE_DISPLAY_INVALID_TOKEN:${sideLabel}_BAD_SESSION_HEX_${sessionHex}`);
  }
  if (embeddedSessionHex !== sessionHex) {
    throw new Error(
      `VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:${sideLabel}_RUN_ID_SESSION_${embeddedSessionHex}_VS_CARD_SESSION_${sessionHex}`,
    );
  }
  if (!/^[0-9a-f]{12}\.\.[0-9a-f]{4}$/.test(rawKevSha12_4)) {
    throw new Error(`VISIBLE_DISPLAY_INVALID_TOKEN:${sideLabel}_BAD_RAW_SHA_12_4`);
  }
  if (!/^[0-9a-f]{12}\.\.[0-9a-f]{4}$/.test(traceOrigSha12_4)) {
    throw new Error(`VISIBLE_DISPLAY_INVALID_TOKEN:${sideLabel}_BAD_TRACE_SHA_12_4`);
  }

  return {
    schema: EPHEMERAL_CARD_SCHEMA,
    orderedRowKeys: [...ORDERED_DISPLAY_ROW_KEYS],
    runId,
    runIdEmbeddedSessionHex: embeddedSessionHex,
    ephemeralRandomValue,
    sessionHex,
    rawKevSha12_4,
    traceOrigSha12_4,
    orderedRows: [
      { index: 1, key: '1_RUN_ID', label: 'RUN_ID', value: runId },
      {
        index: 2,
        key: '2_EPHEMERAL_RANDOM_VALUE',
        label: 'EPHEMERAL_RANDOM_VALUE',
        value: ephemeralRandomValue,
      },
      { index: 3, key: '3_SESSION_HEX', label: 'SESSION_HEX', value: sessionHex },
      {
        index: 4,
        key: '4_RAW_KEV_SHA256_12_4',
        label: 'RAW_KEV_SHA256_12_4',
        value: rawKevSha12_4,
      },
      {
        index: 5,
        key: '5_TRACE_ORIG_SHA256_12_4',
        label: 'TRACE_ORIG_SHA256_12_4',
        value: traceOrigSha12_4,
      },
    ],
  };
}

function validateCardObjectInternalSessionConsistency(card, sideLabel) {
  const row1RunId = card.orderedRows[0]?.value;
  const row3Session = card.orderedRows[2]?.value;
  if (card.runId !== undefined && card.runId !== row1RunId) {
    throw new Error(`VISIBLE_DISPLAY_INVALID_TOKEN:${sideLabel}_TOP_LEVEL_RUN_ID_DRIFT`);
  }
  if (card.sessionHex !== undefined && card.sessionHex !== row3Session) {
    throw new Error(`VISIBLE_DISPLAY_INVALID_TOKEN:${sideLabel}_TOP_LEVEL_SESSION_DRIFT`);
  }
  const emb = assertRunIdMatchesCardSession(row1RunId, row3Session, sideLabel);
  if (card.runIdEmbeddedSessionHex !== undefined && card.runIdEmbeddedSessionHex !== emb) {
    throw new Error(`VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH:${sideLabel}_EMBEDDED_FIELD_DRIFT`);
  }
}

/**
 * Verifies that Guest and Windows Host visible screen display cards are each internally
 * session-consistent (1_RUN_ID embedded session == 3_SESSION_HEX) and match in exact 1..5 row order.
 */
export function verifyOrderedGuestAndHostDisplayCards(guestCard, hostCard) {
  if (!guestCard || !hostCard) {
    throw new Error('VISIBLE_DISPLAY_MISSING:GUEST_OR_HOST_CARD_NULL');
  }
  if (
    !Array.isArray(guestCard.orderedRows) ||
    !Array.isArray(hostCard.orderedRows) ||
    guestCard.orderedRows.length !== 5 ||
    hostCard.orderedRows.length !== 5
  ) {
    throw new Error('VISIBLE_DISPLAY_MISSING:INCOMPLETE_ORDERED_ROWS');
  }

  for (let i = 0; i < 5; i += 1) {
    const gRow = guestCard.orderedRows[i];
    const hRow = hostCard.orderedRows[i];
    const expectedKey = ORDERED_DISPLAY_ROW_KEYS[i];
    if (
      gRow.key !== expectedKey ||
      hRow.key !== expectedKey ||
      gRow.index !== i + 1 ||
      hRow.index !== i + 1
    ) {
      throw new Error(`VISIBLE_DISPLAY_ORDER_MISMATCH:ROW_${i + 1}`);
    }
  }

  // R40 Defensive Guard: reject any card whose 1_RUN_ID embedded session != 3_SESSION_HEX
  // even if both Guest and Host loaded the same internally inconsistent card!
  validateCardObjectInternalSessionConsistency(guestCard, 'QNX_GUEST');
  validateCardObjectInternalSessionConsistency(hostCard, 'WINDOWS_HOST');

  for (let i = 0; i < 5; i += 1) {
    const gRow = guestCard.orderedRows[i];
    const hRow = hostCard.orderedRows[i];
    const expectedKey = ORDERED_DISPLAY_ROW_KEYS[i];
    if (gRow.value !== hRow.value) {
      if (expectedKey === '1_RUN_ID') {
        throw new Error(
          `VISIBLE_DISPLAY_RUN_ID_MISMATCH:guest=${gRow.value}_vs_host=${hRow.value}`,
        );
      }
      if (expectedKey === '2_EPHEMERAL_RANDOM_VALUE') {
        throw new Error(
          `VISIBLE_DISPLAY_EPHEMERAL_VALUE_MISMATCH:guest=${gRow.value}_vs_host=${hRow.value}`,
        );
      }
      if (expectedKey === '3_SESSION_HEX') {
        throw new Error(
          `VISIBLE_DISPLAY_SESSION_MISMATCH:guest=${gRow.value}_vs_host=${hRow.value}`,
        );
      }
      throw new Error(
        `VISIBLE_DISPLAY_SHA_SUMMARY_MISMATCH:${expectedKey}:guest=${gRow.value}_vs_host=${hRow.value}`,
      );
    }
  }

  return {
    ok: true,
    matchedOrder:
      '1:RUN_ID -> 2:EPHEMERAL_RANDOM_VALUE -> 3:SESSION_HEX -> 4:RAW_KEV_SHA256_12_4 -> 5:TRACE_ORIG_SHA256_12_4',
    runId: guestCard.orderedRows[0].value,
    runIdEmbeddedSessionHex: guestCard.orderedRows[2].value,
    ephemeralRandomValue: guestCard.orderedRows[1].value,
  };
}

export function formatOrderedVisibleScreenCardAscii(
  cardObj,
  paneHeader = 'WINDOWS HOST VERIFICATION SCREEN',
) {
  return [
    '+------------------------------------------------------------------------------------+',
    `| [R39 VISIBLE DEMO CARD — ${paneHeader.padEnd(56)}]|`,
    '| Compare Rows 1..5 in exact order across QNX Guest Screen & Windows Host Screen:   |',
    `|   1. RUN_ID                 : ${cardObj.runId.padEnd(52)}|`,
    `|   2. EPHEMERAL_RANDOM_VALUE : ${cardObj.ephemeralRandomValue.padEnd(52)}|`,
    `|   3. SESSION_HEX            : ${cardObj.sessionHex.padEnd(52)}|`,
    `|   4. RAW_KEV_SHA256_12_4    : ${cardObj.rawKevSha12_4.padEnd(52)}|`,
    `|   5. TRACE_ORIG_SHA256_12_4 : ${cardObj.traceOrigSha12_4.padEnd(52)}|`,
    '+------------------------------------------------------------------------------------+',
  ].join('\n');
}

function escapeHtml(s) {
  return String(s)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function renderOrderedVisibleScreenCardHtml(cardObj, { sideTitle = 'WINDOWS HOST SCREEN' } = {}) {
  if (!cardObj) {
    return `<div data-visible-card="absent" style="border:2px dashed #94a3b8;padding:10px 14px;border-radius:6px;margin-bottom:12px;background:#f8fafc;font-size:0.84rem;">
      <strong>Visible Per-Run Ephemeral Display Card:</strong> <em>Not attached on this run (optional on historical batch runs; mandatory in R39/R40 private demo continuity checks).</em>
    </div>`;
  }
  const rows = cardObj.orderedRows
    .map(
      (r) => `<tr data-display-row-order="${escapeHtml(r.index)}" data-display-row-key="${escapeHtml(r.key)}">
        <td style="width:52px;text-align:center;font-weight:800;background:#1e293b;color:#f8fafc;">#${escapeHtml(r.index)}</td>
        <td style="width:240px;font-weight:700;"><code>${escapeHtml(r.label)}</code></td>
        <td style="font-size:0.95rem;font-weight:800;letter-spacing:0.02em;"><code>${escapeHtml(r.value)}</code></td>
      </tr>`,
    )
    .join('\n');

  return `<section data-visible-card="present" aria-label="Ordered 5-Row Visible Demo Verification Card" style="border:2px solid #0f172a;border-radius:8px;padding:12px 14px;margin-bottom:14px;background:#ffffff;">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;margin-bottom:8px;">
      <strong style="font-size:0.92rem;">[R39 VISIBLE DEMO CARD — ${escapeHtml(sideTitle)}] (Verify Rows #1 &rarr; #5 in Identical Order on Both Screens)</strong>
      <span style="font-size:0.76rem;background:#e2e8f0;color:#1e293b;padding:2px 8px;border-radius:4px;font-weight:700;">VISIBLE DISPLAY LAYER (SEPARATED FROM KEV/RECEIPT CRYPTO LINKAGE)</span>
    </div>
    <table style="width:100%;border-collapse:collapse;margin:0;">
      <tbody>${rows}</tbody>
    </table>
  </section>`;
}
