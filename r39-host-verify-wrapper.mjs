/**
 * TraceGate R39 — Guest Full-Width 64-Bit Timestamp vs. Windows Host Verification Receipt & Compare Kit
 * File: r39-host-verify-wrapper.mjs
 *
 * Immutable Foundations Preserved from R33/R34:
 *   1. Byte-Identical Canonical Oracle: native-gate.mjs MUST match SHA-256
 *      7765b10d78f3876484be09bde3188539d25dc42b0e737a9d6789d49ea165a35f (10,062 bytes),
 *      keeping the 50,000,000 ns (50ms) dispatch-start (markers 160-164) rule 100% unchanged.
 *   2. Full-Event Name + Payload Dual-Format Front-End (R34): Reconstructs every ordered kernel
 *      event across untouched trace.original (%-18z wrapped) and format-z.nowrap (-n %z),
 *      normalizing ONLY traceprinter 1.02 display differences and catching 1-digit non-workload edits.
 *   3. R36 Upgrades (Reflecting R35 Mock Review):
 *      - Strict Separation of Guest Original Full-Width 64-Bit Timestamps (0xUUUUUUUU_LLLLLLLL,
 *        upper32 [63:32] + lower32 [31:0]) vs. Windows Host Independent Verification Results in both
 *        the Reproducible JSON Receipt (tracegate.r36.verification-receipt.v1) and Judge Compare HTML.
 *      - Fail-Closed Upper-Bit Loss Protection: If upper bits ([63:32] or >2^53 precision) are
 *        truncated, zeroed against ledger/trace/CONTROL:TIME msb, or lose rollover carry on Windows,
 *        verification closes immediately with an explicit error and NEVER estimates or fills upper bits.
 *      - Explicit Synthetic Fixture Labeling & Non-Overclaim Guardrails: Automatically marks
 *        synthetic test inputs as SYNTHETIC_TEST_FIXTURE__NOT_REAL_QNX_CAPTURE and explicitly
 *        disclaims physical hardware WCET, job completion latency, live video recording, and official scores.
 */

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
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
import { basename, dirname, join, posix, resolve, win32 } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertRunIdMatchesCardSession,
  formatOrderedVisibleScreenCardAscii,
  formatSha12_4,
  parseAndValidateOrderedDisplayCard,
  renderOrderedVisibleScreenCardHtml,
} from './r39-ephemeral-display-card.mjs';

export const R39_WRAPPER_SCHEMA = 'tracegate.r39.host-verify-wrapper.v1';
export const R39_RECEIPT_SCHEMA = 'tracegate.r39.verification-receipt.v1';
export const R38_WRAPPER_SCHEMA = R39_WRAPPER_SCHEMA;
export const R38_RECEIPT_SCHEMA = R39_RECEIPT_SCHEMA;
export const PINNED_NATIVE_GATE_SHA256 =
  '7765b10d78f3876484be09bde3188539d25dc42b0e737a9d6789d49ea165a35f';
export const PINNED_BUDGET_NS = 50000000;
export const PINNED_JOB_COUNT = 8;

const CASE_KINDS = ['normal', 'delay', 'skipped', 'truncated', 'no_ledger'];
const KIND_SLOT_DIGIT = Object.freeze({
  normal: '1',
  delay: '2',
  skipped: '3',
  truncated: '4',
  no_ledger: '5',
});
const EXPECTED_EXIT_BY_VERDICT = Object.freeze({ PASS: 0, FAIL: 1, NOT_EVALUATED: 2 });
const MANIFEST_LINE_RE = /(?:^|\n)SHA(?:2?-)?256\(([^)]+)\)= ([a-f0-9]{64})(?=\r?\n|$)/g;
const KERNEL_ENVELOPE_RE = /^c:0x([0-9a-f]{16}) CPU:(\d{2}) ([A-Z0-9_]+)[ \t]*:(.*)$/i;
const SHORT_HEX_ENVELOPE_RE = /^\s*c:0x([0-9a-f]{1,15})(?![0-9a-f])/i;

export const PROHIBITED_CLAIMS = Object.freeze([
  'NO_PHYSICAL_HARDWARE_WCET_CLAIM',
  'NO_JOB_COMPLETION_LATENCY_CLAIM',
  'NO_LIVE_VIDEO_RECORDING_CLAIM',
  'NO_REENCODED_VIDEO_DETECTION_FROM_FILE_HASH_CLAIM',
  'NO_OFFICIAL_CONTEST_SCORE_CLAIM',
  'NO_UPPER_BIT_ESTIMATION_OR_RECONSTRUCTION',
]);

export function buildScreenBadges({ isSyntheticFixture, isOfflineReference = false }) {
  const originBadge = isSyntheticFixture
    ? '[BADGE: SYNTHETIC DEMO FIXTURE — NO QNX SDK OR RAW CAPTURE]'
    : isOfflineReference
      ? '[BADGE: OFFLINE REFERENCE LEDGER — NO RAW TRACE LOGS ATTACHED]'
      : '[BADGE: QNX 8.0 GUEST EXPORT (QEMU VIRTUAL) — UNATTESTED ORIGIN]';
  return {
    originBadge,
    guestPaneBadge:
      '[BADGE: QNX 8.0 GUEST PANE — UNTOUCHED 64-BIT FULL-WIDTH TIMESTAMPS & SHA]',
    windowsHostPaneBadge:
      '[BADGE: WINDOWS HOST PANE — LOCKED 50ms GATE (7765b10d..a35f) & READ-ONLY VERIFY]',
    scopeAndRecordingBadge:
      '[BADGE: VIRTUAL TARGET ONLY — NO PHYSICAL HW TEST / NO LIVE RECORDING CLAIMED BY TOOL]',
    videoRecordingPerformedByTool: false,
    physicalHardwareTestedByTool: false,
  };
}

export function computeCameraWitnessCode(sessionHex, rawKevSha256, traceOrigSha256) {
  return `TG38-${String(sessionHex ?? '').toLowerCase()}-${String(rawKevSha256 ?? '').slice(0, 6)}-${String(traceOrigSha256 ?? '').slice(0, 6)}`;
}

export function sha256Buf(bufOrStr) {
  return createHash('sha256').update(bufOrStr).digest('hex');
}

function canonicalJsonString(val) {
  if (val === null || typeof val !== 'object') {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((v) => canonicalJsonString(v)).join(',')}]`;
  }
  const keys = Object.keys(val).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonString(val[k])}`).join(',')}}`;
}

export function computeCanonicalObjectSha256(obj) {
  return sha256Buf(canonicalJsonString(obj));
}

/**
 * Splits an exact 16-hex-digit 64-bit cycle timestamp into immutable full-width string components
 * without ever passing through IEEE-754 Number (preserving all 64 bits including > 2^53).
 * Never pads short strings—throws if not exact 16 hex digits.
 */
export function splitFullWidth64Hex(rawHex16) {
  const cleaned = String(rawHex16 ?? '').startsWith('0x')
    ? String(rawHex16).slice(2)
    : String(rawHex16 ?? '');
  if (!/^[0-9a-f]{16}$/i.test(cleaned)) {
    throw new Error(
      `UPPER_BITS_LOST_TRUNCATED_HEX_WIDTH:expected_16_hex_digits_got_${cleaned.length}`,
    );
  }
  const low = cleaned.toLowerCase();
  const big = BigInt(`0x${low}`);
  return {
    hex64: `0x${low}`,
    upper32Hex: `0x${low.slice(0, 8)}`,
    lower32Hex: `0x${low.slice(8, 16)}`,
    dec64: big.toString(10),
  };
}

/**
 * Redacts local host usernames / private directory prefixes for display in receipts & HTML.
 */
export function redactDisplayPath(rawPath, tag = 'READONLY_CAPTURE') {
  const base = basename(String(rawPath ?? '').replace(/[\\/]+$/, '')) || 'case';
  return `<${tag}>/${base}`;
}

function readBoundedBytes(filePath, maxBytes = 8_000_000) {
  const st = lstatSync(filePath);
  if (!st.isFile() || st.size > maxBytes) {
    throw new Error(`Invalid or oversized file: ${basename(filePath)}`);
  }
  const buf = readFileSync(filePath);
  if (buf.length !== st.size) {
    throw new Error(`Concurrent size change on ${basename(filePath)}`);
  }
  return buf;
}

export function verifyPinnedNativeGate(gatePath) {
  const buf = readBoundedBytes(gatePath, 100_000);
  const actualSha = sha256Buf(buf);
  if (actualSha !== PINNED_NATIVE_GATE_SHA256) {
    throw new Error(
      `native-gate.mjs byte-identity violation: expected ${PINNED_NATIVE_GATE_SHA256}, got ${actualSha}`,
    );
  }
  return actualSha;
}

export function parseOpenSslManifest(manifestPath) {
  const txt = readBoundedBytes(manifestPath, 16_384).toString('utf8');
  const entries = [...txt.matchAll(MANIFEST_LINE_RE)].map((m) => [
    m[1].split(/[\\/]/).pop(),
    m[2],
  ]);
  const keys = new Set(entries.map((e) => e[0]));
  if (entries.length === 0 || keys.size !== entries.length) {
    throw new Error(`Malformed manifest structure: ${basename(manifestPath)}`);
  }
  return Object.fromEntries(entries);
}

function findClosingDoubleQuote(str, openIdx) {
  for (let j = openIdx + 1; j < str.length; j += 1) {
    if (str[j] === '\\') {
      j += 1;
    } else if (str[j] === '"') {
      return j;
    }
  }
  return -1;
}

/**
 * Normalizes ONLY QNX traceprinter 1.02 display differences:
 *   1. Unquoted runs of horizontal/continuation whitespace (' ', '\t', '\n') outside balanced "..."
 *      literals -> single ASCII space ' ' (never deleting single spaces between tokens).
 *   2. Leading USREVENT %-18z padding before comma after EVENT:<digits> ("EVENT:160         ,") -> "EVENT:160,".
 */
export function normalizeTraceprinterDisplayBody(rawBody, eventClass = '') {
  let out = '';
  let pendingSpace = false;

  for (let i = 0; i < rawBody.length; i += 1) {
    const ch = rawBody[i];
    if (ch === '"') {
      const closeIdx = findClosingDoubleQuote(rawBody, i);
      if (closeIdx !== -1) {
        if (pendingSpace && out.length > 0) {
          out += ' ';
        }
        pendingSpace = false;
        out += rawBody.slice(i, closeIdx + 1);
        i = closeIdx;
        continue;
      }
    }

    if (ch === ' ' || ch === '\t' || ch === '\n') {
      if (out.length > 0) {
        pendingSpace = true;
      }
    } else {
      if (pendingSpace && out.length > 0) {
        out += ' ';
      }
      pendingSpace = false;
      out += ch;
    }
  }

  const cls = eventClass.toUpperCase();
  if (cls === 'USREVENT' || out.startsWith('EVENT:')) {
    out = out.replace(/^(EVENT:\d+) ,/, '$1,');
  }
  return out;
}

export function splitNormalizedEventNameAndPayload(normBody, eventClass = '') {
  if (!normBody) {
    return { eventName: '', payload: '' };
  }
  const cls = eventClass.toUpperCase();
  if (cls === 'USREVENT' || /^EVENT:\d+(?:,|$)/.test(normBody)) {
    const um = /^(EVENT:\d+)(?:,(?: (.*))?)?$/.exec(normBody);
    if (um) {
      return { eventName: um[1], payload: um[2] ?? '' };
    }
  }
  const intMatch = /^(0x[0-9a-fA-F]+ \(-?\d+\))(?: (.*))?$/.exec(normBody);
  if (intMatch) {
    return { eventName: intMatch[1], payload: intMatch[2] ?? '' };
  }
  const firstSpace = normBody.indexOf(' ');
  if (firstSpace === -1) {
    return { eventName: normBody, payload: '' };
  }
  return {
    eventName: normBody.slice(0, firstSpace),
    payload: normBody.slice(firstSpace + 1),
  };
}

/**
 * Reconstructs ordered kernel events and fails closed immediately if any c:0x timestamp
 * lost upper bits via truncated hex width (< 16 hex digits).
 */
export function reconstructTraceEvents(traceTxt, { requireNoContinuation = false } = {}) {
  if (typeof traceTxt !== 'string' || !traceTxt.endsWith('\n')) {
    return { error: 'UNTOUCHED_TRACE_MISSING_TRAILING_NEWLINE' };
  }
  const lines = traceTxt.split(/\r?\n/);
  if (lines[0] !== 'TRACEPRINTER version 1.02') {
    return { error: 'TRACEPRINTER_VERSION_BANNER_MISMATCH' };
  }

  const headers = {};
  const events = [];
  const buffers = [];
  const controlTimeAnchors = [];
  let inKernel = false;
  let continuationLines = 0;
  let pending = null;

  const finalizePending = () => {
    if (!pending) return;
    const rawJoined = pending.rawParts.join('\n');
    const normalizedBody = normalizeTraceprinterDisplayBody(rawJoined, pending.eventClass);
    const { eventName, payload } = splitNormalizedEventNameAndPayload(
      normalizedBody,
      pending.eventClass,
    );
    if (pending.eventClass === 'CONTROL' && eventName.toUpperCase() === 'BUFFER') {
      const bm = /^sequence = (\d+), num_events = (\d+)$/i.exec(payload);
      if (bm) {
        buffers.push(`${bm[1]}:${bm[2]}`);
      }
    }
    if (pending.eventClass === 'CONTROL' && eventName.toUpperCase() === 'TIME') {
      const tm = /^msb\s*=\s*0x([0-9a-f]+)\s*,\s*lsb\(offset\)\s*=\s*0x([0-9a-f]+)$/i.exec(
        payload,
      );
      if (tm) {
        controlTimeAnchors.push({
          lineNumber: pending.lineNumber,
          envelopeCycleHex: pending.cycleHex,
          msbHex: `0x${tm[1].toLowerCase().padStart(8, '0')}`,
          lsbHex: `0x${tm[2].toLowerCase().padStart(8, '0')}`,
          msbBig: BigInt(`0x${tm[1]}`),
          lsbBig: BigInt(`0x${tm[2]}`) & 0xffffffffn,
        });
      }
    }
    events.push({
      index: events.length,
      lineNumber: pending.lineNumber,
      continuationCount: pending.continuationCount,
      cycleHex: pending.cycleHex,
      cpu: pending.cpu,
      eventClass: pending.eventClass,
      eventName,
      payload,
      normalizedBody,
    });
    pending = null;
  };

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const physLine = idx + 1;

    if (!inKernel) {
      if (line.includes('-- KERNEL EVENTS --')) {
        inKernel = true;
        continue;
      }
      const hm = /^\s*(TRACE_[A-Z0-9_]+)::\s*(.+?)\s*$/.exec(line);
      if (hm) {
        headers[hm[1]] = hm[2];
      }
      continue;
    }

    if (!line.trim()) continue;

    const em = KERNEL_ENVELOPE_RE.exec(line);
    if (em) {
      finalizePending();
      pending = {
        cycleHex: em[1].toLowerCase(),
        cpu: em[2],
        eventClass: em[3].toUpperCase(),
        lineNumber: physLine,
        rawParts: [em[4]],
        continuationCount: 0,
      };
    } else {
      const shortHex = SHORT_HEX_ENVELOPE_RE.exec(line);
      if (shortHex) {
        return {
          error: `UPPER_BITS_LOST_TRUNCATED_HEX_WIDTH_AT_LINE_${physLine}:got_${shortHex[1].length}_hex_digits_expected_16`,
          upperBitLossDetail: {
            failureKind: 'TRUNCATED_TRACE_HEX_WIDTH',
            lineNumber: physLine,
            observedToken: `0x${shortHex[1]}`,
            observedHexDigits: shortHex[1].length,
            expectedHexDigits: 16,
            upperBitsEstimatedOrFilled: false,
          },
        };
      }
      if (/^\s*c:0x/i.test(line)) {
        return { error: `MALFORMED_KERNEL_EVENT_ENVELOPE_AT_LINE_${physLine}` };
      }
      if (requireNoContinuation) {
        return { error: `UNEXPECTED_WRAPPED_LINE_IN_NOWRAP_FORMAT_Z_AT_LINE_${physLine}` };
      }
      if (!pending) {
        return { error: `ORPHAN_CONTINUATION_LINE_BEFORE_FIRST_EVENT_AT_LINE_${physLine}` };
      }
      pending.rawParts.push(line);
      pending.continuationCount += 1;
      continuationLines += 1;
    }
  }

  finalizePending();

  if (!inKernel) {
    return { error: 'MISSING_KERNEL_EVENTS_SECTION_BANNER' };
  }

  return {
    headers,
    events,
    buffers,
    controlTimeAnchors,
    continuationLines,
  };
}

/**
 * R36 Fail-Closed Full-Width 64-Bit Upper-Bit Integrity Verifier.
 * Detects and closes immediately on ANY upper-bit ([63:32]) loss without EVER estimating,
 * borrowing, carrying, or filling missing upper bits:
 *   1) Short hex width (< 16 hex digits) in trace c:0x... or ledger.original JOB rows,
 *   2) Cross-format upper-32-bit zeroing/divergence while lower-32-bit matches,
 *   3) Trace event upper32 == 0 against active CONTROL :TIME msb > 0,
 *   4) Lost upper-32-bit rollover carry on single-CPU trace stream or ledger stream
 *      (backward jump >= 2^31 cycles),
 *   5) Cross-channel upper32 zeroing between userspace ledger.original and kernel trace events.
 */
export function verifyFullWidth64BitTimestampIntegrity({
  planObj,
  ledgerOriginalTxt,
  traceOriginalTxt,
  formatZNowrapTxt = null,
}) {
  const sOrig = reconstructTraceEvents(traceOriginalTxt, { requireNoContinuation: false });
  if (sOrig.error) {
    return {
      ok: false,
      errorCode: sOrig.error,
      upperBitsEstimatedOrFilled: false,
      detail: sOrig.upperBitLossDetail ?? { reason: sOrig.error },
    };
  }

  let sNowrap = null;
  if (formatZNowrapTxt !== null) {
    sNowrap = reconstructTraceEvents(formatZNowrapTxt, { requireNoContinuation: true });
    if (sNowrap.error) {
      return {
        ok: false,
        errorCode: sNowrap.error,
        upperBitsEstimatedOrFilled: false,
        detail: sNowrap.upperBitLossDetail ?? { reason: sNowrap.error },
      };
    }

    const minLen = Math.min(sOrig.events.length, sNowrap.events.length);
    for (let i = 0; i < minLen; i += 1) {
      const a = sOrig.events[i];
      const b = sNowrap.events[i];
      const aUp = a.cycleHex.slice(0, 8);
      const bUp = b.cycleHex.slice(0, 8);
      if (aUp !== bUp) {
        return {
          ok: false,
          errorCode: `CROSS_FORMAT_UPPER_32_BITS_LOST_OR_DIVERGED_AT_EVENT_${i}`,
          upperBitsEstimatedOrFilled: false,
          detail: {
            failureKind: 'CROSS_FORMAT_UPPER32_MISMATCH',
            eventIndex: i,
            origLine: a.lineNumber,
            nowrapLine: b.lineNumber,
            origHex64: `0x${a.cycleHex}`,
            nowrapHex64: `0x${b.cycleHex}`,
            origUpper32: `0x${aUp}`,
            nowrapUpper32: `0x${bUp}`,
          },
        };
      }
    }
  }

  const checkSingleStreamUpperBits = (parsed, label) => {
    let activeCtrl = null;
    const prevByCpu = new Map();

    for (const ev of parsed.events) {
      const evBig = BigInt(`0x${ev.cycleHex}`);
      const evUpper = evBig >> 32n;

      if (ev.eventClass === 'CONTROL' && ev.eventName.toUpperCase() === 'TIME') {
        const tm = /^msb\s*=\s*0x([0-9a-f]+)\s*,\s*lsb\(offset\)\s*=\s*0x([0-9a-f]+)$/i.exec(
          ev.payload,
        );
        if (tm) {
          const msb = BigInt(`0x${tm[1]}`);
          const lsb = BigInt(`0x${tm[2]}`) & 0xffffffffn;
          const ctrlFull = (msb << 32n) | lsb;
          if (msb > 0n && evUpper === 0n) {
            return {
              ok: false,
              errorCode: `UPPER_32_BITS_LOST_VS_CONTROL_TIME_MSB:${label}:line_${ev.lineNumber}`,
              upperBitsEstimatedOrFilled: false,
              detail: {
                failureKind: 'CONTROL_TIME_ENVELOPE_UPPER32_ZEROED',
                stream: label,
                lineNumber: ev.lineNumber,
                controlTimeMsbHex: `0x${msb.toString(16).padStart(8, '0')}`,
                observedEnvelopeHex64: `0x${ev.cycleHex}`,
              },
            };
          }
          activeCtrl = { msb, lsb, ctrlFull, lineNumber: ev.lineNumber };
        }
      }

      if (
        activeCtrl &&
        activeCtrl.msb > 0n &&
        evUpper === 0n &&
        activeCtrl.ctrlFull > evBig &&
        activeCtrl.ctrlFull - evBig > 0x01000000n
      ) {
        return {
          ok: false,
          errorCode: `UPPER_32_BITS_LOST_VS_CONTROL_TIME_MSB:${label}:line_${ev.lineNumber}`,
          upperBitsEstimatedOrFilled: false,
          detail: {
            failureKind: 'EVENT_UPPER32_ZEROED_AFTER_NONZERO_CONTROL_TIME_MSB',
            stream: label,
            lineNumber: ev.lineNumber,
            controlTimeLine: activeCtrl.lineNumber,
            controlTimeMsbHex: `0x${activeCtrl.msb.toString(16).padStart(8, '0')}`,
            observedEventHex64: `0x${ev.cycleHex}`,
          },
        };
      }

      const prev = prevByCpu.get(ev.cpu);
      if (prev && prev.val > evBig && prev.val - evBig >= 0x80000000n) {
        return {
          ok: false,
          errorCode: `UPPER_32_BIT_CARRY_LOST_ON_ROLLOVER:${label}:line_${ev.lineNumber}`,
          upperBitsEstimatedOrFilled: false,
          detail: {
            failureKind: 'LOST_UPPER32_ROLLOVER_CARRY',
            stream: label,
            cpu: ev.cpu,
            prevLine: prev.lineNumber,
            prevHex64: `0x${prev.cycleHex}`,
            currLine: ev.lineNumber,
            currHex64: `0x${ev.cycleHex}`,
          },
        };
      }
      prevByCpu.set(ev.cpu, { val: evBig, cycleHex: ev.cycleHex, lineNumber: ev.lineNumber });
    }
    return { ok: true };
  };

  const origStreamRes = checkSingleStreamUpperBits(sOrig, 'trace.original');
  if (!origStreamRes.ok) return origStreamRes;
  if (sNowrap) {
    const nwStreamRes = checkSingleStreamUpperBits(sNowrap, 'format-z.nowrap');
    if (!nwStreamRes.ok) return nwStreamRes;
  }

  if (typeof ledgerOriginalTxt !== 'string' || !ledgerOriginalTxt.endsWith('\n')) {
    return {
      ok: false,
      errorCode: 'UNTOUCHED_LEDGER_MISSING_OR_MALFORMED',
      upperBitsEstimatedOrFilled: false,
      detail: { failureKind: 'LEDGER_MALFORMED' },
    };
  }

  const lRows = ledgerOriginalTxt.trimEnd().split('\n');
  const head = lRows.shift() ?? '';
  const foot = lRows.pop() ?? '';
  const headMatch = /^TG9 (QNX8|LINUX_FIXTURE) ([1-7][0-9a-f]{7}) (\d+) (\d+) (\d+) (\d+)$/.exec(
    head,
  );
  if (!headMatch || !foot.startsWith('END ')) {
    return {
      ok: false,
      errorCode: 'LEDGER_HEADER_FOOTER_OR_SESSION_MISMATCH',
      upperBitsEstimatedOrFilled: false,
      detail: { failureKind: 'LEDGER_STRUCTURE_INVALID' },
    };
  }

  const ledgerTsValues = [];
  let prevLedgerVal = null;
  for (let i = 0; i < lRows.length; i += 1) {
    const row = lRows[i];
    const shortJob = /^JOB (\d+) ([0-9a-f]+) (START|SKIP) ([0-9a-f]+)$/i.exec(row);
    if (!shortJob) {
      return {
        ok: false,
        errorCode: `LEDGER_JOB_ROW_INVALID_${i + 1}`,
        upperBitsEstimatedOrFilled: false,
        detail: { rowIndex: i + 1 },
      };
    }
    if (shortJob[2].length !== 16 || shortJob[4].length !== 16) {
      return {
        ok: false,
        errorCode: `UPPER_BITS_LOST_LEDGER_TRUNCATED_HEX_WIDTH_JOB_${i + 1}`,
        upperBitsEstimatedOrFilled: false,
        detail: {
          failureKind: 'TRUNCATED_LEDGER_HEX_WIDTH',
          job: i + 1,
          releaseHexLen: shortJob[2].length,
          firstWorkHexLen: shortJob[4].length,
          expectedHexDigits: 16,
        },
      };
    }
    const relVal = BigInt(`0x${shortJob[2]}`);
    const firstVal = BigInt(`0x${shortJob[4]}`);
    if (
      (prevLedgerVal !== null && prevLedgerVal > relVal && prevLedgerVal - relVal >= 0x80000000n) ||
      (relVal > firstVal && relVal - firstVal >= 0x80000000n)
    ) {
      return {
        ok: false,
        errorCode: `UPPER_32_BIT_CARRY_LOST_IN_LEDGER_JOB_${i + 1}`,
        upperBitsEstimatedOrFilled: false,
        detail: {
          failureKind: 'LEDGER_LOST_ROLLOVER_CARRY',
          job: i + 1,
          releaseHex64: `0x${shortJob[2].toLowerCase()}`,
          firstWorkHex64: `0x${shortJob[4].toLowerCase()}`,
        },
      };
    }
    prevLedgerVal = firstVal;
    ledgerTsValues.push(relVal, firstVal);
  }

  const sessionHex = planObj?.session ?? headMatch[2];
  const sessionBig = BigInt(`0x${sessionHex}`);
  const pidStr = headMatch[3];

  const sessionTraceEvents = sOrig.events.filter((ev) => {
    if (ev.eventClass === 'PROCESS' && ev.eventName === 'PROCCREATE_NAME') {
      return new RegExp(`\\bpid:${pidStr}\\b`).test(ev.payload);
    }
    if (ev.eventClass === 'USREVENT' && /^EVENT:16[0-4]$/.test(ev.eventName)) {
      const dm = /^d0:(0x[0-9a-f]+|\d+)\s+d1:(0x[0-9a-f]+|\d+)$/i.exec(ev.payload);
      return dm ? BigInt(dm[1]) === sessionBig : false;
    }
    return false;
  });

  if (ledgerTsValues.length > 0 && sessionTraceEvents.length > 0) {
    const ledgerMin = ledgerTsValues.reduce((a, b) => (a < b ? a : b));
    const ledgerMax = ledgerTsValues.reduce((a, b) => (a > b ? a : b));
    const traceVals = sessionTraceEvents.map((e) => BigInt(`0x${e.cycleHex}`));
    const traceMin = traceVals.reduce((a, b) => (a < b ? a : b));
    const traceMax = traceVals.reduce((a, b) => (a > b ? a : b));

    const ledgerMaxUpper = ledgerMax >> 32n;
    const ledgerMinUpper = ledgerMin >> 32n;
    const traceMaxUpper = traceMax >> 32n;
    const traceMinUpper = traceMin >> 32n;

    if (
      (ledgerMaxUpper > 0n && traceMaxUpper === 0n) ||
      (ledgerMinUpper > 0n && traceMinUpper === 0n && ledgerMin - traceMin > 0x01000000n)
    ) {
      return {
        ok: false,
        errorCode: 'TRACE_UPPER_32_BITS_LOST_ZEROED_VS_LEDGER',
        upperBitsEstimatedOrFilled: false,
        detail: {
          failureKind: 'TRACE_UPPER32_ZEROED_AGAINST_NONZERO_LEDGER',
          ledgerSampleHex64: `0x${ledgerMin.toString(16).padStart(16, '0')}`,
          ledgerUpper32Hex: `0x${ledgerMinUpper.toString(16).padStart(8, '0')}`,
          traceSampleHex64: `0x${traceMin.toString(16).padStart(16, '0')}`,
          traceUpper32Hex: `0x${traceMinUpper.toString(16).padStart(8, '0')}`,
          note: 'Upper 32 bits in kernel trace are zeroed while userspace ledger has non-zero upper 32 bits; fail-closed without borrowing ledger upper32.',
        },
      };
    }

    if (
      (traceMaxUpper > 0n && ledgerMaxUpper === 0n) ||
      (traceMinUpper > 0n && ledgerMinUpper === 0n && traceMin - ledgerMax > 0x01000000n)
    ) {
      return {
        ok: false,
        errorCode: 'LEDGER_UPPER_32_BITS_LOST_ZEROED_VS_TRACE',
        upperBitsEstimatedOrFilled: false,
        detail: {
          failureKind: 'LEDGER_UPPER32_ZEROED_AGAINST_NONZERO_TRACE',
          traceSampleHex64: `0x${traceMin.toString(16).padStart(16, '0')}`,
          traceUpper32Hex: `0x${traceMinUpper.toString(16).padStart(8, '0')}`,
          ledgerSampleHex64: `0x${ledgerMin.toString(16).padStart(16, '0')}`,
          ledgerUpper32Hex: `0x${ledgerMinUpper.toString(16).padStart(8, '0')}`,
          note: 'Upper 32 bits in userspace ledger are zeroed while kernel trace has non-zero upper 32 bits; fail-closed without borrowing trace upper32.',
        },
      };
    }
  }

  return {
    ok: true,
    status: 'PASS_FULL_WIDTH_64BIT_INTACT',
    upperBitsEstimatedOrFilled: false,
    checkedTraceOriginalEventsCount: sOrig.events.length,
    checkedFormatZEventsCount: sNowrap ? sNowrap.events.length : null,
    checkedLedgerTimestampsCount: ledgerTsValues.length,
    controlTimeAnchorsCount: sOrig.controlTimeAnchors.length,
  };
}

/**
 * Split A (R34/R36 Full-Event Name + Payload Anti-Circularity Front-End).
 */
export function verifySameOriginDualTraces(
  traceOriginalTxt,
  formatZNowrapTxt,
  { requireWrappedContinuation = true } = {},
) {
  const sOrig = reconstructTraceEvents(traceOriginalTxt, { requireNoContinuation: false });
  if (sOrig.error) {
    return { ok: false, reason: sOrig.error };
  }
  const sNowrap = reconstructTraceEvents(formatZNowrapTxt, { requireNoContinuation: true });
  if (sNowrap.error) {
    return { ok: false, reason: sNowrap.error };
  }

  const hKeysOrig = Object.keys(sOrig.headers).sort();
  const hKeysNowrap = Object.keys(sNowrap.headers).sort();
  if (
    hKeysOrig.length < 4 ||
    JSON.stringify(hKeysOrig) !== JSON.stringify(hKeysNowrap) ||
    hKeysOrig.some((k) => sOrig.headers[k] !== sNowrap.headers[k])
  ) {
    return { ok: false, reason: 'CROSS_FORMAT_HEADER_ORIGIN_MISMATCH' };
  }

  if (
    sOrig.events.length === 0 ||
    (requireWrappedContinuation && sOrig.continuationLines === 0)
  ) {
    return { ok: false, reason: 'WRAPPED_DEFAULT_MISSING_CONTINUATION_STRUCTURE' };
  }

  if (
    sOrig.events.length !== sNowrap.events.length ||
    JSON.stringify(sOrig.buffers) !== JSON.stringify(sNowrap.buffers)
  ) {
    return {
      ok: false,
      reason: 'CROSS_FORMAT_EVENT_COUNT_OR_BUFFER_ORIGIN_MISMATCH',
      origEventCount: sOrig.events.length,
      nowrapEventCount: sNowrap.events.length,
    };
  }

  for (let i = 0; i < sOrig.events.length; i += 1) {
    const a = sOrig.events[i];
    const b = sNowrap.events[i];

    if (a.cycleHex !== b.cycleHex || a.cpu !== b.cpu || a.eventClass !== b.eventClass) {
      return {
        ok: false,
        reason: `CROSS_FORMAT_EVENT_STREAM_DIVERGENCE_AT_${i}`,
        mismatch: {
          kind: 'ENVELOPE',
          eventIndex: i,
          origLine: a.lineNumber,
          nowrapLine: b.lineNumber,
          origEnvelope: `c:0x${a.cycleHex} CPU:${a.cpu} ${a.eventClass}`,
          nowrapEnvelope: `c:0x${b.cycleHex} CPU:${b.cpu} ${b.eventClass}`,
        },
      };
    }

    if (a.eventName !== b.eventName) {
      return {
        ok: false,
        reason: `CROSS_FORMAT_EVENT_NAME_MISMATCH_AT_${i}`,
        mismatch: {
          kind: 'EVENT_NAME',
          eventIndex: i,
          origLine: a.lineNumber,
          nowrapLine: b.lineNumber,
          cycleHex: `0x${a.cycleHex}`,
          cpu: a.cpu,
          eventClass: a.eventClass,
          origEventName: a.eventName,
          nowrapEventName: b.eventName,
        },
      };
    }

    if (a.payload !== b.payload || a.normalizedBody !== b.normalizedBody) {
      return {
        ok: false,
        reason: `CROSS_FORMAT_EVENT_PAYLOAD_MISMATCH_AT_${i}`,
        mismatch: {
          kind: 'EVENT_PAYLOAD',
          eventIndex: i,
          origLine: a.lineNumber,
          nowrapLine: b.lineNumber,
          cycleHex: `0x${a.cycleHex}`,
          cpu: a.cpu,
          eventClass: a.eventClass,
          eventName: a.eventName,
          origPayload: a.payload,
          nowrapPayload: b.payload,
          origNormalizedBody: a.normalizedBody,
          nowrapNormalizedBody: b.normalizedBody,
        },
      };
    }
  }

  return {
    ok: true,
    totalKernelEnvelopesMatched: sOrig.events.length,
    totalReconstructedEventsMatched: sOrig.events.length,
    wrappedContinuationLinesObserved: sOrig.continuationLines,
    bufferCount: sOrig.buffers.length,
    rateHz: Number(sOrig.headers.TRACE_CYCLES_PER_SEC),
  };
}

/**
 * Split B (Anti-Circularity): Reconciles untouched userspace ledger.original against plan.json
 * and reconstructed kernel trace events (works on either format-z.nowrap or wrapped trace.original).
 */
export function verifyIndependentLedgerRelation(planObj, ledgerOriginalTxt, traceTxt) {
  if (
    !planObj ||
    planObj.count !== PINNED_JOB_COUNT ||
    planObj.budgetNs !== PINNED_BUDGET_NS ||
    !/^[1-7][0-9a-f]{7}$/.test(planObj.session ?? '')
  ) {
    return { ok: false, reason: 'CANONICAL_50MS_PLAN_CONTRACT_VIOLATION' };
  }
  if (!ledgerOriginalTxt.endsWith('\n') || ledgerOriginalTxt.includes('\r')) {
    return { ok: false, reason: 'UNTOUCHED_LEDGER_MALFORMED_NEWLINES' };
  }
  const rows = ledgerOriginalTxt.trimEnd().split('\n');
  const head = /^TG9 QNX8 ([1-7][0-9a-f]{7}) ([1-9]\d*) ([1-9]\d*) ([1-9]\d*) ([1-9]\d*)$/.exec(
    rows.shift() ?? '',
  );
  const foot = rows.pop();
  if (
    !head ||
    head[1] !== planObj.session ||
    Number(head[5]) !== planObj.count ||
    head[3] === head[4] ||
    foot !== `END ${planObj.session} ${planObj.count}` ||
    rows.length !== planObj.count
  ) {
    return { ok: false, reason: 'LEDGER_HEADER_FOOTER_OR_SESSION_MISMATCH' };
  }

  const pid = head[2];
  const releaserTid = Number(head[3]);
  const workerTid = Number(head[4]);
  const sessionVal = BigInt(`0x${planObj.session}`);

  const parsed = reconstructTraceEvents(traceTxt, { requireNoContinuation: false });
  if (parsed.error) {
    return { ok: false, reason: parsed.error };
  }

  const procMatches = parsed.events
    .filter((ev) => ev.eventClass === 'PROCESS' && ev.eventName === 'PROCCREATE_NAME')
    .map((ev) => /^ppid:\d+ pid:(\d+) name:(?:\.\/)?tracegate-workload$/i.exec(ev.payload))
    .filter(Boolean)
    .map((m) => m[1]);

  if (procMatches.length !== 1 || procMatches[0] !== pid) {
    return { ok: false, reason: 'LEDGER_PID_DOES_NOT_MATCH_KERNEL_PROCCREATE' };
  }

  const sessionMarks = parsed.events
    .filter((ev) => ev.cpu === '00' && ev.eventClass === 'USREVENT' && /^EVENT:16[0-4]$/.test(ev.eventName))
    .map((ev) => {
      const dm = /^d0:(0x[0-9a-f]+|[0-9]+)\s+d1:(0x[0-9a-f]+|[0-9]+)$/i.exec(ev.payload);
      if (!dm || BigInt(dm[1]) !== sessionVal) return null;
      return {
        t: BigInt(`0x${ev.cycleHex}`),
        cycleHex: ev.cycleHex,
        code: Number(ev.eventName.slice(6)),
        job: Number(BigInt(dm[2])),
        lineNumber: ev.lineNumber,
      };
    })
    .filter(Boolean);

  if (
    sessionMarks.length !== planObj.count * 2 + 2 ||
    sessionMarks[0].code !== 160 ||
    sessionMarks.at(-1).code !== 163
  ) {
    return { ok: false, reason: 'KERNEL_SESSION_MARKERS_160_164_MISMATCH_WITH_LEDGER' };
  }

  const ledgerJobs = [];
  for (let i = 0; i < rows.length; i += 1) {
    const jm = /^JOB (\d+) ([0-9a-f]{16}) (START|SKIP) ([0-9a-f]{16})$/.exec(rows[i]);
    if (!jm || Number(jm[1]) !== i + 1) {
      return { ok: false, reason: `LEDGER_JOB_ROW_INVALID_${i + 1}` };
    }
    const rel = BigInt(`0x${jm[2]}`);
    const first = BigInt(`0x${jm[4]}`);
    const mRelease = sessionMarks[1 + i * 2];
    const mConfirm = sessionMarks[2 + i * 2];
    const expectedCode = jm[3] === 'START' ? 162 : 164;
    if (
      mRelease.code !== 161 ||
      mConfirm.code !== expectedCode ||
      !(rel <= mRelease.t && mRelease.t <= first && first <= mConfirm.t)
    ) {
      return { ok: false, reason: `USERSPACE_KERNEL_CLOCK_SANDWICH_BROKEN_JOB_${i + 1}` };
    }
    ledgerJobs.push({
      job: i + 1,
      release: rel,
      releaseHex16: jm[2].toLowerCase(),
      first,
      firstHex16: jm[4].toLowerCase(),
      kind: jm[3],
    });
  }

  return {
    ok: true,
    session: planObj.session,
    pid: Number(pid),
    releaserTid,
    workerTid,
    ledgerJobs,
    sessionMarks,
  };
}

function cyclesToReferenceNs(cyclesStr, rateHz) {
  if (cyclesStr === null || cyclesStr === undefined) return null;
  const c = BigInt(cyclesStr);
  const r = BigInt(rateHz);
  return Number((c * 1000000000n + r / 2n) / r);
}

function detectSyntheticEvidence(rawBuf, ledgerTxt, traceTxt, explicitFlag = false) {
  if (explicitFlag) return true;
  const rawHead = rawBuf.subarray(0, 64).toString('utf8');
  if (rawHead.startsWith('SYNTHETIC_KEV_')) return true;
  if (/^TG9 LINUX_FIXTURE\b/.test(ledgerTxt)) return true;
  if (/TRACE_SYSNAME::\s*LINUX_FIXTURE\b/.test(traceTxt)) return true;
  return false;
}

/**
 * Extracts Guest Original Full-Width 64-Bit timestamps across ledger.original and untouched kernel
 * trace(s), keeping guest raw evidence strictly separate from Windows host cycle-delta calculations.
 */
function extractGuestOriginalFullWidthEvidence({
  manifestFileLabel,
  declaredGuestSha256,
  ledgerCheck,
  parsedOrig,
  parsedNowrap,
}) {
  const pidStr = String(ledgerCheck.pid);
  const workerTidStr = String(ledgerCheck.workerTid);

  const workerEventsIn = (parsed) => {
    if (!parsed) return [];
    return parsed.events.filter(
      (ev) =>
        ev.cpu === '00' &&
        ev.eventClass === 'THREAD' &&
        ev.payload === `pid:${pidStr} tid:${workerTidStr}`,
    );
  };

  const marksIn = (parsed, sessionHex) => {
    if (!parsed) return [];
    const sBig = BigInt(`0x${sessionHex}`);
    return parsed.events
      .filter((ev) => ev.cpu === '00' && ev.eventClass === 'USREVENT' && /^EVENT:16[0-4]$/.test(ev.eventName))
      .filter((ev) => {
        const dm = /^d0:(0x[0-9a-f]+|[0-9]+)\s+d1:(0x[0-9a-f]+|[0-9]+)$/i.exec(ev.payload);
        return dm && BigInt(dm[1]) === sBig;
      });
  };

  const origMarks = marksIn(parsedOrig, ledgerCheck.session);
  const nwMarks = marksIn(parsedNowrap, ledgerCheck.session);
  const origWorker = workerEventsIn(parsedOrig);
  const nwWorker = workerEventsIn(parsedNowrap);

  const beginOrig = origMarks[0];
  const endOrig = origMarks.at(-1);
  const beginNw = nwMarks[0] ?? null;
  const endNw = nwMarks.at(-1) ?? null;

  const perJobKernelEvents = [];
  let lastBoundaryOrigLine = beginOrig.lineNumber;
  let lastBoundaryNwLine = beginNw ? beginNw.lineNumber : null;

  for (let i = 0; i < ledgerCheck.ledgerJobs.length; i += 1) {
    const item = ledgerCheck.ledgerJobs[i];
    const m161Orig = origMarks[1 + i * 2];
    const mConfOrig = origMarks[2 + i * 2];
    const m161Nw = nwMarks[1 + i * 2] ?? null;
    const mConfNw = nwMarks[2 + i * 2] ?? null;

    const blockedOrig = origWorker
      .filter((e) => e.lineNumber > lastBoundaryOrigLine && e.lineNumber < m161Orig.lineNumber)
      .at(-1);
    const blockedNw =
      nwWorker.length > 0 && lastBoundaryNwLine !== null && m161Nw
        ? nwWorker
            .filter((e) => e.lineNumber > lastBoundaryNwLine && e.lineNumber < m161Nw.lineNumber)
            .at(-1)
        : null;

    const inWinOrig = origWorker.filter(
      (e) => e.lineNumber > m161Orig.lineNumber && e.lineNumber < mConfOrig.lineNumber,
    );
    const inWinNw =
      nwWorker.length > 0 && m161Nw && mConfNw
        ? nwWorker.filter(
            (e) => e.lineNumber > m161Nw.lineNumber && e.lineNumber < mConfNw.lineNumber,
          )
        : [];

    const readyOrig = inWinOrig.find((e) => e.eventName === 'THREADY') ?? null;
    const runOrig = inWinOrig.find((e) => e.eventName === 'THRUNNING') ?? null;
    const readyNw = inWinNw.find((e) => e.eventName === 'THREADY') ?? null;
    const runNw = inWinNw.find((e) => e.eventName === 'THRUNNING') ?? null;

    perJobKernelEvents.push({
      job: item.job,
      ledgerKind: item.kind,
      lastBlockedThsem: blockedOrig
        ? {
            origLine: blockedOrig.lineNumber,
            nowrapLine: blockedNw?.lineNumber ?? null,
            ts: splitFullWidth64Hex(blockedOrig.cycleHex),
          }
        : null,
      marker161Release: {
        origLine: m161Orig.lineNumber,
        nowrapLine: m161Nw?.lineNumber ?? null,
        ts: splitFullWidth64Hex(m161Orig.cycleHex),
      },
      firstThready: readyOrig
        ? {
            origLine: readyOrig.lineNumber,
            nowrapLine: readyNw?.lineNumber ?? null,
            ts: splitFullWidth64Hex(readyOrig.cycleHex),
          }
        : null,
      firstThrunning: runOrig
        ? {
            origLine: runOrig.lineNumber,
            nowrapLine: runNw?.lineNumber ?? null,
            ts: splitFullWidth64Hex(runOrig.cycleHex),
          }
        : null,
      markerConfirm162Or164: {
        code: Number(mConfOrig.eventName.slice(6)),
        origLine: mConfOrig.lineNumber,
        nowrapLine: mConfNw?.lineNumber ?? null,
        ts: splitFullWidth64Hex(mConfOrig.cycleHex),
      },
    });

    lastBoundaryOrigLine = mConfOrig.lineNumber;
    lastBoundaryNwLine = mConfNw ? mConfNw.lineNumber : null;
  }

  return {
    guestManifestFile: manifestFileLabel,
    declaredGuestSha256,
    traceHeader: {
      sysname: parsedOrig.headers.TRACE_SYSNAME ?? null,
      sysRelease: parsedOrig.headers.TRACE_SYS_RELEASE ?? null,
      cpuNum: parsedOrig.headers.TRACE_CPU_NUM ?? null,
      cyclesPerSec: parsedOrig.headers.TRACE_CYCLES_PER_SEC ?? null,
      bootDate: parsedOrig.headers.TRACE_BOOT_DATE ?? null,
      traceFileBasename: parsedOrig.headers.TRACE_FILE_NAME
        ? basename(parsedOrig.headers.TRACE_FILE_NAME.replace(/\\/g, '/'))
        : null,
    },
    controlTimeAnchors: parsedOrig.controlTimeAnchors.map((ct) => ({
      origLine: ct.lineNumber,
      msbHex: ct.msbHex,
      lsbHex: ct.lsbHex,
      envelopeTs: splitFullWidth64Hex(ct.envelopeCycleHex),
    })),
    userspaceLedgerFullWidth: {
      session: ledgerCheck.session,
      pid: ledgerCheck.pid,
      releaserTid: ledgerCheck.releaserTid,
      workerTid: ledgerCheck.workerTid,
      plannedJobs: ledgerCheck.ledgerJobs.length,
      jobs: ledgerCheck.ledgerJobs.map((j) => ({
        job: j.job,
        kind: j.kind,
        releaseTs: splitFullWidth64Hex(j.releaseHex16),
        firstWorkTs: splitFullWidth64Hex(j.firstHex16),
      })),
    },
    kernelTraceFullWidth: {
      sessionBegin160: {
        origLine: beginOrig.lineNumber,
        nowrapLine: beginNw?.lineNumber ?? null,
        ts: splitFullWidth64Hex(beginOrig.cycleHex),
      },
      sessionEnd163: {
        origLine: endOrig.lineNumber,
        nowrapLine: endNw?.lineNumber ?? null,
        ts: splitFullWidth64Hex(endOrig.cycleHex),
      },
      perJobKernelEvents,
    },
  };
}

/**
 * R36 Single-Capture Read-Only Receipt & Guest/Host Comparison Builder.
 * Never modifies capture folders. If upper bits are lost on Windows, closes immediately with
 * an error (never estimating or filling missing upper bits).
 */
export function buildSingleCaptureReceipt({
  gatePath,
  caseDir,
  nowrapDir = null,
  guestManifestPath = null,
  displayCardPath = null,
  requireVisibleDisplayCard = false,
  tempContrasts = ['truncated', 'no_ledger'],
  forceSyntheticLabel = false,
  allowErrorReceiptObject = false,
}) {
  const resolvedGatePath = resolve(gatePath);
  const gateSha256 = verifyPinnedNativeGate(resolvedGatePath);
  const resolvedCaseDir = resolve(caseDir);
  const resolvedNowrapDir = nowrapDir ? resolve(nowrapDir) : resolvedCaseDir;

  if (!existsSync(resolvedCaseDir) || !lstatSync(resolvedCaseDir).isDirectory()) {
    throw new Error(`Missing single-case directory: ${redactDisplayPath(resolvedCaseDir)}`);
  }

  const preCaseListing = readdirSync(resolvedCaseDir).sort().join('\0');
  const preNowrapListing = readdirSync(resolvedNowrapDir).sort().join('\0');

  const manifestToRead = guestManifestPath
    ? resolve(guestManifestPath)
    : existsSync(join(resolvedCaseDir, 'manifest.sha256'))
      ? join(resolvedCaseDir, 'manifest.sha256')
      : join(resolvedCaseDir, 'native-sha256.txt');

  if (!existsSync(manifestToRead)) {
    throw new Error(`Missing guest SHA-256 manifest in ${redactDisplayPath(resolvedCaseDir)}`);
  }

  const guestManifest = parseOpenSslManifest(manifestToRead);
  const nowrapManifest =
    nowrapDir && existsSync(join(resolvedNowrapDir, 'lineage.txt'))
      ? parseOpenSslManifest(join(resolvedNowrapDir, 'lineage.txt'))
      : null;

  const baseRequired = ['raw.kev', 'plan.json', 'ledger.original', 'trace.original'];
  for (const req of baseRequired) {
    if (!guestManifest[req]) {
      throw new Error(`MANIFEST_MISSING_REQUIRED_ENTRY:${req}`);
    }
    if (!existsSync(join(resolvedCaseDir, req))) {
      throw new Error(`MISSING_CAPTURE_ARTIFACT:${req}`);
    }
  }

  const hasFormatZ =
    Boolean(guestManifest['format-z.nowrap']) ||
    Boolean(nowrapManifest?.['format-z.nowrap']) ||
    existsSync(join(resolvedNowrapDir, 'format-z.nowrap'));

  if (hasFormatZ && !existsSync(join(resolvedNowrapDir, 'format-z.nowrap'))) {
    throw new Error('MISSING_MANIFEST_DECLARED_ARTIFACT:format-z.nowrap');
  }

  const rawBuf = readBoundedBytes(join(resolvedCaseDir, 'raw.kev'));
  const planBuf = readBoundedBytes(join(resolvedCaseDir, 'plan.json'), 4096);
  const ledgerBuf = readBoundedBytes(join(resolvedCaseDir, 'ledger.original'), 64000);
  const traceOrigBuf = readBoundedBytes(join(resolvedCaseDir, 'trace.original'));
  const formatZBuf = hasFormatZ
    ? readBoundedBytes(join(resolvedNowrapDir, 'format-z.nowrap'))
    : null;

  const hostShas = {
    'raw.kev': sha256Buf(rawBuf),
    'plan.json': sha256Buf(planBuf),
    'ledger.original': sha256Buf(ledgerBuf),
    'trace.original': sha256Buf(traceOrigBuf),
    ...(formatZBuf ? { 'format-z.nowrap': sha256Buf(formatZBuf) } : {}),
  };

  const expectedGuestShas = {
    'raw.kev': guestManifest['raw.kev'],
    'plan.json': guestManifest['plan.json'],
    'ledger.original': guestManifest['ledger.original'],
    'trace.original': guestManifest['trace.original'],
    ...(hasFormatZ
      ? {
          'format-z.nowrap':
            nowrapManifest?.['format-z.nowrap'] ?? guestManifest['format-z.nowrap'] ?? null,
        }
      : {}),
  };

  const continuityEntries = {};
  for (const k of Object.keys(hostShas)) {
    const exp = expectedGuestShas[k];
    const act = hostShas[k];
    continuityEntries[k] = {
      guestSha256: exp,
      hostRecomputedSha256: act,
      match: Boolean(exp && exp === act),
    };
    if (!exp || exp !== act) {
      throw new Error(`GUEST_HOST_SHA256_MISMATCH:${k}`);
    }
  }
  if (nowrapManifest && nowrapManifest['raw.kev'] !== guestManifest['raw.kev']) {
    throw new Error('SOURCE_PAIRING_MANIFEST_MISMATCH:raw.kev');
  }

  const planObj = JSON.parse(planBuf.toString('utf8'));
  const ledgerTxt = ledgerBuf.toString('utf8');
  const traceOrigTxt = traceOrigBuf.toString('utf8');
  const formatZTxt = formatZBuf ? formatZBuf.toString('utf8') : null;

  const isSynthetic = detectSyntheticEvidence(rawBuf, ledgerTxt, traceOrigTxt, forceSyntheticLabel);
  const provenanceClass = isSynthetic
    ? 'SYNTHETIC_TEST_FIXTURE__NOT_REAL_QNX_CAPTURE'
    : 'LOCAL_USER_SUPPLIED_QNX8_EXPORT__ORIGIN_NOT_ATTESTED';

  const candidateDisplayCardPath = displayCardPath
    ? resolve(displayCardPath)
    : existsSync(join(resolvedCaseDir, 'ephemeral-display-card.txt'))
      ? join(resolvedCaseDir, 'ephemeral-display-card.txt')
      : null;

  if (requireVisibleDisplayCard && (!candidateDisplayCardPath || !existsSync(candidateDisplayCardPath))) {
    throw new Error('VISIBLE_DISPLAY_MISSING:HOST_DISPLAY_CARD_NOT_FOUND');
  }

  let parsedVisibleDisplayCard = null;
  if (candidateDisplayCardPath) {
    if (!existsSync(candidateDisplayCardPath)) {
      throw new Error('VISIBLE_DISPLAY_MISSING:EXPLICIT_DISPLAY_CARD_PATH_NOT_FOUND');
    }
    parsedVisibleDisplayCard = parseAndValidateOrderedDisplayCard(
      readBoundedBytes(candidateDisplayCardPath, 16_384).toString('utf8'),
      'WINDOWS_HOST',
    );
    const expectedSessionLow = String(planObj.session ?? '').toLowerCase();
    const expectedRaw12_4 = formatSha12_4(hostShas['raw.kev']);
    const expectedOrig12_4 = formatSha12_4(hostShas['trace.original']);
    assertRunIdMatchesCardSession(
      parsedVisibleDisplayCard.runId,
      parsedVisibleDisplayCard.sessionHex,
      'WINDOWS_HOST',
    );
    if (
      parsedVisibleDisplayCard.sessionHex !== expectedSessionLow ||
      parsedVisibleDisplayCard.runIdEmbeddedSessionHex !== expectedSessionLow
    ) {
      throw new Error(
        `VISIBLE_DISPLAY_SESSION_MISMATCH:card=${parsedVisibleDisplayCard.sessionHex}_vs_capture=${expectedSessionLow}`,
      );
    }
    if (parsedVisibleDisplayCard.rawKevSha12_4 !== expectedRaw12_4) {
      throw new Error(
        `VISIBLE_DISPLAY_SHA_SUMMARY_MISMATCH:4_RAW_KEV_SHA256_12_4:card=${parsedVisibleDisplayCard.rawKevSha12_4}_vs_capture=${expectedRaw12_4}`,
      );
    }
    if (parsedVisibleDisplayCard.traceOrigSha12_4 !== expectedOrig12_4) {
      throw new Error(
        `VISIBLE_DISPLAY_SHA_SUMMARY_MISMATCH:5_TRACE_ORIG_SHA256_12_4:card=${parsedVisibleDisplayCard.traceOrigSha12_4}_vs_capture=${expectedOrig12_4}`,
      );
    }
  }

  const visibleScreenDisplayVerification = parsedVisibleDisplayCard
    ? {
        layer: 'VISIBLE_SCREEN_DISPLAY_ONLY__SEPARATED_FROM_CRYPTO_BYTE_LINKAGE',
        includedInReceiptPayloadSha256: false,
        present: true,
        orderedRowSequence:
          '1:RUN_ID -> 2:EPHEMERAL_RANDOM_VALUE -> 3:SESSION_HEX -> 4:RAW_KEV_SHA256_12_4 -> 5:TRACE_ORIG_SHA256_12_4',
        card: parsedVisibleDisplayCard,
      }
    : {
        layer: 'VISIBLE_SCREEN_DISPLAY_ONLY__SEPARATED_FROM_CRYPTO_BYTE_LINKAGE',
        includedInReceiptPayloadSha256: false,
        present: false,
        orderedRowSequence:
          '1:RUN_ID -> 2:EPHEMERAL_RANDOM_VALUE -> 3:SESSION_HEX -> 4:RAW_KEV_SHA256_12_4 -> 5:TRACE_ORIG_SHA256_12_4',
        card: null,
      };

  const makeFailClosedErrorReceipt = (errorCode, detail) => {
    const errPayload = {
      schema: R38_RECEIPT_SCHEMA,
      receiptId: `tg39-err-${hostShas['raw.kev'].slice(0, 12)}`,
      status: 'ERROR_FAIL_CLOSED',
      errorCode,
      screenBadges: buildScreenBadges({ isSyntheticFixture: isSynthetic }),
      provenanceBoundary: {
        provenanceClass,
        isSyntheticFixture: isSynthetic,
        redactedInputRef: redactDisplayPath(resolvedCaseDir),
        sharedDecoderDependency:
          'QNX traceprinter 1.02 (dual exports prove post-export text equivalence, not independent binary .kev decoding)',
        prohibitedClaims: PROHIBITED_CLAIMS,
      },
      oracleLock: {
        nativeGateFile: 'native-gate.mjs',
        nativeGateSha256: gateSha256,
        budgetNs: PINNED_BUDGET_NS,
        jobCount: PINNED_JOB_COUNT,
      },
      guestOriginalEvidence: {
        guestManifestFile: basename(manifestToRead),
        declaredGuestSha256: expectedGuestShas,
      },
      windowsHostVerification: {
        guestToHostSha256Continuity: {
          allDeclaredFilesMatched: true,
          files: continuityEntries,
        },
        upperBit64Integrity: {
          status: 'FAIL_CLOSED_UPPER_BITS_LOST_OR_INVALID',
          upperBitsEstimatedOrFilled: false,
          errorCode,
          detail,
        },
      },
    };
    return {
      ...errPayload,
      receiptPayloadSha256: computeCanonicalObjectSha256(errPayload),
      visibleScreenDisplayVerification,
      hostRuntimeMetadata: {
        platform: process.platform,
        nodeVersion: process.version,
      },
    };
  };

  // 1. Fail-closed Full-Width 64-Bit Upper-Bit Integrity Check (NEVER estimates or fills upper bits!)
  const upperBitCheck = verifyFullWidth64BitTimestampIntegrity({
    planObj,
    ledgerOriginalTxt: ledgerTxt,
    traceOriginalTxt: traceOrigTxt,
    formatZNowrapTxt: formatZTxt,
  });
  if (!upperBitCheck.ok) {
    if (allowErrorReceiptObject) {
      return makeFailClosedErrorReceipt(upperBitCheck.errorCode, upperBitCheck.detail);
    }
    throw new Error(`FAIL_CLOSED_UPPER_BIT_LOSS:${upperBitCheck.errorCode}`);
  }

  // 2. Split-A Dual-Format Full-Event Name + Payload Verification (when format-z.nowrap is present)
  let originCheck = null;
  if (formatZTxt !== null) {
    originCheck = verifySameOriginDualTraces(traceOrigTxt, formatZTxt);
    if (!originCheck.ok) {
      const detail = originCheck.mismatch
        ? `:${originCheck.mismatch.eventClass}:${originCheck.mismatch.eventName ?? originCheck.mismatch.origEventName ?? ''}`
        : '';
      throw new Error(`CROSS_FORMAT_ORIGIN_MISMATCH:${originCheck.reason}${detail}`);
    }
  }

  // 3. Split-B Userspace Ledger <-> Kernel Trace 64-Bit Causal Clock Sandwich
  const ledgerCheck = verifyIndependentLedgerRelation(
    planObj,
    ledgerTxt,
    formatZTxt ?? traceOrigTxt,
  );
  if (!ledgerCheck.ok) {
    throw new Error(`INDEPENDENT_LEDGER_RELATION_FAILED:${ledgerCheck.reason}`);
  }

  const parsedOrig = reconstructTraceEvents(traceOrigTxt, { requireNoContinuation: false });
  const parsedNowrap =
    formatZTxt !== null ? reconstructTraceEvents(formatZTxt, { requireNoContinuation: true }) : null;

  const guestOriginalEvidence = extractGuestOriginalFullWidthEvidence({
    manifestFileLabel: basename(manifestToRead),
    declaredGuestSha256: expectedGuestShas,
    ledgerCheck,
    parsedOrig,
    parsedNowrap,
  });

  // 4. Downstream Locked native-gate.mjs Execution + Optional %TEMP% Read-Only Fault Contrasts
  const tempDir = mkdtempSync(join(tmpdir(), 'tg-r38-single-'));
  let runDefault = null;
  let runStrictZ = null;
  const faultContrastResults = [];

  try {
    const planPath = join(resolvedCaseDir, 'plan.json');
    const ledgerPath = join(resolvedCaseDir, 'ledger.original');
    const origTracePath = join(resolvedCaseDir, 'trace.original');

    const gateMode = isSynthetic && /^TG9 LINUX_FIXTURE\b/.test(ledgerTxt) ? 'linux-fixture' : 'qnx-export';

    const childDef = spawnSync(
      process.execPath,
      [resolvedGatePath, gateMode, planPath, ledgerPath, origTracePath, '--format=default'],
      { encoding: 'utf8', timeout: 10_000, maxBuffer: 2_000_000 },
    );
    if (childDef.error) throw childDef.error;
    runDefault = { exitCode: childDef.status, out: JSON.parse(childDef.stdout) };

    if (hasFormatZ) {
      const fzPath = join(resolvedNowrapDir, 'format-z.nowrap');
      const childZ = spawnSync(
        process.execPath,
        [resolvedGatePath, gateMode, planPath, ledgerPath, fzPath],
        { encoding: 'utf8', timeout: 10_000, maxBuffer: 2_000_000 },
      );
      if (childZ.error) throw childZ.error;
      runStrictZ = { exitCode: childZ.status, out: JSON.parse(childZ.stdout) };
    }

    for (const contrastKind of tempContrasts ?? []) {
      if (contrastKind === 'truncated') {
        const offsets = [];
        for (let idx = 0; idx < traceOrigBuf.length; idx += 1) {
          if (traceOrigBuf[idx] === 10) offsets.push(idx + 1);
        }
        if (offsets.length > 2) {
          const truncPath = join(tempDir, 'temp-truncated-default.trace');
          writeFileSync(truncPath, traceOrigBuf.subarray(0, offsets[Math.floor(offsets.length / 2) - 1]));
          const cTrunc = spawnSync(
            process.execPath,
            [resolvedGatePath, gateMode, planPath, ledgerPath, truncPath, '--format=default'],
            { encoding: 'utf8', timeout: 10_000 },
          );
          const pTrunc = JSON.parse(cTrunc.stdout);
          faultContrastResults.push({
            contrastKind: 'truncated_trace_in_temp',
            executedInOsTempOnly: true,
            captureFolderMutated: false,
            verdict: pTrunc.verdict,
            exitCode: cTrunc.status,
            reason: String(pTrunc.reason ?? '').replaceAll(tempDir, '<OS_TEMP>'),
          });
        }
      } else if (contrastKind === 'no_ledger') {
        const absentLedgerPath = join(tempDir, 'intentionally-absent-ledger.tsv');
        const cNoLed = spawnSync(
          process.execPath,
          [resolvedGatePath, gateMode, planPath, absentLedgerPath, origTracePath, '--format=default'],
          { encoding: 'utf8', timeout: 10_000 },
        );
        const pNoLed = JSON.parse(cNoLed.stdout);
        faultContrastResults.push({
          contrastKind: 'missing_ledger_in_temp',
          executedInOsTempOnly: true,
          captureFolderMutated: false,
          verdict: pNoLed.verdict,
          exitCode: cNoLed.status,
          reason: String(pNoLed.reason ?? '').replaceAll(tempDir, '<OS_TEMP>'),
        });
      }
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }

  // Confirm zero bytes or files changed in capture directories
  if (
    readdirSync(resolvedCaseDir).sort().join('\0') !== preCaseListing ||
    readdirSync(resolvedNowrapDir).sort().join('\0') !== preNowrapListing ||
    sha256Buf(readFileSync(join(resolvedCaseDir, 'trace.original'))) !== hostShas['trace.original'] ||
    sha256Buf(readFileSync(join(resolvedCaseDir, 'ledger.original'))) !== hostShas['ledger.original']
  ) {
    throw new Error('ORIGINAL_FILE_OR_DIRECTORY_MUTATION_DETECTED');
  }

  const vecDef = (runDefault.out.jobs ?? []).map((j) => [
    j.job,
    j.status,
    j.releaseToRunCycles ?? null,
  ]);
  const vecZ = runStrictZ
    ? (runStrictZ.out.jobs ?? []).map((j) => [j.job, j.status, j.releaseToRunCycles ?? null])
    : null;

  if (
    runStrictZ &&
    (runDefault.out.verdict !== runStrictZ.out.verdict ||
      runDefault.exitCode !== runStrictZ.exitCode ||
      JSON.stringify(vecDef) !== JSON.stringify(vecZ))
  ) {
    throw new Error('CROSS_FORMAT_JOB_VECTOR_DRIFT');
  }

  const rateHz = runDefault.out.rateHz ?? Number(parsedOrig.headers.TRACE_CYCLES_PER_SEC);
  const observedRollovers = [];
  const hostDerivedJobs = (runDefault.out.jobs ?? []).map((j) => {
    const lItem = ledgerCheck.ledgerJobs[j.job - 1];
    const relCyc = j.releaseToRunCycles ?? null;
    let crossed32Bit = false;
    let runHex64 = null;
    if (relCyc !== null) {
      const runBig = lItem.release + BigInt(relCyc);
      runHex64 = `0x${runBig.toString(16).padStart(16, '0')}`;
      crossed32Bit = (lItem.release >> 32n) !== (runBig >> 32n);
      if (crossed32Bit) {
        observedRollovers.push({
          job: j.job,
          status: j.status,
          releaseHex64: `0x${lItem.releaseHex16}`,
          runHex64,
          releaseUpper32Hex: `0x${lItem.releaseHex16.slice(0, 8)}`,
          runUpper32Hex: `0x${runHex64.slice(2, 10)}`,
          releaseToRunCycles: relCyc,
        });
      }
    }
    return {
      job: j.job,
      status: j.status,
      releaseToRunCycles: relCyc,
      readyToRunCycles: j.readyToRunCycles ?? null,
      releaseToFirstWorkCycles: j.releaseToFirstWorkCycles ?? null,
      releaseToRunNs: cyclesToReferenceNs(relCyc, rateHz),
      crossedMonotonic32BitBoundary: crossed32Bit,
      origReadyLine: j.readyLine ?? null,
      origRunLine: j.runLine ?? null,
      nowrapReadyLine: runStrictZ?.out.jobs?.[j.job - 1]?.readyLine ?? null,
      nowrapRunLine: runStrictZ?.out.jobs?.[j.job - 1]?.runLine ?? null,
    };
  });

  const canonicalReceiptBody = {
    schema: R38_RECEIPT_SCHEMA,
    receiptId: `tg39-${hostShas['raw.kev'].slice(0, 12)}`,
    witnessCode: computeCameraWitnessCode(planObj.session, hostShas['raw.kev'], hostShas['trace.original']),
    status: 'VERIFIED',
    screenBadges: buildScreenBadges({ isSyntheticFixture: isSynthetic }),
    provenanceBoundary: {
      provenanceClass,
      isSyntheticFixture: isSynthetic,
      redactedInputRef: redactDisplayPath(resolvedCaseDir),
      sharedDecoderDependency:
        'QNX traceprinter 1.02 (dual exports prove post-export text equivalence & zero adapter drift, not independent binary .kev decoding)',
      prohibitedClaims: PROHIBITED_CLAIMS,
    },
    oracleLock: {
      nativeGateFile: 'native-gate.mjs',
      nativeGateSha256: gateSha256,
      budgetNs: PINNED_BUDGET_NS,
      jobCount: PINNED_JOB_COUNT,
      metric: runDefault.out.metric,
    },
    guestOriginalEvidence,
    windowsHostVerification: {
      readOnlyCaptureDirectoryPreserved: true,
      guestToHostSha256Continuity: {
        allDeclaredFilesMatched: true,
        matchedFileCount: Object.keys(continuityEntries).length,
        files: continuityEntries,
      },
      upperBit64Integrity: {
        status: upperBitCheck.status,
        upperBitsEstimatedOrFilled: false,
        checkedTraceOriginalEventsCount: upperBitCheck.checkedTraceOriginalEventsCount,
        checkedFormatZEventsCount: upperBitCheck.checkedFormatZEventsCount,
        checkedLedgerTimestampsCount: upperBitCheck.checkedLedgerTimestampsCount,
        observedMonotonic32BitRolloversCount: observedRollovers.length,
        observedMonotonic32BitRollovers: observedRollovers,
      },
      splitADualFormatFullPayload: originCheck
        ? {
            dualFormatAvailable: true,
            status: 'MATCH_1_TO_1_NAME_AND_PAYLOAD',
            reconstructedEventsMatched: originCheck.totalReconstructedEventsMatched,
            wrappedContinuationLinesObserved: originCheck.wrappedContinuationLinesObserved,
            bufferCount: originCheck.bufferCount,
          }
        : {
            dualFormatAvailable: false,
            status: 'QNX_DEFAULT_WRAPPED_ONLY__FORMAT_Z_NOT_PRESENT',
            reconstructedEventsMatched: parsedOrig.events.length,
            wrappedContinuationLinesObserved: parsedOrig.continuationLines,
            bufferCount: parsedOrig.buffers.length,
          },
      splitBUserspaceKernelSandwich: {
        status: 'PASS_ALL_JOBS_CAUSAL_ORDER',
        inequalityVerified:
          'release <= M161 <= THREADY <= THRUNNING <= firstWork <= M162 (exact 64-bit BigInt)',
      },
      nativeGateVerdicts: {
        rateHz,
        budgetNs: PINNED_BUDGET_NS,
        qnxDefault: {
          verdict: runDefault.out.verdict,
          exitCode: runDefault.exitCode,
          reason: runDefault.out.reason,
        },
        strictZ: runStrictZ
          ? {
              verdict: runStrictZ.out.verdict,
              exitCode: runStrictZ.exitCode,
              reason: runStrictZ.out.reason,
            }
          : null,
        dualFormatCycleVectorsIdentical: runStrictZ ? true : null,
        perJobHostDerivedResults: hostDerivedJobs,
      },
      tempReadOnlyFaultContrasts: faultContrastResults,
    },
  };

  return {
    ...canonicalReceiptBody,
    receiptPayloadSha256: computeCanonicalObjectSha256(canonicalReceiptBody),
    visibleScreenDisplayVerification,
    hostRuntimeMetadata: {
      platform: process.platform,
      nodeVersion: process.version,
    },
  };
}

/**
 * Re-verifies a saved R36 JSON receipt fail-closed:
 *   1) Canonical payload SHA-256 integrity,
 *   2) Pinned native-gate.mjs SHA-256 (7765b10d...) and 50ms (50,000,000 ns) oracle lock,
 *   3) Exact 64-bit full-width timestamp width (16 hex chars) and BigInt(hex64) === BigInt(dec64)
 *      across all Guest timestamps (detects any IEEE-754 Number >2^53 rounding or upper-bit truncation!).
 */
export function verifySavedReceiptIntegrity(receiptObj) {
  if (!receiptObj || receiptObj.schema !== R38_RECEIPT_SCHEMA) {
    throw new Error('RECEIPT_SCHEMA_MISMATCH');
  }
  if (
    receiptObj.oracleLock?.nativeGateSha256 !== PINNED_NATIVE_GATE_SHA256 ||
    receiptObj.oracleLock?.budgetNs !== PINNED_BUDGET_NS
  ) {
    throw new Error('RECEIPT_ORACLE_LOCK_VIOLATION');
  }
  if (receiptObj.windowsHostVerification?.upperBit64Integrity?.upperBitsEstimatedOrFilled !== false) {
    throw new Error('RECEIPT_PROHIBITED_UPPER_BIT_ESTIMATION_FLAG');
  }

  const {
    receiptPayloadSha256,
    visibleScreenDisplayVerification: visLayer,
    hostRuntimeMetadata: _ignoredMeta,
    ...canonicalPart
  } = receiptObj;
  const expectedHash = computeCanonicalObjectSha256(canonicalPart);
  if (receiptPayloadSha256 !== expectedHash) {
    throw new Error(
      `RECEIPT_PAYLOAD_HASH_MISMATCH:expected_${expectedHash}_got_${receiptPayloadSha256}`,
    );
  }

  if (receiptObj.status === 'ERROR_FAIL_CLOSED') {
    throw new Error(`RECEIPT_IS_FAIL_CLOSED_ERROR:${receiptObj.errorCode}`);
  }

  const checkTsObj = (tsObj, label) => {
    if (!tsObj || !/^0x[0-9a-f]{16}$/.test(tsObj.hex64 ?? '')) {
      throw new Error(`RECEIPT_64BIT_PRECISION_OR_UPPER_BIT_LOSS:${label}_bad_hex64`);
    }
    const reSplit = splitFullWidth64Hex(tsObj.hex64);
    if (
      tsObj.upper32Hex !== reSplit.upper32Hex ||
      tsObj.lower32Hex !== reSplit.lower32Hex ||
      tsObj.dec64 !== reSplit.dec64
    ) {
      throw new Error(`RECEIPT_64BIT_PRECISION_OR_UPPER_BIT_LOSS:${label}_bigint_mismatch`);
    }
  };

  const guest = receiptObj.guestOriginalEvidence;
  checkTsObj(guest?.kernelTraceFullWidth?.sessionBegin160?.ts, 'M160');
  checkTsObj(guest?.kernelTraceFullWidth?.sessionEnd163?.ts, 'M163');
  for (const lj of guest?.userspaceLedgerFullWidth?.jobs ?? []) {
    checkTsObj(lj.releaseTs, `ledger_job_${lj.job}_release`);
    checkTsObj(lj.firstWorkTs, `ledger_job_${lj.job}_firstWork`);
  }
  for (const kj of guest?.kernelTraceFullWidth?.perJobKernelEvents ?? []) {
    checkTsObj(kj.marker161Release?.ts, `kernel_job_${kj.job}_M161`);
    if (kj.firstThready) checkTsObj(kj.firstThready.ts, `kernel_job_${kj.job}_THREADY`);
    if (kj.firstThrunning) checkTsObj(kj.firstThrunning.ts, `kernel_job_${kj.job}_THRUNNING`);
    checkTsObj(kj.markerConfirm162Or164?.ts, `kernel_job_${kj.job}_M162_164`);
  }

  if (visLayer?.present) {
    const c = visLayer.card;
    if (!c || !Array.isArray(c.orderedRows) || c.orderedRows.length !== 5) {
      throw new Error('VISIBLE_DISPLAY_MISSING:RECEIPT_VISIBLE_CARD_MALFORMED');
    }
    const expectedKeys = [
      '1_RUN_ID',
      '2_EPHEMERAL_RANDOM_VALUE',
      '3_SESSION_HEX',
      '4_RAW_KEV_SHA256_12_4',
      '5_TRACE_ORIG_SHA256_12_4',
    ];
    for (let idx = 0; idx < 5; idx += 1) {
      if (c.orderedRows[idx]?.key !== expectedKeys[idx] || c.orderedRows[idx]?.index !== idx + 1) {
        throw new Error(`VISIBLE_DISPLAY_ORDER_MISMATCH:RECEIPT_ROW_${idx + 1}`);
      }
    }
    const row1RunId = c.orderedRows[0]?.value;
    const row3Session = c.orderedRows[2]?.value;
    if (c.runId !== undefined && c.runId !== row1RunId) {
      throw new Error('VISIBLE_DISPLAY_INVALID_TOKEN:RECEIPT_TOP_LEVEL_RUN_ID_DRIFT');
    }
    if (c.sessionHex !== undefined && c.sessionHex !== row3Session) {
      throw new Error('VISIBLE_DISPLAY_INVALID_TOKEN:RECEIPT_TOP_LEVEL_SESSION_DRIFT');
    }
    const embSess = assertRunIdMatchesCardSession(row1RunId, row3Session, 'RECEIPT');
    const ledgerSess = String(guest?.userspaceLedgerFullWidth?.session ?? '').toLowerCase();
    if (ledgerSess && (row3Session !== ledgerSess || embSess !== ledgerSess)) {
      throw new Error(
        `VISIBLE_DISPLAY_SESSION_MISMATCH:RECEIPT_CARD_SESSION_${row3Session}_VS_CAPTURE_${ledgerSess}`,
      );
    }
  }

  return {
    ok: true,
    receiptId: receiptObj.receiptId,
    receiptPayloadSha256,
    visibleDisplayAttached: Boolean(visLayer?.present),
    visibleRunId: visLayer?.card?.runId ?? null,
    isSyntheticFixture: receiptObj.provenanceBoundary.isSyntheticFixture,
  };
}

export function formatSingleCaseTerminalReceipt(receipt) {
  const shortSha = (h) => (h ? `${h.slice(0, 12)}..${h.slice(-4)}` : 'MISSING');
  if (receipt.status === 'ERROR_FAIL_CLOSED') {
    return [
      '========================================================================================',
      `[TRACEGATE R39 FAIL-CLOSED RECEIPT] ID: ${receipt.receiptId} | STATUS: ERROR_FAIL_CLOSED`,
      `[BADGE ORIGIN    ] ${receipt.screenBadges?.originBadge ?? receipt.provenanceBoundary.provenanceClass}`,
      `[BADGE WIN-HOST  ] ${receipt.screenBadges?.windowsHostPaneBadge ?? ''} (${receipt.provenanceBoundary.redactedInputRef})`,
      `[BADGE NON-CLAIM ] ${receipt.screenBadges?.scopeAndRecordingBadge ?? ''}`,
      `[ORACLE LOCK     ] native-gate.mjs SHA: ${shortSha(receipt.oracleLock.nativeGateSha256)} | Budget: 50,000,000 ns (50ms)`,
      `[FAIL-CLOSED ERR ] ${receipt.errorCode}`,
      `[NO ESTIMATION   ] upperBitsEstimatedOrFilled = false (Missing upper bits are NEVER reconstructed)`,
      `[RECEIPT SHA-256 ] ${receipt.receiptPayloadSha256}`,
      '========================================================================================',
    ].join('\n');
  }

  const files = receipt.windowsHostVerification.guestToHostSha256Continuity.files;
  const shaLines = Object.entries(files).map(
    ([name, info]) =>
      `                  ${name.padEnd(16)} Guest: ${shortSha(info.guestSha256)} == Host: ${shortSha(info.hostRecomputedSha256)} [MATCH]`,
  );
  const splitA = receipt.windowsHostVerification.splitADualFormatFullPayload;
  const ub = receipt.windowsHostVerification.upperBit64Integrity;
  const ng = receipt.windowsHostVerification.nativeGateVerdicts;
  const maxNs = Math.max(
    0,
    ...ng.perJobHostDerivedResults.map((j) => (j.releaseToRunNs !== null ? j.releaseToRunNs : 0)),
  );
  const contrasts = receipt.windowsHostVerification.tempReadOnlyFaultContrasts
    .map((c) => `${c.contrastKind.replace('_in_temp', '')}->${c.verdict}(exit ${c.exitCode})`)
    .join(' | ');

  const visCardLines = receipt.visibleScreenDisplayVerification?.present
    ? [
        '[LAYER V — VISIBLE SCREEN DISPLAY VERIFICATION (SEPARATED FROM KEV/RECEIPT CRYPTO LINKAGE)]',
        formatOrderedVisibleScreenCardAscii(
          receipt.visibleScreenDisplayVerification.card,
          'WINDOWS HOST VERIFICATION SCREEN',
        ),
      ]
    : [
        '[LAYER V — VISIBLE SCREEN DISPLAY VERIFICATION]: NOT ATTACHED (pass ephemeral-display-card.txt for R39 demo check)',
      ];

  return [
    '========================================================================================',
    ...visCardLines,
    '[LAYER C — CRYPTOGRAPHIC BYTE LINKAGE OF KEV, MANIFEST, DUAL TRACES, LEDGER & RECEIPT]',
    `[TRACEGATE R39 RECEIPT] ID: ${receipt.receiptId} | Receipt Crypto SHA: ${shortSha(receipt.receiptPayloadSha256)}`,
    `[BADGE ORIGIN    ] ${receipt.screenBadges?.originBadge ?? receipt.provenanceBoundary.provenanceClass}`,
    `[BADGE GUEST     ] ${receipt.screenBadges?.guestPaneBadge ?? ''}`,
    `[BADGE WIN-HOST  ] ${receipt.screenBadges?.windowsHostPaneBadge ?? ''} | Input: ${receipt.provenanceBoundary.redactedInputRef}`,
    `[BADGE NON-CLAIM ] ${receipt.screenBadges?.scopeAndRecordingBadge ?? ''}`,
    `[A. ORACLE LOCK  ] native-gate.mjs SHA: ${shortSha(receipt.oracleLock.nativeGateSha256)} (LOCKED) | Budget: 50,000,000 ns (50ms)`,
    `[B. GUEST==HOST  ] ${Object.keys(files).length}/${Object.keys(files).length} declared guest digests match Windows host read-only recomputation:`,
    ...shaLines,
    `[C. 64-BIT & SYNC] Full-Width 64-Bit Upper-Bit Guard : ${ub.status} (estimated/filled=false, 2^32 rollovers=${ub.observedMonotonic32BitRolloversCount})`,
    `                  Split-A Dual-Format Full Payload  : ${splitA.status} (${splitA.reconstructedEventsMatched} events, ${splitA.wrappedContinuationLinesObserved} wrap lines)`,
    `                  Split-B Userspace Clock Sandwich  : ${receipt.windowsHostVerification.splitBUserspaceKernelSandwich.status}`,
    `[D. HOST VERDICT ] qnx-default : ${ng.qnxDefault.verdict} (exit ${ng.qnxDefault.exitCode}) | max release->RUN = ${(maxNs / 1e6).toFixed(3)} ms`,
    `                  strict-z    : ${ng.strictZ ? `${ng.strictZ.verdict} (exit ${ng.strictZ.exitCode}) | 8/8 cycle vector IDENTICAL` : 'N/A (default-only single export)'}`,
    ...(contrasts ? [`                  temp-faults : ${contrasts}`] : []),
    '[SCOPE BOUNDARY  ] Shared decoder: traceprinter 1.02 | Target origin: USER_SUPPLIED_NOT_ATTESTED',
    '                   Not physical hardware WCET, not job completion, not live video, not official score.',
    '========================================================================================',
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

/**
 * R36 Judge Compare HTML: Strictly separates Guest Original Full-Width 64-Bit Timestamps
 * (upper32 [63:32] | lower32 [31:0]) from Windows Host Verification Results.
 */
export function renderSingleCaseCompareHtml(receipt) {
  const isSynth = receipt.provenanceBoundary?.isSyntheticFixture;
  const isErr = receipt.status === 'ERROR_FAIL_CLOSED';

  const provBannerStyle = isSynth
    ? 'background:#fffbeb;border-left:6px solid #b45309;color:#78350f;'
    : 'background:#eff6ff;border-left:6px solid #1d4ed8;color:#1e3a8a;';

  const badges = receipt.screenBadges ?? buildScreenBadges({ isSyntheticFixture: isSynth });
  const originPillStyle = isSynth
    ? 'background:#fef3c7;color:#78350f;border:2px solid #b45309;'
    : 'background:#dbeafe;color:#1e3a8a;border:2px solid #1d4ed8;';
  const cameraBadgeStripHtml = `<div class="camera-badge-strip" aria-label="Screen Provenance and Verification Badges" style="display:flex;flex-wrap:wrap;gap:8px;margin:0 0 12px 0;">
      <span data-badge-role="origin" style="padding:4px 10px;border-radius:5px;font-size:0.78rem;font-weight:800;${originPillStyle}">${escapeHtml(badges.originBadge)}</span>
      <span data-badge-role="guest-pane" style="padding:4px 10px;border-radius:5px;font-size:0.78rem;font-weight:800;background:#e0e7ff;color:#1e3a8a;border:1px solid #1e40af;">${escapeHtml(badges.guestPaneBadge)}</span>
      <span data-badge-role="windows-host-pane" style="padding:4px 10px;border-radius:5px;font-size:0.78rem;font-weight:800;background:#dcfce7;color:#14532d;border:1px solid #0d652d;">${escapeHtml(badges.windowsHostPaneBadge)}</span>
      <span data-badge-role="scope-nonclaim" style="padding:4px 10px;border-radius:5px;font-size:0.78rem;font-weight:800;background:#f1f5f9;color:#334155;border:1px solid #64748b;">${escapeHtml(badges.scopeAndRecordingBadge)}</span>
    </div>`;

  const provHeading = isSynth
    ? 'SYNTHETIC TEST FIXTURE — NOT A REAL QNX CAPTURE (GENERATED WITHOUT RAW QNX TARGET)'
    : 'LOCAL USER-SUPPLIED QNX 8.0 CAPTURE — READ-ONLY WINDOWS HOST VERIFICATION';

  const badge = (txt, kind) => {
    const style =
      kind === 'PASS'
        ? 'background:#e6f4ea;color:#0d652d;border:1px solid #0d652d;'
        : kind === 'FAIL'
          ? 'background:#fce8e6;color:#a50e0e;border:1px solid #a50e0e;'
          : 'background:#fef7e0;color:#7a4f01;border:1px solid #7a4f01;';
    return `<span style="display:inline-block;padding:2px 8px;border-radius:4px;font-weight:700;${style}">${escapeHtml(txt)}</span>`;
  };

  const fmtSplitTs = (tsObj) => {
    if (!tsObj) return '<em>none (SKIP)</em>';
    return `<span title="Full 64-bit decimal: ${escapeHtml(tsObj.dec64)}"><span style="background:#e0e7ff;color:#1e3a8a;padding:1px 5px;border-radius:3px;font-weight:700;">${escapeHtml(tsObj.upper32Hex)}</span>_<span style="color:#111827;">${escapeHtml(tsObj.lower32Hex.slice(2))}</span></span>`;
  };

  const filesObj = receipt.windowsHostVerification?.guestToHostSha256Continuity?.files ?? {};
  const shaRows = Object.entries(filesObj)
    .map(
      ([fn, inf]) => `<tr>
        <td><code>${escapeHtml(fn)}</code></td>
        <td><code>${escapeHtml(inf.guestSha256.slice(0, 14))}…${escapeHtml(inf.guestSha256.slice(-6))}</code></td>
        <td><code>${escapeHtml(inf.hostRecomputedSha256.slice(0, 14))}…${escapeHtml(inf.hostRecomputedSha256.slice(-6))}</code></td>
        <td>${inf.match ? badge('EXACT MATCH', 'PASS') : badge('MISMATCH', 'FAIL')}</td>
      </tr>`,
    )
    .join('\n');

  if (isErr) {
    const detJson = escapeHtml(
      JSON.stringify(receipt.windowsHostVerification.upperBit64Integrity.detail, null, 2),
    );
    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>TraceGate R39 — Fail-Closed Upper-Bit Integrity Error Receipt</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #fafafa; color: #1a1a1a; margin: 0; padding: 20px; line-height: 1.45; }
    main { max-width: 1160px; margin: 0 auto; background: #fff; border: 2px solid #a50e0e; border-radius: 8px; padding: 20px 24px; }
    .banner { padding: 12px 14px; border-radius: 6px; margin-bottom: 14px; font-size: 0.92rem; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; margin-top: 8px; }
    th, td { border: 1px solid #d0d7de; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; }
    code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; }
    pre { background: #fff5f5; border: 1px solid #feb2b2; padding: 12px; border-radius: 6px; overflow-x: auto; }
  </style>
</head>
<body>
  <main aria-label="TraceGate R39 Fail-Closed Error Receipt">
    <h1>TraceGate R39 — FAIL-CLOSED UPPER-BIT LOSS RECEIPT (${escapeHtml(receipt.receiptId)})</h1>
    ${cameraBadgeStripHtml}
    <div class="banner" style="${provBannerStyle}">
      <strong>Provenance Classification:</strong> ${escapeHtml(provHeading)}<br>
      <strong>Redacted Source:</strong> <code>${escapeHtml(receipt.provenanceBoundary.redactedInputRef)}</code> &middot;
      <strong>Receipt Payload SHA-256:</strong> <code>${escapeHtml(receipt.receiptPayloadSha256)}</code>
    </div>
    <div class="banner" style="background:#fce8e6;border-left:6px solid #a50e0e;color:#7f1d1d;">
      <strong>FAIL-CLOSED VERDICT:</strong> ${badge('ERROR_FAIL_CLOSED', 'FAIL')} &middot;
      <strong>Error Code:</strong> <code>${escapeHtml(receipt.errorCode)}</code><br>
      <strong>Zero-Estimation Guarantee:</strong> <code>upperBitsEstimatedOrFilled = false</code> — Missing or zeroed upper 32 bits are rejected immediately and NEVER borrowed from ledger, <code>CONTROL :TIME msb</code>, or wrap carry.
    </div>
    <h2>Guest-to-Host Artifact SHA-256 Continuity</h2>
    <table>
      <thead><tr><th>Artifact</th><th>Guest Manifest SHA-256</th><th>Windows Host Recomputed SHA-256</th><th>Status</th></tr></thead>
      <tbody>${shaRows}</tbody>
    </table>
    <h2>Exact Upper-Bit Loss Diagnostic Payload</h2>
    <pre>${detJson}</pre>
  </main>
</body>
</html>
`;
  }

  const guest = receipt.guestOriginalEvidence;
  const host = receipt.windowsHostVerification;
  const ledgerJobs = guest.userspaceLedgerFullWidth.jobs;
  const kernelJobs = guest.kernelTraceFullWidth.perJobKernelEvents;
  const hostJobs = host.nativeGateVerdicts.perJobHostDerivedResults;

  const guestTimestampRows = ledgerJobs
    .map((lj, idx) => {
      const kj = kernelJobs[idx];
      return `<tr>
        <td style="text-align:right;font-weight:700;">J${escapeHtml(lj.job)} (${escapeHtml(lj.kind)})</td>
        <td><code>${fmtSplitTs(lj.releaseTs)}</code></td>
        <td><code>${fmtSplitTs(kj.marker161Release.ts)}</code> <span style="color:#6b7280;font-size:0.78rem;">(L${escapeHtml(kj.marker161Release.origLine)})</span></td>
        <td><code>${fmtSplitTs(kj.firstThrunning?.ts ?? null)}</code>${kj.firstThrunning ? ` <span style="color:#6b7280;font-size:0.78rem;">(L${escapeHtml(kj.firstThrunning.origLine)})</span>` : ''}</td>
        <td><code>${fmtSplitTs(lj.firstWorkTs)}</code></td>
      </tr>`;
    })
    .join('\n');

  const hostResultRows = hostJobs
    .map((hj) => {
      const stKind = hj.status === 'ON_TIME_START' ? 'PASS' : 'FAIL';
      const msTxt =
        hj.releaseToRunNs !== null ? `${(hj.releaseToRunNs / 1e6).toFixed(3)} ms` : 'N/A (SKIP)';
      const rollTxt = hj.crossedMonotonic32BitBoundary
        ? '<span style="background:#fef3c7;color:#92400e;padding:1px 5px;border-radius:3px;font-weight:700;">2^32 carry+1 (intact 64b)</span>'
        : 'same upper32';
      return `<tr>
        <td style="text-align:right;font-weight:700;">J${escapeHtml(hj.job)}</td>
        <td style="text-align:right;"><code>${escapeHtml(hj.releaseToRunCycles ?? 'null')}</code></td>
        <td style="text-align:right;">${escapeHtml(msTxt)}</td>
        <td>${rollTxt}</td>
        <td>${badge(hj.status, stKind)}</td>
      </tr>`;
    })
    .join('\n');

  const faultRows = host.tempReadOnlyFaultContrasts
    .map(
      (fc) => `<tr>
        <td><code>${escapeHtml(fc.contrastKind)}</code></td>
        <td>${badge(`${fc.verdict} (exit ${fc.exitCode})`, 'NE')}</td>
        <td><code>%TEMP%</code> copy only (capture folder untouched)</td>
        <td>${escapeHtml(fc.reason)}</td>
      </tr>`,
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TraceGate R39 — Guest Full-Width 64-Bit Timestamps vs. Windows Host Verification Compare</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; color: #111827; background: #f3f4f6; margin: 0; padding: 18px; line-height: 1.42; }
    main { max-width: 1320px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 18px 22px; }
    h1 { font-size: 1.28rem; margin: 0 0 8px; }
    h2 { font-size: 1.02rem; margin: 0 0 8px; padding-bottom: 4px; border-bottom: 2px solid #e2e8f0; }
    h3 { font-size: 0.92rem; margin: 12px 0 6px; color: #1f2937; }
    .banner { padding: 10px 14px; border-radius: 6px; font-size: 0.88rem; margin-bottom: 14px; }
    .split-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; align-items: start; margin-bottom: 16px; }
    @media (max-width: 1024px) { .split-grid { grid-template-columns: 1fr; } }
    .pane-guest { border: 2px solid #1e40af; border-radius: 8px; padding: 14px; background: #f8fafc; }
    .pane-host { border: 2px solid #0d652d; border-radius: 8px; padding: 14px; background: #f9fefb; }
    .pane-tag { display: inline-block; font-size: 0.74rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; padding: 2px 8px; border-radius: 4px; margin-bottom: 6px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.81rem; margin-bottom: 8px; background: #fff; }
    th, td { border: 1px solid #cbd5e1; padding: 5px 7px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 700; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.79rem; }
  </style>
</head>
<body>
  <main aria-label="TraceGate R39 Guest vs Windows Host Verification Compare Screen">
    <h1>TraceGate R39 — Guest Full-Width 64-Bit Evidence vs. Windows Host Verification Screen</h1>
    ${cameraBadgeStripHtml}
    ${renderOrderedVisibleScreenCardHtml(receipt.visibleScreenDisplayVerification?.card ?? null, {
      sideTitle: 'WINDOWS HOST VERIFICATION SCREEN',
    })}
    <div class="banner" style="${provBannerStyle}" role="status">
      <strong>Cryptographic Byte Linkage Layer (Separated from Visible Screen Card Above):</strong> ${escapeHtml(provHeading)}<br>
      <strong>Receipt ID:</strong> <code>${escapeHtml(receipt.receiptId)}</code> &middot;
      <strong>Cryptographic Receipt Payload SHA-256 (excludes visible card):</strong> <code>${escapeHtml(receipt.receiptPayloadSha256)}</code> &middot;
      <strong>Redacted Folder:</strong> <code>${escapeHtml(receipt.provenanceBoundary.redactedInputRef)}</code><br>
      <strong>Pinned Oracle:</strong> <code>native-gate.mjs</code> (<code>${escapeHtml(receipt.oracleLock.nativeGateSha256)}</code>, immutable <code>50,000,000 ns</code> = 50ms dispatch-start rule). Physical hardware WCET, job completion latency, live filming proof from file hashes, and official competition scores are NOT claimed.
    </div>

    <div class="split-grid">
      <section class="pane-guest" aria-label="Guest Original Full-Width 64-Bit Evidence">
        <span class="pane-tag" style="background:#dbeafe;color:#1e3a8a;">[BADGE: QNX 8.0 GUEST PANE] Untouched Full-Width 64-Bit Evidence</span>
        <h2>Guest Full-Width 64-Bit Timestamps (<code>Upper32 [63:32]</code>_<code>Lower32 [31:0]</code>)</h2>
        <p style="font-size:0.82rem;margin:4px 0 8px;">
          Target Header: <code>${escapeHtml(guest.traceHeader.sysname)} ${escapeHtml(guest.traceHeader.sysRelease)}</code> &middot;
          CPU: <code>${escapeHtml(guest.traceHeader.cpuNum)}</code> &middot;
          <code>TRACE_CYCLES_PER_SEC=${escapeHtml(guest.traceHeader.cyclesPerSec)}</code> &middot;
          Session <code>0x${escapeHtml(guest.userspaceLedgerFullWidth.session)}</code> (PID <code>${escapeHtml(guest.userspaceLedgerFullWidth.pid)}</code>, Releaser TID <code>${escapeHtml(guest.userspaceLedgerFullWidth.releaserTid)}</code> != Worker TID <code>${escapeHtml(guest.userspaceLedgerFullWidth.workerTid)}</code>)<br>
          Bookends: <code>M160=${escapeHtml(guest.kernelTraceFullWidth.sessionBegin160.ts.hex64)}</code> (L${escapeHtml(guest.kernelTraceFullWidth.sessionBegin160.origLine)}) &rarr;
          <code>M163=${escapeHtml(guest.kernelTraceFullWidth.sessionEnd163.ts.hex64)}</code> (L${escapeHtml(guest.kernelTraceFullWidth.sessionEnd163.origLine)})
        </p>
        <table>
          <thead>
            <tr>
              <th scope="col">Job</th>
              <th scope="col">Ledger <code>release</code> (64b)</th>
              <th scope="col">Kernel <code>M161</code> (64b)</th>
              <th scope="col">Kernel <code>THRUNNING</code> (64b)</th>
              <th scope="col">Ledger <code>firstWork</code> (64b)</th>
            </tr>
          </thead>
          <tbody>
            ${guestTimestampRows}
          </tbody>
        </table>

        <h3>Guest Manifest vs. Host Read-Only SHA-256 Continuity (${escapeHtml(host.guestToHostSha256Continuity.matchedFileCount)}/${escapeHtml(host.guestToHostSha256Continuity.matchedFileCount)})</h3>
        <table>
          <thead>
            <tr><th scope="col">File</th><th scope="col">Guest Manifest SHA</th><th scope="col">Windows Host SHA</th><th scope="col">Match</th></tr>
          </thead>
          <tbody>
            ${shaRows}
          </tbody>
        </table>
      </section>

      <section class="pane-host" aria-label="Windows Host Independent Verification Results">
        <span class="pane-tag" style="background:#dcfce7;color:#14532d;">[BADGE: WINDOWS HOST PANE] Independent 50ms Verification (Read-Only)</span>
        <h2>Host Upper-Bit Guard, Full-Payload Sync &amp; 50ms Gate Verdicts</h2>
        <table>
          <tbody>
            <tr>
              <th>64-Bit Upper-Bit Guard</th>
              <td>${badge(host.upperBit64Integrity.status, 'PASS')} &middot; <code>estimated/filled=false</code> &middot; <code>2^32 rollovers=${escapeHtml(host.upperBit64Integrity.observedMonotonic32BitRolloversCount)}</code></td>
            </tr>
            <tr>
              <th>Split-A Dual-Format Payload</th>
              <td><code>${escapeHtml(host.splitADualFormatFullPayload.status)}</code> (${escapeHtml(host.splitADualFormatFullPayload.reconstructedEventsMatched)} events, ${escapeHtml(host.splitADualFormatFullPayload.wrappedContinuationLinesObserved)} wrapped continuation lines)</td>
            </tr>
            <tr>
              <th>Split-B Clock Sandwich</th>
              <td>${badge(host.splitBUserspaceKernelSandwich.status, 'PASS')} (<code>${escapeHtml(host.splitBUserspaceKernelSandwich.inequalityVerified)}</code>)</td>
            </tr>
            <tr>
              <th><code>native-gate</code> Verdicts</th>
              <td>
                <code>qnx-default</code>: ${badge(`${host.nativeGateVerdicts.qnxDefault.verdict} (exit ${host.nativeGateVerdicts.qnxDefault.exitCode})`, host.nativeGateVerdicts.qnxDefault.verdict === 'PASS' ? 'PASS' : 'FAIL')}
                &nbsp;|&nbsp;
                <code>strict-z</code>: ${host.nativeGateVerdicts.strictZ ? `${badge(`${host.nativeGateVerdicts.strictZ.verdict} (exit ${host.nativeGateVerdicts.strictZ.exitCode})`, host.nativeGateVerdicts.strictZ.verdict === 'PASS' ? 'PASS' : 'FAIL')} (8/8 vector identical)` : '<em>not included in single-format folder</em>'}
              </td>
            </tr>
          </tbody>
        </table>

        <h3>Per-Job Host Derived Dispatch-Start Latency (Budget: 50.000 ms)</h3>
        <table>
          <thead>
            <tr>
              <th scope="col">Job</th>
              <th scope="col"><code>release&rarr;RUN</code> (cycles)</th>
              <th scope="col"><code>release&rarr;RUN</code> (ms)</th>
              <th scope="col">64-Bit Upper Word</th>
              <th scope="col">Gate Status</th>
            </tr>
          </thead>
          <tbody>
            ${hostResultRows}
          </tbody>
        </table>

        ${
          faultRows
            ? `<h3>Read-Only <code>%TEMP%</code> Negative Fault Contrasts (Originals Untouched)</h3>
        <table>
          <thead><tr><th scope="col">Injected Fault</th><th scope="col">Gate Verdict</th><th scope="col">Isolation</th><th scope="col">Reason</th></tr></thead>
          <tbody>${faultRows}</tbody>
        </table>`
            : ''
        }
      </section>
    </div>

    <section aria-label="Epistemic and Common-Mode Provenance Boundaries">
      <h2>4-Row Provenance &amp; Common-Mode Boundary Matrix</h2>
      <table>
        <tbody>
          <tr>
            <th style="width:24%;">1. Directly Proven</th>
            <td>Guest manifest SHA-256 continuity, full-width 64-bit upper-word preservation (zero estimation), 1:1 full-event name+payload parity across wrapped/nowrap exports (when paired), and 50ms dispatch-start compliance under locked <code>native-gate.mjs</code>.</td>
          </tr>
          <tr>
            <th>2. Shared Decoder Limit</th>
            <td>Both <code>trace.original</code> and <code>format-z.nowrap</code> are produced by QNX <code>traceprinter 1.02</code>; text-pair parity rules out post-export tampering and parser drift, not common-mode bugs inside <code>traceprinter</code> itself.</td>
          </tr>
          <tr>
            <th>3. Cross-Channel Anchor</th>
            <td>Independent userspace <code>ClockCycles()</code> stdout ledger (<code>ledger.original</code>) brackets every kernel <code>EVENT:161/162/164</code> and <code>THRUNNING</code> timestamp in 64-bit <code>BigInt</code> arithmetic.</td>
          </tr>
          <tr>
            <th>4. Explicitly Not Claimed</th>
            <td>Does NOT measure job completion duration or physical hardware WCET, does NOT cryptographically attest target hardware origin (<code>USER_SUPPLIED_QNX8_EXPORT_ORIGIN_NOT_ATTESTED</code>), and is NOT a live video recording or official contest score.</td>
          </tr>
        </tbody>
      </table>
    </section>
  </main>
</body>
</html>
`;
}

export function parseWaveCliSpec(spec) {
  const m = /^(\d+):(.+)$/.exec(String(spec ?? '').trim());
  if (!m) {
    throw new Error(
      `Invalid --wave specification (expected <num>:<captureRoot>[:<nowrapRoot>]): ${spec}`,
    );
  }
  const waveNumber = Number(m[1]);
  const rest = m[2];
  const startsWithWinDrive = /^[A-Za-z]:(?:[\\/]|$)/.test(rest);
  const sepIdx = startsWithWinDrive ? rest.indexOf(':', 2) : rest.indexOf(':');

  let captureRoot;
  let nowrapRoot = null;
  if (sepIdx === -1) {
    captureRoot = rest;
  } else {
    captureRoot = rest.slice(0, sepIdx);
    nowrapRoot = rest.slice(sepIdx + 1);
  }

  if (!captureRoot || (sepIdx !== -1 && !nowrapRoot)) {
    throw new Error(`Invalid --wave path components in specification: ${spec}`);
  }
  if (nowrapRoot && !/^[A-Za-z]:(?:[\\/]|$)/.test(nowrapRoot) && nowrapRoot.includes(':')) {
    throw new Error(`Ambiguous extra colon in --wave nowrapRoot: ${spec}`);
  }
  return { waveNumber, captureRoot, nowrapRoot };
}

export function isPathInsideRoot(
  candidatePath,
  rootPath,
  forceWin32 = process.platform === 'win32',
) {
  if (!candidatePath || !rootPath) return false;
  const isWinStyle =
    forceWin32 ||
    /^[A-Za-z]:[\\/]/.test(candidatePath) ||
    /^[A-Za-z]:[\\/]/.test(rootPath) ||
    candidatePath.startsWith('\\\\') ||
    rootPath.startsWith('\\\\');
  const pMod = isWinStyle ? win32 : posix;
  const normCand = isWinStyle
    ? pMod.resolve(candidatePath).toLowerCase()
    : pMod.resolve(candidatePath);
  const normRoot = isWinStyle
    ? pMod.resolve(rootPath).toLowerCase()
    : pMod.resolve(rootPath);
  if (normCand === normRoot) return true;
  const rel = pMod.relative(normRoot, normCand);
  return rel !== '' && !rel.startsWith('..') && !pMod.isAbsolute(rel);
}

export function assertOutputOutsideCaptureRoots(
  outPath,
  waves,
  forceWin32 = process.platform === 'win32',
) {
  if (!outPath) return;
  for (const w of waves ?? []) {
    if (w.captureRoot && isPathInsideRoot(outPath, w.captureRoot, forceWin32)) {
      throw new Error(
        `REFUSING_TO_WRITE_INSIDE_READONLY_CAPTURE_ROOT:${outPath}_is_inside_${w.captureRoot}`,
      );
    }
    if (w.nowrapRoot && isPathInsideRoot(outPath, w.nowrapRoot, forceWin32)) {
      throw new Error(
        `REFUSING_TO_WRITE_INSIDE_READONLY_CAPTURE_ROOT:${outPath}_is_inside_${w.nowrapRoot}`,
      );
    }
  }
}

export function parseCliArgs(args, defaultBaseDir) {
  let gatePath = join(defaultBaseDir, 'native-gate.mjs');
  let referencePath = null;
  let auditRefOnly = false;
  let singleCaseDir = null;
  let singleNowrapDir = null;
  let guestManifestPath = null;
  let displayCardPath = null;
  let requireVisibleDisplayCard = false;
  let verifyReceiptPath = null;
  let tempContrasts = ['truncated', 'no_ledger'];
  let syntheticFixture = false;
  let writeErrorReceipt = false;
  let outJson = null;
  let outHtml = null;
  let outDir = null;
  let demoReadonly = false;
  let demoBanner = false;

  const waves = [];
  const namedWaveMap = new Map();
  let pendingWaveNum = null;

  const upsertNamedWave = (num, field, val) => {
    const cur = namedWaveMap.get(num) ?? { waveNumber: num, captureRoot: null, nowrapRoot: null };
    cur[field] = val;
    namedWaveMap.set(num, cur);
  };

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--gate' && args[i + 1]) {
      gatePath = args[++i];
    } else if (a === '--reference' && args[i + 1]) {
      referencePath = args[++i];
    } else if (a === '--audit-reference' && args[i + 1]) {
      referencePath = args[++i];
      auditRefOnly = true;
    } else if (a === '--single-case' && args[i + 1]) {
      singleCaseDir = args[++i];
    } else if (a === '--single-nowrap-dir' && args[i + 1]) {
      singleNowrapDir = args[++i];
    } else if (a === '--guest-manifest' && args[i + 1]) {
      guestManifestPath = args[++i];
    } else if (a === '--display-card' && args[i + 1]) {
      displayCardPath = args[++i];
    } else if (a === '--require-visible-display') {
      requireVisibleDisplayCard = true;
    } else if (a === '--with-temp-contrast' && args[i + 1]) {
      const raw = args[++i].trim();
      tempContrasts = raw === 'none' ? [] : raw.split(',').map((s) => s.trim()).filter(Boolean);
    } else if (a === '--verify-receipt' && args[i + 1]) {
      verifyReceiptPath = args[++i];
    } else if (a === '--synthetic-fixture') {
      syntheticFixture = true;
    } else if (a === '--write-error-receipt') {
      writeErrorReceipt = true;
    } else if (a === '--wave' && args[i + 1]) {
      waves.push(parseWaveCliSpec(args[++i]));
    } else if ((a === '--wave-num' || a === '--wave-id') && args[i + 1]) {
      const wn = Number(args[++i]);
      if (!Number.isInteger(wn) || wn < 1) {
        throw new Error(`Invalid wave number: ${args[i]}`);
      }
      pendingWaveNum = wn;
    } else if (a === '--capture-root' && args[i + 1]) {
      const wn = pendingWaveNum ?? waves.length + namedWaveMap.size + 1;
      upsertNamedWave(wn, 'captureRoot', args[++i]);
      pendingWaveNum = wn;
    } else if (a === '--nowrap-root' && args[i + 1]) {
      const wn = pendingWaveNum ?? 1;
      upsertNamedWave(wn, 'nowrapRoot', args[++i]);
    } else if ((a === '--wave3-root' || a === '--wave3') && args[i + 1]) {
      upsertNamedWave(3, 'captureRoot', args[++i]);
    } else if ((a === '--wave3-nowrap-root' || a === '--wave3-nowrap') && args[i + 1]) {
      upsertNamedWave(3, 'nowrapRoot', args[++i]);
    } else if ((a === '--wave4-root' || a === '--wave4') && args[i + 1]) {
      upsertNamedWave(4, 'captureRoot', args[++i]);
    } else if ((a === '--wave4-nowrap-root' || a === '--wave4-nowrap') && args[i + 1]) {
      upsertNamedWave(4, 'nowrapRoot', args[++i]);
    } else if (a === '--out-json' && args[i + 1]) {
      outJson = args[++i];
    } else if (a === '--out-html' && args[i + 1]) {
      outHtml = args[++i];
    } else if (a === '--out-dir' && args[i + 1]) {
      outDir = args[++i];
    } else if (a === '--demo-readonly') {
      demoReadonly = true;
    } else if (a === '--demo-banner') {
      demoBanner = true;
    } else {
      throw new Error(`Unknown or incomplete option: ${a}`);
    }
  }

  const sortedNamed = [...namedWaveMap.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([, v]) => {
      if (!v.captureRoot) {
        throw new Error(`Wave ${v.waveNumber} has --nowrap-root without a --capture-root`);
      }
      return v;
    });

  const combinedWaves = [...waves, ...sortedNamed];
  const protectedRoots = [
    ...combinedWaves,
    ...(singleCaseDir
      ? [{ captureRoot: singleCaseDir, nowrapRoot: singleNowrapDir }]
      : []),
  ];

  const defaultJsonName = singleCaseDir
    ? 'r39-verification-receipt.json'
    : 'r39-verification-report.json';
  const defaultHtmlName = singleCaseDir
    ? 'r39-judge-compare.html'
    : 'r39-demo-report.html';

  if (demoReadonly && !outJson && !outHtml) {
    const baseOut = outDir ?? join(tmpdir(), 'tracegate-r39-demo');
    outJson = join(baseOut, defaultJsonName);
    outHtml = join(baseOut, defaultHtmlName);
  } else if (outDir) {
    if (!outJson) outJson = join(outDir, defaultJsonName);
    if (!outHtml) outHtml = join(outDir, defaultHtmlName);
  }

  assertOutputOutsideCaptureRoots(outJson, protectedRoots);
  assertOutputOutsideCaptureRoots(outHtml, protectedRoots);

  return {
    gatePath,
    referencePath,
    auditRefOnly,
    singleCaseDir,
    singleNowrapDir,
    guestManifestPath,
    displayCardPath,
    requireVisibleDisplayCard,
    verifyReceiptPath,
    tempContrasts,
    syntheticFixture,
    writeErrorReceipt,
    waves: combinedWaves,
    outJson,
    outHtml,
    demoReadonly,
    demoBanner,
  };
}

export function verifyCaptureWaves({ gatePath, waves, referencePath = null }) {
  const resolvedGatePath = resolve(gatePath);
  const gateSha256 = verifyPinnedNativeGate(resolvedGatePath);
  const refData = referencePath ? JSON.parse(readFileSync(resolve(referencePath), 'utf8')) : null;
  if (refData && refData.gate_sha256 !== gateSha256) {
    throw new Error('Reference gate_sha256 does not match pinned native-gate.mjs');
  }

  const refLookup = new Map();
  if (refData) {
    for (const r of refData.rows) {
      refLookup.set(`${r.wave}:${r.case}`, r);
    }
  }

  const seenGlobalHashes = {
    'raw.kev': new Map(),
    'ledger.original': new Map(),
    'trace.original': new Map(),
    'format-z.nowrap': new Map(),
    allTracesDisjoint: new Map(),
  };

  const tempDir = mkdtempSync(join(tmpdir(), 'tg-r38-eval-'));
  const allRows = [];
  const anomalies = [];
  const observed32BitWrapCrossings = [];
  let totalReconstructedEventsMatched = 0;
  let measuredReleaseToRunningPairs = 0;
  let anySyntheticDetected = false;

  try {
    for (const w of waves) {
      const waveNum = Number(w.waveNumber);
      const capRoot = resolve(w.captureRoot);
      const nwRoot = w.nowrapRoot ? resolve(w.nowrapRoot) : capRoot;

      for (const kind of CASE_KINDS) {
        for (let rep = 1; rep <= 5; rep += 1) {
          const caseName = `${kind}-${rep}`;
          const caseKey = `${waveNum}:${caseName}`;
          const caseDir = join(capRoot, caseName);
          const nowrapDir = join(nwRoot, caseName);

          if (!existsSync(caseDir) || !lstatSync(caseDir).isDirectory()) {
            throw new Error(`Missing capture case directory: ${caseKey}`);
          }
          if (!existsSync(nowrapDir) || !lstatSync(nowrapDir).isDirectory()) {
            throw new Error(`Missing nowrap case directory: ${caseKey}`);
          }

          const preCaseListing = readdirSync(caseDir).sort().join('\0');
          const preNowrapListing = readdirSync(nowrapDir).sort().join('\0');

          const mMain = parseOpenSslManifest(
            join(caseDir, w.nowrapRoot ? 'native-sha256.txt' : 'manifest.sha256'),
          );
          const mNowrap = w.nowrapRoot
            ? parseOpenSslManifest(join(nowrapDir, 'lineage.txt'))
            : mMain;

          const rawBuf = readBoundedBytes(join(caseDir, 'raw.kev'));
          const planBuf = readBoundedBytes(join(caseDir, 'plan.json'), 4096);
          const ledgerBuf = readBoundedBytes(join(caseDir, 'ledger.original'), 64000);
          const traceOrigBuf = readBoundedBytes(join(caseDir, 'trace.original'));
          const formatZBuf = readBoundedBytes(join(nowrapDir, 'format-z.nowrap'));

          const actualShas = {
            'raw.kev': sha256Buf(rawBuf),
            'plan.json': sha256Buf(planBuf),
            'ledger.original': sha256Buf(ledgerBuf),
            'trace.original': sha256Buf(traceOrigBuf),
            'format-z.nowrap': sha256Buf(formatZBuf),
          };

          for (const k of ['raw.kev', 'plan.json', 'ledger.original', 'trace.original']) {
            if (actualShas[k] !== mMain[k]) {
              throw new Error(`MANIFEST_HASH_MISMATCH:${caseKey}/${k}`);
            }
          }
          if (
            mNowrap['raw.kev'] !== mMain['raw.kev'] ||
            actualShas['format-z.nowrap'] !== mNowrap['format-z.nowrap']
          ) {
            throw new Error(`SOURCE_PAIRING_MANIFEST_MISMATCH:${caseKey}`);
          }

          for (const k of ['raw.kev', 'ledger.original', 'trace.original', 'format-z.nowrap']) {
            const prevOwner = seenGlobalHashes[k].get(actualShas[k]);
            if (prevOwner) {
              throw new Error(`DUPLICATE_ARTIFACT_HASH:${k}:${caseKey}_duplicates_${prevOwner}`);
            }
            seenGlobalHashes[k].set(actualShas[k], caseKey);
          }
          for (const tk of ['trace.original', 'format-z.nowrap']) {
            const prevTraceOwner = seenGlobalHashes.allTracesDisjoint.get(actualShas[tk]);
            if (prevTraceOwner) {
              throw new Error(
                `DISJOINT_TRACE_VIOLATION:${caseKey}/${tk}_collides_with_${prevTraceOwner}`,
              );
            }
            seenGlobalHashes.allTracesDisjoint.set(actualShas[tk], `${caseKey}/${tk}`);
          }

          const planObj = JSON.parse(planBuf.toString('utf8'));
          const expectedSessionPattern = new RegExp(
            `^[1-7][0-9a-f]{3}${KIND_SLOT_DIGIT[kind]}00${rep}$`,
          );
          if (!expectedSessionPattern.test(planObj.session ?? '')) {
            throw new Error(
              `SESSION_SLOT_SWAP_DETECTED:${caseKey}_has_session_${planObj.session}`,
            );
          }

          const traceOrigTxt = traceOrigBuf.toString('utf8');
          const formatZTxt = formatZBuf.toString('utf8');
          const ledgerOrigTxt = ledgerBuf.toString('utf8');

          if (detectSyntheticEvidence(rawBuf, ledgerOrigTxt, traceOrigTxt, false)) {
            anySyntheticDetected = true;
          }

          const upperCheck = verifyFullWidth64BitTimestampIntegrity({
            planObj,
            ledgerOriginalTxt: ledgerOrigTxt,
            traceOriginalTxt: traceOrigTxt,
            formatZNowrapTxt: formatZTxt,
          });
          if (!upperCheck.ok) {
            throw new Error(`FAIL_CLOSED_UPPER_BIT_LOSS:${caseKey}:${upperCheck.errorCode}`);
          }

          const originCheck = verifySameOriginDualTraces(traceOrigTxt, formatZTxt);
          if (!originCheck.ok) {
            const detail = originCheck.mismatch
              ? `:${originCheck.mismatch.eventClass}:${originCheck.mismatch.eventName ?? originCheck.mismatch.origEventName ?? ''}:origL${originCheck.mismatch.origLine}_vs_nowrapL${originCheck.mismatch.nowrapLine}`
              : '';
            throw new Error(
              `CROSS_FORMAT_ORIGIN_MISMATCH:${caseKey}:${originCheck.reason}${detail}`,
            );
          }
          totalReconstructedEventsMatched += originCheck.totalReconstructedEventsMatched;

          const ledgerCheck = verifyIndependentLedgerRelation(planObj, ledgerOrigTxt, formatZTxt);
          if (!ledgerCheck.ok) {
            throw new Error(`INDEPENDENT_LEDGER_RELATION_FAILED:${caseKey}:${ledgerCheck.reason}`);
          }

          const planPath = join(caseDir, 'plan.json');
          const evalLedgerPath =
            kind === 'no_ledger'
              ? join(tempDir, `${waveNum}-${caseName}-absent-ledger.tsv`)
              : join(caseDir, 'ledger.original');

          const formatRuns = {};
          for (const [fmtKey, srcBuf, srcPath, cliExtra] of [
            ['strict-z', formatZBuf, join(nowrapDir, 'format-z.nowrap'), []],
            ['qnx-default', traceOrigBuf, join(caseDir, 'trace.original'), ['--format=default']],
          ]) {
            let evalTracePath = srcPath;
            if (kind === 'truncated') {
              const offsets = [];
              for (let idx = 0; idx < srcBuf.length; idx += 1) {
                if (srcBuf[idx] === 10) offsets.push(idx + 1);
              }
              if (offsets.length <= 2) {
                throw new Error(`INSUFFICIENT_LINES_FOR_TRUNCATION:${caseKey}/${fmtKey}`);
              }
              evalTracePath = join(tempDir, `${waveNum}-${caseName}-${fmtKey}.trunc.txt`);
              writeFileSync(
                evalTracePath,
                srcBuf.subarray(0, offsets[Math.floor(offsets.length / 2) - 1]),
              );
            }

            const child = spawnSync(
              process.execPath,
              [resolvedGatePath, 'qnx-export', planPath, evalLedgerPath, evalTracePath, ...cliExtra],
              { encoding: 'utf8', timeout: 10_000, maxBuffer: 2_000_000 },
            );
            if (child.error) {
              throw new Error(`GATE_EXEC_ERROR:${caseKey}/${fmtKey}:${child.error.message}`);
            }
            const parsedOut = JSON.parse(child.stdout);
            formatRuns[fmtKey] = { exitCode: child.status, out: parsedOut };
          }

          if (
            readdirSync(caseDir).sort().join('\0') !== preCaseListing ||
            readdirSync(nowrapDir).sort().join('\0') !== preNowrapListing ||
            sha256Buf(readFileSync(join(caseDir, 'trace.original'))) !==
              actualShas['trace.original'] ||
            sha256Buf(readFileSync(join(nowrapDir, 'format-z.nowrap'))) !==
              actualShas['format-z.nowrap'] ||
            sha256Buf(readFileSync(join(caseDir, 'ledger.original'))) !==
              actualShas['ledger.original']
          ) {
            throw new Error(`ORIGINAL_FILE_OR_DIRECTORY_MUTATION_DETECTED:${caseKey}`);
          }

          const expectedVerdict =
            kind === 'normal'
              ? 'PASS'
              : kind === 'delay' || kind === 'skipped'
                ? 'FAIL'
                : 'NOT_EVALUATED';

          const runZ = formatRuns['strict-z'];
          const runDef = formatRuns['qnx-default'];

          if (
            runZ.out.verdict !== expectedVerdict ||
            runDef.out.verdict !== expectedVerdict ||
            runZ.exitCode !== EXPECTED_EXIT_BY_VERDICT[expectedVerdict] ||
            runDef.exitCode !== EXPECTED_EXIT_BY_VERDICT[expectedVerdict]
          ) {
            throw new Error(
              `UNEXPECTED_GATE_VERDICT:${caseKey}:z=${runZ.out.verdict},def=${runDef.out.verdict},expected=${expectedVerdict}`,
            );
          }

          const vecZ = (runZ.out.jobs ?? []).map((j) => [
            j.job,
            j.status,
            j.releaseToRunCycles ?? null,
          ]);
          const vecDef = (runDef.out.jobs ?? []).map((j) => [
            j.job,
            j.status,
            j.releaseToRunCycles ?? null,
          ]);
          const expectedJobLen = expectedVerdict === 'NOT_EVALUATED' ? 0 : PINNED_JOB_COUNT;

          if (
            vecZ.length !== expectedJobLen ||
            JSON.stringify(vecZ) !== JSON.stringify(vecDef)
          ) {
            throw new Error(`CROSS_FORMAT_JOB_VECTOR_DRIFT:${caseKey}`);
          }

          for (const [jobNum, st, cycStr] of vecZ) {
            if (cycStr !== null) {
              measuredReleaseToRunningPairs += 1;
              const relTicks = ledgerCheck.ledgerJobs[jobNum - 1].release;
              const runTicks = relTicks + BigInt(cycStr);
              if ((relTicks >> 32n) !== (runTicks >> 32n)) {
                observed32BitWrapCrossings.push({
                  wave: waveNum,
                  case: caseName,
                  job: jobNum,
                  status: st,
                  releaseToRunCycles: cycStr,
                  releaseHex: `0x${relTicks.toString(16).padStart(16, '0')}`,
                  runHex: `0x${runTicks.toString(16).padStart(16, '0')}`,
                });
              }
            }
          }

          const rateHz = runZ.out.rateHz ?? originCheck.rateHz;
          const jobsNsVector = vecZ.map(([jobNum, st, cyc]) => [
            jobNum,
            st,
            cyclesToReferenceNs(cyc, rateHz),
          ]);

          if (refLookup.has(caseKey)) {
            const refRow = refLookup.get(caseKey);
            for (const hk of [
              'raw.kev',
              'plan.json',
              'ledger.original',
              'trace.original',
              'format-z.nowrap',
            ]) {
              if (refRow.sha256[hk] !== actualShas[hk]) {
                throw new Error(`REFERENCE_HASH_OR_WAVE_SWAP_MISMATCH:${caseKey}/${hk}`);
              }
            }
            if (
              refRow.result !== expectedVerdict ||
              refRow.worker_tid !== ledgerCheck.workerTid
            ) {
              throw new Error(`REFERENCE_VERDICT_OR_TID_MISMATCH:${caseKey}`);
            }
            if (refRow.jobs_release_to_first_running_ns.length !== jobsNsVector.length) {
              throw new Error(`REFERENCE_JOB_LENGTH_MISMATCH:${caseKey}`);
            }
            for (let j = 0; j < jobsNsVector.length; j += 1) {
              const [rj, rst, rns] = refRow.jobs_release_to_first_running_ns[j];
              const [aj, ast, ans] = jobsNsVector[j];
              const nsClose =
                rns === null && ans === null
                  ? true
                  : rns !== null && ans !== null && Math.abs(rns - ans) <= 1;
              if (rj !== aj || rst !== ast || !nsClose) {
                throw new Error(`REFERENCE_JOB_VECTOR_MISMATCH:${caseKey}/job_${aj}`);
              }
            }
          } else if (refData) {
            throw new Error(`CASE_MISSING_FROM_MEASURED_REFERENCE:${caseKey}`);
          }

          const firstRel = splitFullWidth64Hex(ledgerCheck.ledgerJobs[0].releaseHex16);
          const lastFirst = splitFullWidth64Hex(ledgerCheck.ledgerJobs.at(-1).firstHex16);

          allRows.push({
            wave: waveNum,
            case: caseName,
            kind,
            result: expectedVerdict,
            worker_tid: ledgerCheck.workerTid,
            pid: ledgerCheck.pid,
            rate_hz: rateHz,
            guest_full_width_span: {
              job1Release: firstRel,
              jobLastFirstWork: lastFirst,
            },
            same_origin_envelopes_matched: originCheck.totalKernelEnvelopesMatched,
            same_origin_full_payload_events_matched: originCheck.totalReconstructedEventsMatched,
            wrapped_continuation_lines: originCheck.wrappedContinuationLinesObserved,
            sha256: actualShas,
            jobs_release_to_first_running_cycles: vecZ,
            jobs_release_to_first_running_ns: jobsNsVector,
          });
        }
      }
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }

  const passCases = allRows.filter((r) => r.result === 'PASS').length;
  const failCases = allRows.filter((r) => r.result === 'FAIL').length;
  const neCases = allRows.filter((r) => r.result === 'NOT_EVALUATED').length;
  const falsePasses = allRows.filter((r) => r.kind !== 'normal' && r.result === 'PASS').length;

  return {
    schema: R38_WRAPPER_SCHEMA,
    executionMode: anySyntheticDetected
      ? 'SYNTHETIC_WAVE_VERIFICATION__NOT_REAL_QNX_CAPTURE'
      : 'LIVE_CAPTURE_DIRECTORY_VERIFICATION',
    isSyntheticFixture: anySyntheticDetected,
    screenBadges: buildScreenBadges({ isSyntheticFixture: anySyntheticDetected }),
    prohibitedClaims: PROHIBITED_CLAIMS,
    nativeGateSha256: gateSha256,
    budgetNs: PINNED_BUDGET_NS,
    captures: allRows.length,
    checks: allRows.length * 2,
    matching_pairs: allRows.length,
    totalReconstructedEventsMatched,
    measuredReleaseToRunningPairs,
    observed32BitWrapCrossingsCount: observed32BitWrapCrossings.length,
    observed32BitWrapCrossings,
    verdictCounts: { PASS: passCases, FAIL: failCases, NOT_EVALUATED: neCases },
    false_passes: falsePasses,
    antiCircularityVerified: {
      fullWidth64BitUpperWordIntactZeroEstimation: true,
      sameOriginFullEventNameAndPayloadMatch: true,
      independentUserspaceLedgerClockSandwich: true,
      globalUniqueArtifactsAcrossWaves: true,
      readOnlyCaptureDirectoriesPreserved: true,
    },
    anomalies,
    rows: allRows,
  };
}

export function auditMeasuredReferenceFile({ gatePath, referencePath }) {
  const gateSha256 = verifyPinnedNativeGate(resolve(gatePath));
  const refBuf = readBoundedBytes(resolve(referencePath), 2_000_000);
  const refSha256 = sha256Buf(refBuf);
  const ref = JSON.parse(refBuf.toString('utf8'));

  if (ref.gate_sha256 !== gateSha256) {
    throw new Error('measured-reference.json gate_sha256 mismatch with native-gate.mjs');
  }

  const rawSet = new Set();
  const ledgerSet = new Set();
  const origSet = new Set();
  const fzSet = new Set();
  const allTraceSet = new Set();
  let reconstructedPlanMatches = 0;
  let measuredReleaseToRunningPairs = 0;

  const normalizedRows = ref.rows.map((row) => {
    const m = /^(normal|delay|skipped|truncated|no_ledger)-([1-5])$/.exec(row.case ?? '');
    if (!m) throw new Error(`Unexpected case name in reference: ${row.case}`);
    const kind = m[1];
    const rep = m[2];

    const expectedPlan = `{"session":"19de${KIND_SLOT_DIGIT[kind]}00${rep}","count":8,"budgetNs":50000000}\n`;
    if (sha256Buf(expectedPlan) !== row.sha256['plan.json']) {
      throw new Error(`PLAN_50MS_HASH_MISMATCH:wave_${row.wave}/${row.case}`);
    }
    reconstructedPlanMatches += 1;

    rawSet.add(row.sha256['raw.kev']);
    ledgerSet.add(row.sha256['ledger.original']);
    origSet.add(row.sha256['trace.original']);
    fzSet.add(row.sha256['format-z.nowrap']);
    allTraceSet.add(row.sha256['trace.original']);
    allTraceSet.add(row.sha256['format-z.nowrap']);

    const expectedRes =
      kind === 'normal'
        ? 'PASS'
        : kind === 'delay' || kind === 'skipped'
          ? 'FAIL'
          : 'NOT_EVALUATED';
    if (row.result !== expectedRes) {
      throw new Error(`UNEXPECTED_REFERENCE_RESULT:wave_${row.wave}/${row.case}`);
    }

    const jobs = row.jobs_release_to_first_running_ns ?? [];
    if (expectedRes === 'NOT_EVALUATED' && jobs.length !== 0) {
      throw new Error(`NON_EMPTY_JOBS_ON_NOT_EVALUATED:wave_${row.wave}/${row.case}`);
    }
    if (expectedRes !== 'NOT_EVALUATED' && jobs.length !== PINNED_JOB_COUNT) {
      throw new Error(`WRONG_JOB_COUNT:wave_${row.wave}/${row.case}`);
    }

    for (const [, , ns] of jobs) {
      if (ns !== null) measuredReleaseToRunningPairs += 1;
    }

    if (kind === 'normal') {
      if (!jobs.every(([, st, ns]) => st === 'ON_TIME_START' && ns > 0 && ns <= PINNED_BUDGET_NS)) {
        throw new Error(`INVALID_NORMAL_VECTOR:wave_${row.wave}/${row.case}`);
      }
    } else if (kind === 'delay') {
      if (!jobs.some(([, st, ns]) => st === 'LATE_START' && ns > PINNED_BUDGET_NS)) {
        throw new Error(`MISSING_LATE_START_IN_DELAY:wave_${row.wave}/${row.case}`);
      }
    } else if (kind === 'skipped') {
      if (!jobs.some(([, st, ns]) => st === 'CONFIRMED_NO_START' && ns === null)) {
        throw new Error(`MISSING_CONFIRMED_NO_START_IN_SKIPPED:wave_${row.wave}/${row.case}`);
      }
    }

    return {
      wave: row.wave,
      case: row.case,
      kind,
      result: row.result,
      worker_tid: row.worker_tid,
      reconstructed_session: `19de${KIND_SLOT_DIGIT[kind]}00${rep}`,
      sha256: row.sha256,
      jobs_release_to_first_running_ns: jobs,
    };
  });

  const n = normalizedRows.length;
  if (
    rawSet.size !== n ||
    ledgerSet.size !== n ||
    origSet.size !== n ||
    fzSet.size !== n ||
    allTraceSet.size !== n * 2
  ) {
    throw new Error('DUPLICATE_OR_COLLIDING_HASH_IN_MEASURED_REFERENCE');
  }

  return {
    schema: R38_WRAPPER_SCHEMA,
    executionMode: 'MEASURED_REFERENCE_LEDGER_AUDIT_ONLY__RAW_LOGS_NOT_ATTACHED',
    isSyntheticFixture: false,
    screenBadges: buildScreenBadges({ isSyntheticFixture: false, isOfflineReference: true }),
    prohibitedClaims: PROHIBITED_CLAIMS,
    nativeGateSha256: gateSha256,
    measuredReferenceSha256: refSha256,
    budgetNs: PINNED_BUDGET_NS,
    captures: ref.captures,
    checks: ref.checks,
    matching_pairs: ref.matching_pairs,
    measuredReleaseToRunningPairs,
    false_passes: ref.false_passes,
    reconstructed50msPlansVerified: reconstructedPlanMatches,
    uniqueHashesVerified: {
      rawKev: rawSet.size,
      ledgerOriginal: ledgerSet.size,
      traceOriginal: origSet.size,
      formatZNowrap: fzSet.size,
      disjointTotalTraceFiles: allTraceSet.size,
    },
    verdictCounts: {
      PASS: normalizedRows.filter((r) => r.result === 'PASS').length,
      FAIL: normalizedRows.filter((r) => r.result === 'FAIL').length,
      NOT_EVALUATED: normalizedRows.filter((r) => r.result === 'NOT_EVALUATED').length,
    },
    rows: normalizedRows,
  };
}

export function renderAccessibleHtmlReport(report) {
  const isSynth = Boolean(report.isSyntheticFixture);
  const isLive =
    report.executionMode === 'LIVE_CAPTURE_DIRECTORY_VERIFICATION' ||
    report.executionMode === 'SYNTHETIC_WAVE_VERIFICATION__NOT_REAL_QNX_CAPTURE';

  const modeBanner = isSynth
    ? 'SYNTHETIC WAVE FIXTURE VERIFICATION (Generated without real QNX target logs; NOT physical hardware, NOT live demo footage, NOT an official contest score)'
    : isLive
      ? 'LIVE LOCAL CAPTURE VERIFICATION (Read-only guest full-width 64-bit check + full-event payload match + untouched native-gate.mjs)'
      : 'OFFLINE REFERENCE LEDGER AUDIT ONLY (Derived measured-reference.json verified; raw QNX 64-bit trace logs remain on local machine)';

  const bannerStyle = isSynth
    ? 'background:#fffbeb;border-left:5px solid #b45309;color:#78350f;'
    : 'background:#eef2ff;border-left:5px solid #1e40af;color:#1e3a8a;';

  const wBadges = report.screenBadges ?? buildScreenBadges({ isSyntheticFixture: isSynth, isOfflineReference: !isLive });
  const wOriginStyle = isSynth
    ? 'background:#fef3c7;color:#78350f;border:2px solid #b45309;'
    : isLive
      ? 'background:#dbeafe;color:#1e3a8a;border:2px solid #1d4ed8;'
      : 'background:#e2e8f0;color:#1e293b;border:2px solid #475569;';
  const waveBadgeStripHtml = `<div class="camera-badge-strip" aria-label="Screen Provenance and Verification Badges" style="display:flex;flex-wrap:wrap;gap:8px;margin:0 0 12px 0;">
      <span data-badge-role="origin" style="padding:4px 10px;border-radius:5px;font-size:0.78rem;font-weight:800;${wOriginStyle}">${escapeHtml(wBadges.originBadge)}</span>
      <span data-badge-role="guest-pane" style="padding:4px 10px;border-radius:5px;font-size:0.78rem;font-weight:800;background:#e0e7ff;color:#1e3a8a;border:1px solid #1e40af;">${escapeHtml(wBadges.guestPaneBadge)}</span>
      <span data-badge-role="windows-host-pane" style="padding:4px 10px;border-radius:5px;font-size:0.78rem;font-weight:800;background:#dcfce7;color:#14532d;border:1px solid #0d652d;">${escapeHtml(wBadges.windowsHostPaneBadge)}</span>
      <span data-badge-role="scope-nonclaim" style="padding:4px 10px;border-radius:5px;font-size:0.78rem;font-weight:800;background:#f1f5f9;color:#334155;border:1px solid #64748b;">${escapeHtml(wBadges.scopeAndRecordingBadge)}</span>
    </div>`;

  const fullPayloadKpi = isLive
    ? `${escapeHtml(report.totalReconstructedEventsMatched)} events (${escapeHtml(report.matching_pairs)}/${escapeHtml(report.captures)} pairs)`
    : 'N/A (run on local wave roots)';

  const wrapNote = isLive
    ? `${escapeHtml(report.observed32BitWrapCrossingsCount)} / ${escapeHtml(report.measuredReleaseToRunningPairs)} pairs crossed 2^32 (intact 64-bit)`
    : `${escapeHtml(report.measuredReleaseToRunningPairs)} measured pairs (raw 64-bit timestamps remain local)`;

  const badgeStyle = (res) =>
    res === 'PASS'
      ? 'background:#e6f4ea;color:#0d652d;border:1px solid #0d652d;'
      : res === 'FAIL'
        ? 'background:#fce8e6;color:#a50e0e;border:1px solid #a50e0e;'
        : 'background:#fef7e0;color:#7a4f01;border:1px solid #7a4f01;';

  const rowsHtml = report.rows
    .map((r) => {
      const jobsSummary =
        r.jobs_release_to_first_running_ns.length === 0
          ? '<em>0 jobs (control held as NOT_EVALUATED)</em>'
          : r.jobs_release_to_first_running_ns
              .map(([j, st, ns]) =>
                ns === null ? `J${j}:${st}` : `J${j}:${(ns / 1e6).toFixed(3)}ms(${st})`,
              )
              .join(', ');
      const guestSpanCell = r.guest_full_width_span
        ? `<code>${escapeHtml(r.guest_full_width_span.job1Release.upper32Hex)}_${escapeHtml(r.guest_full_width_span.job1Release.lower32Hex.slice(2))}</code> &rarr; <code>${escapeHtml(r.guest_full_width_span.jobLastFirstWork.upper32Hex)}_${escapeHtml(r.guest_full_width_span.jobLastFirstWork.lower32Hex.slice(2))}</code>`
        : '<em>offline reference summary (no raw 64-bit timestamps attached)</em>';
      const evMatchedCell =
        r.same_origin_full_payload_events_matched !== undefined
          ? `${escapeHtml(r.same_origin_full_payload_events_matched)} (${escapeHtml(r.wrapped_continuation_lines)} wrap)`
          : '<em>offline ref</em>';
      return `<tr>
        <td>Wave ${escapeHtml(r.wave)}</td>
        <td><code>${escapeHtml(r.case)}</code></td>
        <td><code>${escapeHtml(r.sha256['raw.kev'].slice(0, 10))}…</code> / ${guestSpanCell}</td>
        <td style="text-align:right;">${evMatchedCell}</td>
        <td><span style="display:inline-block;padding:2px 8px;border-radius:4px;font-weight:700;${badgeStyle(r.result)}">${escapeHtml(r.result)}</span> (TID ${escapeHtml(r.worker_tid)})</td>
        <td style="font-size:0.84rem;">${jobsSummary}</td>
      </tr>`;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>TraceGate R39 — Guest Full-Width 64-Bit Evidence vs. Windows Host Verification Summary</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; color: #1a1a1a; background: #fafafa; margin: 0; padding: 20px; line-height: 1.45; }
    main { max-width: 1260px; margin: 0 auto; background: #ffffff; border: 1px solid #d0d7de; border-radius: 8px; padding: 20px 24px; }
    h1 { font-size: 1.32rem; margin: 0 0 8px; }
    h2 { font-size: 1.05rem; margin: 20px 0 8px; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; }
    .banner { padding: 10px 14px; border-radius: 6px; font-size: 0.9rem; margin-bottom: 16px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 10px; margin-bottom: 16px; }
    .kpi { border: 1px solid #d0d7de; border-radius: 6px; padding: 10px 12px; background: #f8fafc; }
    .kpi-label { font-size: 0.75rem; color: #4b5563; text-transform: uppercase; letter-spacing: 0.03em; }
    .kpi-val { font-size: 1.1rem; font-weight: 700; margin-top: 2px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
    th, td { border: 1px solid #d0d7de; padding: 6px 8px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 700; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.81rem; }
  </style>
</head>
<body>
  <main aria-label="TraceGate R39 Host Verification Report">
    <h1>TraceGate R39 — Guest Full-Width 64-Bit Lineage vs. Windows Host 50ms Verification Matrix</h1>
    ${waveBadgeStripHtml}
    <div class="banner" style="${bannerStyle}" role="status">
      <strong>Scope &amp; Provenance:</strong> ${escapeHtml(modeBanner)}<br>
      <strong>Pinned Gate SHA-256:</strong> <code>${escapeHtml(report.nativeGateSha256)}</code> (byte-identical) &middot;
      <strong>Upper-Bit Policy:</strong> Fail-closed on any missing/zeroed upper bits (never estimated or filled) &middot;
      <strong>Non-Claims:</strong> Test-matrix outcomes (<code>PASS / FAIL / NOT_EVALUATED</code>) are NOT official contest scores; completion time, physical hardware WCET, and live video footage are NOT claimed here.
    </div>

    <section aria-label="Summary Metrics">
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">Distinct Captures</div><div class="kpi-val">${escapeHtml(report.captures)}</div></div>
        <div class="kpi"><div class="kpi-label">Host Dual-Format Checks</div><div class="kpi-val">${escapeHtml(report.checks)} (${escapeHtml(report.matching_pairs)} pairs agree)</div></div>
        <div class="kpi"><div class="kpi-label">Full Event Name+Payload</div><div class="kpi-val">${fullPayloadKpi}</div></div>
        <div class="kpi"><div class="kpi-label">Test-Matrix Outcomes</div><div class="kpi-val">${escapeHtml(report.verdictCounts.PASS)} PASS / ${escapeHtml(report.verdictCounts.FAIL)} FAIL / ${escapeHtml(report.verdictCounts.NOT_EVALUATED)} NE</div></div>
        <div class="kpi"><div class="kpi-label">False Passes</div><div class="kpi-val">${escapeHtml(report.false_passes)}</div></div>
        <div class="kpi"><div class="kpi-label">64-Bit 2^32 Crossings</div><div class="kpi-val">${wrapNote}</div></div>
      </div>
    </section>

    <section aria-label="Guest Evidence vs Host Verification Table">
      <h2>Guest Raw SHA / Full-Width 64-Bit Span vs. Windows Host Verification Results (${escapeHtml(report.rows.length)} Cases)</h2>
      <table>
        <thead>
          <tr>
            <th scope="col">Wave</th>
            <th scope="col">Case</th>
            <th scope="col" style="background:#dbeafe;">Guest Original: <code>raw.kev</code> SHA &amp; 64-Bit Timestamp Span (<code>Upper32_Lower32</code>)</th>
            <th scope="col" style="background:#dcfce7;">Host Full-Payload Events</th>
            <th scope="col" style="background:#dcfce7;">Host Gate Verdict</th>
            <th scope="col" style="background:#dcfce7;">Host Derived Release-to-First-Running Vector (50ms Budget)</th>
          </tr>
        </thead>
        <tbody>
          ${rowsHtml}
        </tbody>
      </table>
    </section>
  </main>
</body>
</html>
`;
}

export function formatDemoSummaryBanner(report, reportPaths = {}) {
  const lines = [
    '========================================================================',
    ' TraceGate R39 — Read-Only Full-Width 64-Bit & Full-Payload Verification',
    '========================================================================',
    ` Mode              : ${report.executionMode}`,
    ` Synthetic Fixture : ${Boolean(report.isSyntheticFixture)}`,
    ` Pinned Gate SHA   : ${report.nativeGateSha256}`,
    ` Captures / Checks : ${report.captures} captures / ${report.checks} checks (${report.matching_pairs} pairs matched)`,
    ` Matrix Outcomes   : ${report.verdictCounts.PASS} PASS / ${report.verdictCounts.FAIL} FAIL / ${report.verdictCounts.NOT_EVALUATED} NOT_EVALUATED (false_passes=${report.false_passes})`,
  ];
  if (report.totalReconstructedEventsMatched !== undefined) {
    lines.push(
      ` Full Payload Sync : ${report.totalReconstructedEventsMatched} reconstructed events matched 1:1 (name + payload)`,
    );
    lines.push(
      ` 64-Bit Rollovers  : ${report.observed32BitWrapCrossingsCount} / ${report.measuredReleaseToRunningPairs} measured pairs crossed 2^32 (intact 64-bit, 0 estimation)`,
    );
  } else {
    lines.push(
      ` Measured Pairs    : ${report.measuredReleaseToRunningPairs} release->RUNNING pairs verified in reference ledger`,
    );
  }
  if (reportPaths.outJson) lines.push(` Read-Only JSON    : ${reportPaths.outJson}`);
  if (reportPaths.outHtml) lines.push(` Read-Only HTML    : ${reportPaths.outHtml}`);
  lines.push('========================================================================');
  return lines.join('\n');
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
  let cli;
  try {
    cli = parseCliArgs(process.argv.slice(2), here);
  } catch (err) {
    console.error(String(err.message ?? err));
    process.exit(64);
  }

  try {
    if (cli.verifyReceiptPath) {
      const saved = JSON.parse(readFileSync(resolve(cli.verifyReceiptPath), 'utf8'));
      const verified = verifySavedReceiptIntegrity(saved);
      console.log(JSON.stringify(verified, null, 2));
      process.exit(0);
    }

    if (cli.singleCaseDir) {
      const receipt = buildSingleCaptureReceipt({
        gatePath: cli.gatePath,
        caseDir: cli.singleCaseDir,
        nowrapDir: cli.singleNowrapDir,
        guestManifestPath: cli.guestManifestPath,
        displayCardPath: cli.displayCardPath,
        requireVisibleDisplayCard: cli.requireVisibleDisplayCard,
        tempContrasts: cli.tempContrasts,
        forceSyntheticLabel: cli.syntheticFixture,
        allowErrorReceiptObject: cli.writeErrorReceipt,
      });

      const reportPaths = {};
      if (cli.outJson) {
        const rj = resolve(cli.outJson);
        mkdirSync(dirname(rj), { recursive: true });
        writeFileSync(rj, `${JSON.stringify(receipt, null, 2)}\n`, 'utf8');
        reportPaths.outJson = rj;
      }
      if (cli.outHtml) {
        const rh = resolve(cli.outHtml);
        mkdirSync(dirname(rh), { recursive: true });
        writeFileSync(rh, renderSingleCaseCompareHtml(receipt), 'utf8');
        reportPaths.outHtml = rh;
      }

      if (cli.demoBanner) {
        console.error(formatSingleCaseTerminalReceipt(receipt));
      }

      if (receipt.status === 'ERROR_FAIL_CLOSED') {
        console.error(`FAIL_CLOSED_UPPER_BIT_LOSS:${receipt.errorCode}`);
        process.exit(1);
      }

      console.log(
        JSON.stringify(
          {
            schema: receipt.schema,
            receiptId: receipt.receiptId,
            status: receipt.status,
            provenanceClass: receipt.provenanceBoundary.provenanceClass,
            isSyntheticFixture: receipt.provenanceBoundary.isSyntheticFixture,
            nativeGateSha256: receipt.oracleLock.nativeGateSha256,
            receiptPayloadSha256: receipt.receiptPayloadSha256,
            visibleDisplayAttached: Boolean(receipt.visibleScreenDisplayVerification?.present),
            visibleRunId: receipt.visibleScreenDisplayVerification?.card?.runId ?? null,
            visibleEphemeralRandomValue:
              receipt.visibleScreenDisplayVerification?.card?.ephemeralRandomValue ?? null,
            upperBit64Status: receipt.windowsHostVerification.upperBit64Integrity.status,
            upperBitsEstimatedOrFilled:
              receipt.windowsHostVerification.upperBit64Integrity.upperBitsEstimatedOrFilled,
            qnxDefaultVerdict: receipt.windowsHostVerification.nativeGateVerdicts.qnxDefault.verdict,
            strictZVerdict:
              receipt.windowsHostVerification.nativeGateVerdicts.strictZ?.verdict ?? null,
            ...(Object.keys(reportPaths).length > 0 ? { reportPaths } : {}),
          },
          null,
          2,
        ),
      );
      process.exit(0);
    }

    const report = cli.auditRefOnly
      ? auditMeasuredReferenceFile({ gatePath: cli.gatePath, referencePath: cli.referencePath })
      : cli.waves.length > 0
        ? verifyCaptureWaves({
            gatePath: cli.gatePath,
            waves: cli.waves,
            referencePath: cli.referencePath,
          })
        : null;

    if (!report) {
      console.error(
        [
          'Usage:',
          '  1) Single Capture Reproducible Receipt & Guest-vs-Host Compare HTML (Read-Only):',
          '       node r39-host-verify-wrapper.mjs --single-case <D:\\path\\fresh-run> [--demo-readonly] [--demo-banner]',
          '  2) Re-verify a Saved R36 JSON Receipt:',
          '       node r39-host-verify-wrapper.mjs --verify-receipt <r39-verification-receipt.json>',
          '  3) Multi-Wave Verification (Colon-Free Windows Flags):',
          '       node r39-host-verify-wrapper.mjs --wave3-root <D:\\path\\wave3> --wave4-root <D:\\path\\wave4> [--reference measured-reference.json] [--demo-readonly]',
          '  4) Offline Reference Audit:',
          '       node r39-host-verify-wrapper.mjs --audit-reference measured-reference.json [--demo-readonly]',
        ].join('\n'),
      );
      process.exit(64);
    }

    const reportPaths = {};
    if (cli.outJson) {
      const resolvedJson = resolve(cli.outJson);
      mkdirSync(dirname(resolvedJson), { recursive: true });
      writeFileSync(resolvedJson, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
      reportPaths.outJson = resolvedJson;
    }
    if (cli.outHtml) {
      const resolvedHtml = resolve(cli.outHtml);
      mkdirSync(dirname(resolvedHtml), { recursive: true });
      writeFileSync(resolvedHtml, renderAccessibleHtmlReport(report), 'utf8');
      reportPaths.outHtml = resolvedHtml;
    }

    if (cli.demoBanner) {
      console.error(formatDemoSummaryBanner(report, reportPaths));
    }

    console.log(
      JSON.stringify(
        {
          schema: report.schema,
          executionMode: report.executionMode,
          isSyntheticFixture: report.isSyntheticFixture,
          nativeGateSha256: report.nativeGateSha256,
          captures: report.captures,
          checks: report.checks,
          matching_pairs: report.matching_pairs,
          ...(report.totalReconstructedEventsMatched !== undefined
            ? {
                totalReconstructedEventsMatched: report.totalReconstructedEventsMatched,
                measuredReleaseToRunningPairs: report.measuredReleaseToRunningPairs,
                observed32BitWrapCrossingsCount: report.observed32BitWrapCrossingsCount,
              }
            : {
                measuredReleaseToRunningPairs: report.measuredReleaseToRunningPairs,
              }),
          verdictCounts: report.verdictCounts,
          false_passes: report.false_passes,
          ...(Object.keys(reportPaths).length > 0 ? { reportPaths } : {}),
        },
        null,
        2,
      ),
    );
  } catch (err) {
    console.error(String(err.message ?? err));
    process.exit(1);
  }
}
