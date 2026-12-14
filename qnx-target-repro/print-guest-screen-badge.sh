#!/bin/sh
# TraceGate R41 — Read-Only QNX 8.0 Guest Screen Display Card Printer (Pure POSIX sh, Zero sed)
# Prints the 5-row Visible Demo Card in the EXACT SAME 1..5 sequence as the Windows Host screen.
#
# R41 QNX 8.0 POSIX Portability Fix:
#   Eliminates non-POSIX GNU sed BRE group alternation (which fails on QNX 8 BSD/POSIX sed).
#   Uses 100% pure POSIX sh built-ins (while read, case, ${#var}, parameter expansion) to validate:
#     - Strict 1 -> 2 -> 3 -> 4 -> 5 row order,
#     - 1_RUN_ID prefix (TG39-RUN- / TG40-RUN- / TG41-RUN-), exact lengths, lowercase hex format,
#     - 1_RUN_ID embedded 8-hex session == 3_SESSION_HEX (VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH),
#     - 2_EPHEMERAL_RANDOM_VALUE, 4_RAW_KEV_SHA256_12_4, and 5_TRACE_ORIG_SHA256_12_4 formats.
# Refuses to display a live QNX guest badge unless uname -s == QNX (--dry-run-preview allowed for layout check).

set -eu

PREVIEW_MODE=0
if [ "${1:-}" = "--dry-run-preview" ]; then
  PREVIEW_MODE=1
  shift
fi

CASE_DIR="${1:-.}"
SYS_NAME="$(uname -s 2>/dev/null || printf 'UNKNOWN')"
SYS_REL="$(uname -r 2>/dev/null || printf 'UNKNOWN')"

if [ "$PREVIEW_MODE" -eq 1 ]; then
  PANE_HEADER="DRY-RUN PREVIEW ONLY (NOT A LIVE QNX 8.0 GUEST)"
  printf '%s\n' '+------------------------------------------------------------------------------------+'
  printf '%s\n' '| [BADGE: DRY-RUN HOST PREVIEW ONLY — NOT RUNNING ON A LIVE QNX 8.0 GUEST]           |'
  printf '%s\n' '| Physical hardware testing & live filming are NOT claimed by this preview.          |'
  printf '%s\n' '+------------------------------------------------------------------------------------+'
else
  if [ "$SYS_NAME" != "QNX" ]; then
    printf '%s\n' '[ERROR] Not running on QNX (uname -s != QNX). Refusing to print live QNX guest badge.' >&2
    printf '%s\n' 'Use --dry-run-preview only to inspect layout on a non-QNX host.' >&2
    exit 2
  fi
  case "$SYS_REL" in
    8.*) ;;
    *)
      printf '%s\n' "[ERROR] Expected QNX 8.x guest release, got: $SYS_REL" >&2
      exit 2
      ;;
  esac
  PANE_HEADER="QNX 8.0 GUEST SCREEN (QEMU VIRTUAL TARGET)"
  printf '%s\n' '+------------------------------------------------------------------------------------+'
  printf '%s\n' '| [BADGE: QNX 8.0 GUEST TARGET (QEMU VIRTUAL) — UNTOUCHED CAPTURE & SHA ORIGIN]      |'
  printf '%s\n' '| Scope: Single-vCPU Virtual Guest | Physical Hardware WCET: NOT TESTED / NOT CLAIMED|'
  printf '%s\n' '+------------------------------------------------------------------------------------+'
fi

CARD_FILE="$CASE_DIR/ephemeral-display-card.txt"
if [ ! -f "$CARD_FILE" ]; then
  printf '[ERROR] Missing required visible display card: %s\n' "$CARD_FILE" >&2
  exit 2
fi

CR="$(printf '\r')"
SCHEMA_VAL=""
R1=""
R2=""
R3=""
R4=""
R5=""
SEEN_ORDER=""

while IFS= read -r raw_line || [ -n "$raw_line" ]; do
  line="${raw_line%"$CR"}"
  case "$line" in
    ''|'#'*) continue ;;
    *=*)
      k="${line%%=*}"
      v="${line#*=}"
      ;;
    *) continue ;;
  esac
  case "$k" in
    SCHEMA)
      SCHEMA_VAL="$v"
      ;;
    1_RUN_ID)
      R1="$v"
      SEEN_ORDER="${SEEN_ORDER}1,"
      ;;
    2_EPHEMERAL_RANDOM_VALUE)
      R2="$v"
      SEEN_ORDER="${SEEN_ORDER}2,"
      ;;
    3_SESSION_HEX)
      R3="$v"
      SEEN_ORDER="${SEEN_ORDER}3,"
      ;;
    4_RAW_KEV_SHA256_12_4)
      R4="$v"
      SEEN_ORDER="${SEEN_ORDER}4,"
      ;;
    5_TRACE_ORIG_SHA256_12_4)
      R5="$v"
      SEEN_ORDER="${SEEN_ORDER}5,"
      ;;
    [1-5]_*)
      SEEN_ORDER="${SEEN_ORDER}X,"
      ;;
  esac
done < "$CARD_FILE"

if [ "$SCHEMA_VAL" != "tracegate.r39.ephemeral-display-card.v1" ]; then
  printf '[ERROR] VISIBLE_DISPLAY_MISSING: missing or invalid SCHEMA in %s\n' "$CARD_FILE" >&2
  exit 2
fi

if [ -z "$R1" ] || [ -z "$R2" ] || [ -z "$R3" ] || [ -z "$R4" ] || [ -z "$R5" ]; then
  printf '[ERROR] Incomplete visible display card (missing one or more of rows 1..5): %s\n' "$CARD_FILE" >&2
  exit 2
fi

if [ "$SEEN_ORDER" != "1,2,3,4,5," ]; then
  printf '[ERROR] VISIBLE_DISPLAY_ORDER_MISMATCH: expected row order 1..5, got (%s) in %s\n' "$SEEN_ORDER" "$CARD_FILE" >&2
  exit 2
fi

# 1) Validate 3_SESSION_HEX: exact 8 chars, lowercase hex starting with 1..7
if [ "${#R3}" -ne 8 ]; then
  printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 3_SESSION_HEX length (%s) in %s\n' "$R3" "$CARD_FILE" >&2
  exit 2
fi
case "$R3" in
  [1-7][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
  *)
    printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 3_SESSION_HEX (%s) in %s\n' "$R3" "$CARD_FILE" >&2
    exit 2
    ;;
esac

# 2) Validate 1_RUN_ID using pure POSIX sh case + length + lowercase hex + embedded session match
if [ "${#R1}" -lt 22 ] || [ "${#R1}" -gt 26 ]; then
  printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 1_RUN_ID length (%s) in %s\n' "$R1" "$CARD_FILE" >&2
  exit 2
fi

case "$R1" in
  TG39-RUN-*|TG40-RUN-*|TG41-RUN-*)
    R1_BODY="${R1#TG??-RUN-}"
    ;;
  *)
    printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 1_RUN_ID prefix (%s) in %s\n' "$R1" "$CARD_FILE" >&2
    exit 2
    ;;
esac

case "$R1_BODY" in
  *-*-*|*-|'-'*|*[!-0-9a-f]*)
    printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 1_RUN_ID (%s) in %s\n' "$R1" "$CARD_FILE" >&2
    exit 2
    ;;
  *-*)
    R1_EMBEDDED_SESSION="${R1_BODY%%-*}"
    R1_SUFFIX="${R1_BODY#*-}"
    ;;
  *)
    printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 1_RUN_ID (%s) in %s\n' "$R1" "$CARD_FILE" >&2
    exit 2
    ;;
esac

if [ "${#R1_EMBEDDED_SESSION}" -ne 8 ]; then
  printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 1_RUN_ID session length (%s) in %s\n' "$R1" "$CARD_FILE" >&2
  exit 2
fi
case "$R1_EMBEDDED_SESSION" in
  [1-7][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
  *)
    printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 1_RUN_ID session hex (%s) in %s\n' "$R1" "$CARD_FILE" >&2
    exit 2
    ;;
esac

if [ "${#R1_SUFFIX}" -lt 4 ] || [ "${#R1_SUFFIX}" -gt 8 ]; then
  printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 1_RUN_ID suffix length (%s) in %s\n' "$R1" "$CARD_FILE" >&2
  exit 2
fi
case "$R1_SUFFIX" in
  ''|*[!0-9a-f]*)
    printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 1_RUN_ID suffix hex (%s) in %s\n' "$R1" "$CARD_FILE" >&2
    exit 2
    ;;
esac

if [ "$R1_EMBEDDED_SESSION" != "$R3" ]; then
  printf '[ERROR] VISIBLE_DISPLAY_RUN_ID_SESSION_MISMATCH: 1_RUN_ID session (%s) != 3_SESSION_HEX (%s) in %s\n' "$R1_EMBEDDED_SESSION" "$R3" "$CARD_FILE" >&2
  exit 2
fi

# 3) Validate 2_EPHEMERAL_RANDOM_VALUE (XXXX-XXXX-XXXX-XXXX uppercase hex, non-zero)
if [ "${#R2}" -ne 19 ] || [ "$R2" = "0000-0000-0000-0000" ]; then
  printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 2_EPHEMERAL_RANDOM_VALUE (%s) in %s\n' "$R2" "$CARD_FILE" >&2
  exit 2
fi
case "$R2" in
  [0-9A-F][0-9A-F][0-9A-F][0-9A-F]-[0-9A-F][0-9A-F][0-9A-F][0-9A-F]-[0-9A-F][0-9A-F][0-9A-F][0-9A-F]-[0-9A-F][0-9A-F][0-9A-F][0-9A-F]) ;;
  *)
    printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed 2_EPHEMERAL_RANDOM_VALUE (%s) in %s\n' "$R2" "$CARD_FILE" >&2
    exit 2
    ;;
esac

# 4) Validate 4_RAW_KEV_SHA256_12_4 and 5_TRACE_ORIG_SHA256_12_4 (12hex..4hex)
for sha_val in "$R4" "$R5"; do
  if [ "${#sha_val}" -ne 18 ]; then
    printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed SHA_12_4 length (%s) in %s\n' "$sha_val" "$CARD_FILE" >&2
    exit 2
  fi
  case "$sha_val" in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]..[0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *)
      printf '[ERROR] VISIBLE_DISPLAY_INVALID_TOKEN: malformed SHA_12_4 (%s) in %s\n' "$sha_val" "$CARD_FILE" >&2
      exit 2
      ;;
  esac
done

printf '[GUEST UNAME   ] %s\n' "$(uname -a)"
printf '%s\n' '+------------------------------------------------------------------------------------+'
printf '| [R39 VISIBLE DEMO CARD — %-56s]|\n' "$PANE_HEADER"
printf '%s\n' '| Compare Rows 1..5 in exact order across QNX Guest Screen & Windows Host Screen:   |'
printf '|   1. RUN_ID                 : %-52s|\n' "$R1"
printf '|   2. EPHEMERAL_RANDOM_VALUE : %-52s|\n' "$R2"
printf '|   3. SESSION_HEX            : %-52s|\n' "$R3"
printf '|   4. RAW_KEV_SHA256_12_4    : %-52s|\n' "$R4"
printf '|   5. TRACE_ORIG_SHA256_12_4 : %-52s|\n' "$R5"
printf '%s\n' '+------------------------------------------------------------------------------------+'
