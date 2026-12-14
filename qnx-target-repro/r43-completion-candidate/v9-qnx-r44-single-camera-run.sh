#!/bin/sh
# TraceGate R44 — Uncut Single-Take QNX 8.0 1-vCPU Virtual Guest Demo Script (Zero File Deletion)
# File: qnx-target-repro/r43-completion-candidate/v9-qnx-r44-single-camera-run.sh
#
# Stages 1..3 of the Uncut 4-Stage Demo (Queue Release -> Schedule -> Normal Completion -> Windows Audit):
#   - Pure POSIX sh (zero GNU sed extensions, zero rm/unlink commands — never deletes prior files).
#   - Runs tracegate-workload-r43-candidate (8 normal jobs) under tracelogger on QNX 8.0 1-vCPU VM.
#   - Exports trace.original (%-18z wrapped) and format-z.nowrap (-n %z) from the same raw.kev.
#   - Writes manifest.sha256 + ephemeral-display-card.txt (1_RUN_ID embedding exact 3_SESSION_HEX)
#     and prints the 1..5 Visible Demo Card via ../print-guest-screen-badge.sh.

set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 4 ]; then
  printf '%s\n' 'Usage: sh ./v9-qnx-r44-single-camera-run.sh NEW_RUN_DIR /authorized/path/to/traceprinter [EXP_COMPLETION_REF_NS] [WORK_US]' >&2
  exit 64
fi

RUN_DIR="$1"
TP_BIN="$2"
EXP_REF_NS="${3:-80000000}"
WORK_US="${4:-3000}"

case "$RUN_DIR" in
  ''|.*|*/*|*[!A-Za-z0-9_-]*)
    printf '%s\n' 'NEW_RUN_DIR must be a new simple directory name (A-Za-z0-9_-)' >&2
    exit 64
    ;;
esac

case "$TP_BIN" in
  /*/traceprinter) ;;
  *)
    printf '%s\n' 'Use the absolute path to the authorized traceprinter binary' >&2
    exit 64
    ;;
esac

case "$EXP_REF_NS" in
  ''|*[!0-9]*|0*)
    printf '%s\n' 'EXP_COMPLETION_REF_NS must be a positive integer in nanoseconds' >&2
    exit 64
    ;;
esac

case "$WORK_US" in
  ''|*[!0-9]*)
    printf '%s\n' 'WORK_US must be a non-negative integer in microseconds' >&2
    exit 64
    ;;
esac

if [ "$(uname -s 2>/dev/null || printf 'NON_QNX')" != "QNX" ]; then
  printf '%s\n' '[ERROR] Refusing to execute: R44 live guest demo script runs ONLY on a QNX 8.0 target.' >&2
  exit 2
fi

case "$(uname -r)" in
  8.*) ;;
  *)
    printf '%s\n' 'Expected QNX 8.x guest release' >&2
    exit 2
    ;;
esac

[ "$(id -u)" -eq 0 ] || { printf '%s\n' 'Root privilege (id -u = 0) required for tracelogger on QNX 8' >&2; exit 2; }
[ -x "$TP_BIN" ] || { printf '%s\n' "traceprinter not executable: $TP_BIN" >&2; exit 2; }
[ -x ./tracegate-workload-r43-candidate ] || { printf '%s\n' 'Missing ./tracegate-workload-r43-candidate in current directory' >&2; exit 2; }
[ ! -e "$RUN_DIR" ] || { printf '%s\n' "[NO-DELETE POLICY] Refusing to overwrite or delete existing path: $RUN_DIR" >&2; exit 2; }

RAND_HEX="$(openssl rand -hex 13 | tr 'a-f' 'A-F')"
SESS_TAIL="$(printf '%s' "$RAND_HEX" | cut -c1-6 | tr 'A-F' 'a-f')"
SESSION="44${SESS_TAIL}"
RUN_SUFFIX="$(printf '%s' "$RAND_HEX" | cut -c7-10 | tr 'A-F' 'a-f')"
P1="$(printf '%s' "$RAND_HEX" | cut -c11-14)"
P2="$(printf '%s' "$RAND_HEX" | cut -c15-18)"
P3="$(printf '%s' "$RAND_HEX" | cut -c19-22)"
P4="$(printf '%s' "$RAND_HEX" | cut -c23-26)"
EPHEMERAL_VAL="${P1}-${P2}-${P3}-${P4}"
if [ "$EPHEMERAL_VAL" = "0000-0000-0000-0000" ]; then
  EPHEMERAL_VAL="A7F3-91C2-4E8B-D056"
fi
RUN_ID="TG41-RUN-${SESSION}-${RUN_SUFFIX}"

mkdir "$RUN_DIR"
uname -a > "$RUN_DIR/target-uname.txt"
printf '{"session":"%s","count":8,"startBudgetNs":50000000,"completionBudgetNs":%s}\n' "$SESSION" "$EXP_REF_NS" > "$RUN_DIR/plan.r43.json"

printf '%s\n' '[R44 STAGE 1..3 LIVE] Starting QNX 8.0 tracelogger (4s): Queue Release (161) -> Kernel Schedule (THRUNNING/162) -> Normal Completion (165)...'
tracelogger -s 4 -F1 -F2 -F6 -F7 -f "$RUN_DIR/raw.kev" > "$RUN_DIR/tracelogger.log" 2>&1 &
LOGGER_PID=$!
sleep 1

if ! ./tracegate-workload-r43-candidate "$SESSION" 8 normal "$WORK_US" > "$RUN_DIR/ledger.r43.original" 2> "$RUN_DIR/workload.log"; then
  wait "$LOGGER_PID" || :
  printf '%s\n' "R44 candidate workload failed in $RUN_DIR" >&2
  exit 2
fi

wait "$LOGGER_PID"
[ -s "$RUN_DIR/raw.kev" ]

if grep -Eiq '(^|[[:space:]])(loss|lost|overflow|dropped|error|warning)([[:space:]]|:|$)' "$RUN_DIR/tracelogger.log"; then
  printf '%s\n' "Inspect tracelogger diagnostics in $RUN_DIR/tracelogger.log" >&2
  exit 2
fi

"$TP_BIN" -f "$RUN_DIR/raw.kev" -p 'c:0x%016c CPU:%02C %-16Z:%-18z' > "$RUN_DIR/trace.original" 2> "$RUN_DIR/traceprinter.log"
[ -s "$RUN_DIR/trace.original" ]
[ ! -s "$RUN_DIR/traceprinter.log" ] || { printf '%s\n' "Non-empty traceprinter.log in $RUN_DIR" >&2; exit 2; }

"$TP_BIN" -n -f "$RUN_DIR/raw.kev" -p 'c:0x%016c CPU:%02C %-16Z:%z' > "$RUN_DIR/format-z.nowrap" 2> "$RUN_DIR/traceprinter-nowrap.log"
[ -s "$RUN_DIR/format-z.nowrap" ]
[ ! -s "$RUN_DIR/traceprinter-nowrap.log" ] || { printf '%s\n' "Non-empty traceprinter-nowrap.log in $RUN_DIR" >&2; exit 2; }

(
  cd "$RUN_DIR"
  openssl dgst -sha256 raw.kev plan.r43.json ledger.r43.original trace.original format-z.nowrap
) > "$RUN_DIR/manifest.sha256"

CR="$(printf '\r')"
RAW_FULL=""
ORIG_FULL=""
while IFS= read -r raw_mline || [ -n "$raw_mline" ]; do
  mline="${raw_mline%"$CR"}"
  case "$mline" in
    *"(raw.kev)= "*|*"/raw.kev)= "*) RAW_FULL="${mline##*= }" ;;
    *"(trace.original)= "*|*"/trace.original)= "*) ORIG_FULL="${mline##*= }" ;;
  esac
done < "$RUN_DIR/manifest.sha256"

case "$RAW_FULL" in ''|*[!0-9a-f]*) printf '%s\n' 'Bad raw.kev SHA-256' >&2; exit 2 ;; esac
[ "${#RAW_FULL}" -eq 64 ] || exit 2
case "$ORIG_FULL" in ''|*[!0-9a-f]*) printf '%s\n' 'Bad trace.original SHA-256' >&2; exit 2 ;; esac
[ "${#ORIG_FULL}" -eq 64 ] || exit 2

RAW_12_4="$(printf '%s' "$RAW_FULL" | cut -c1-12)..$(printf '%s' "$RAW_FULL" | cut -c61-64)"
ORIG_12_4="$(printf '%s' "$ORIG_FULL" | cut -c1-12)..$(printf '%s' "$ORIG_FULL" | cut -c61-64)"

cat > "$RUN_DIR/ephemeral-display-card.txt" <<EOF
SCHEMA=tracegate.r39.ephemeral-display-card.v1
ROW_ORDER=1:RUN_ID,2:EPHEMERAL_RANDOM_VALUE,3:SESSION_HEX,4:RAW_KEV_SHA256_12_4,5:TRACE_ORIG_SHA256_12_4
1_RUN_ID=${RUN_ID}
2_EPHEMERAL_RANDOM_VALUE=${EPHEMERAL_VAL}
3_SESSION_HEX=${SESSION}
4_RAW_KEV_SHA256_12_4=${RAW_12_4}
5_TRACE_ORIG_SHA256_12_4=${ORIG_12_4}
EOF

SCRIPT_DIR="$(dirname "$0")"
BADGE_SH="$SCRIPT_DIR/../print-guest-screen-badge.sh"
if [ ! -f "$BADGE_SH" ] && [ -f "./print-guest-screen-badge.sh" ]; then
  BADGE_SH="./print-guest-screen-badge.sh"
fi
sh "$BADGE_SH" "$RUN_DIR"
printf '[R44 READY FOR STAGE 4 WINDOWS INSPECTION] Copy %s read-only to Windows (prior files untouched).\n' "$RUN_DIR"
