#!/bin/sh
# TraceGate R43 Candidate — QNX 8.0 Virtual Target Capture Script for Start + Completion Experiment
# File: qnx-target-repro/r43-completion-candidate/v9-qnx-r43-candidate-capture.sh
#
# Pure POSIX sh (zero GNU sed extensions). Runs ONLY on an authorized single-vCPU QNX 8.0 guest.
# Keeps the 50,000,000 ns (50ms) startBudgetNs oracle locked while recording completionBudgetNs
# (default 80,000,000 ns = 80ms) and dual traceprinter 1.02 exports from one raw.kev.

set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 4 ]; then
  printf '%s\n' 'Usage: sh ./v9-qnx-r43-candidate-capture.sh NEW_OUT_DIR /authorized/path/to/traceprinter [normal|delay|overrun|skip] [COMPLETION_BUDGET_NS]' >&2
  exit 64
fi

OUT_DIR="$1"
TP_BIN="$2"
MODE="${3:-normal}"
COMPLETION_BUDGET_NS="${4:-80000000}"

case "$OUT_DIR" in
  ''|.*|*/*|*[!A-Za-z0-9_-]*)
    printf '%s\n' 'NEW_OUT_DIR must be a new simple directory name (A-Za-z0-9_-)' >&2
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

case "$MODE" in
  normal|delay|overrun|skip) ;;
  *)
    printf '%s\n' 'MODE must be normal, delay, overrun, or skip' >&2
    exit 64
    ;;
esac

case "$COMPLETION_BUDGET_NS" in
  ''|*[!0-9]*|0*)
    printf '%s\n' 'COMPLETION_BUDGET_NS must be a positive integer in nanoseconds' >&2
    exit 64
    ;;
esac

if [ "$(uname -s 2>/dev/null || printf 'NON_QNX')" != "QNX" ]; then
  printf '%s\n' '[ERROR] Refusing to execute: R43 QNX capture script runs ONLY on a QNX 8.0 target.' >&2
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
[ ! -e "$OUT_DIR" ] || { printf '%s\n' "Refusing to overwrite existing path: $OUT_DIR" >&2; exit 2; }

RAND6="$(openssl rand -hex 3 | tr 'A-F' 'a-f')"
SESSION="43${RAND6}"

mkdir "$OUT_DIR"
uname -a > "$OUT_DIR/target-uname.txt"
printf '{"session":"%s","count":8,"startBudgetNs":50000000,"completionBudgetNs":%s}\n' "$SESSION" "$COMPLETION_BUDGET_NS" > "$OUT_DIR/plan.r43.json"

tracelogger -s 4 -F1 -F2 -F6 -F7 -f "$OUT_DIR/raw.kev" > "$OUT_DIR/tracelogger.log" 2>&1 &
LOGGER_PID=$!
sleep 1

if ! ./tracegate-workload-r43-candidate "$SESSION" 8 "$MODE" 3000 > "$OUT_DIR/ledger.r43.original" 2> "$OUT_DIR/workload.log"; then
  wait "$LOGGER_PID" || :
  printf '%s\n' "Candidate workload failed in $OUT_DIR" >&2
  exit 2
fi

wait "$LOGGER_PID"
[ -s "$OUT_DIR/raw.kev" ]

if grep -Eiq '(^|[[:space:]])(loss|lost|overflow|dropped|error|warning)([[:space:]]|:|$)' "$OUT_DIR/tracelogger.log"; then
  printf '%s\n' "Inspect tracelogger diagnostics in $OUT_DIR/tracelogger.log" >&2
  exit 2
fi

"$TP_BIN" -f "$OUT_DIR/raw.kev" -p 'c:0x%016c CPU:%02C %-16Z:%-18z' > "$OUT_DIR/trace.original" 2> "$OUT_DIR/traceprinter.log"
[ -s "$OUT_DIR/trace.original" ]
[ ! -s "$OUT_DIR/traceprinter.log" ] || { printf '%s\n' "Non-empty traceprinter.log in $OUT_DIR" >&2; exit 2; }

"$TP_BIN" -n -f "$OUT_DIR/raw.kev" -p 'c:0x%016c CPU:%02C %-16Z:%z' > "$OUT_DIR/format-z.nowrap" 2> "$OUT_DIR/traceprinter-nowrap.log"
[ -s "$OUT_DIR/format-z.nowrap" ]
[ ! -s "$OUT_DIR/traceprinter-nowrap.log" ] || { printf '%s\n' "Non-empty traceprinter-nowrap.log in $OUT_DIR" >&2; exit 2; }

(
  cd "$OUT_DIR"
  openssl dgst -sha256 raw.kev plan.r43.json ledger.r43.original trace.original format-z.nowrap
) > "$OUT_DIR/manifest.sha256"

printf 'R43_CANDIDATE_CAPTURE_COMPLETE:%s:SESSION=%s\n' "$OUT_DIR" "$SESSION"
