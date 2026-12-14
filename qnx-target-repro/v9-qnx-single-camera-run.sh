#!/bin/sh
# TraceGate R41 — Private Single-Run QNX 8.0 Guest Script with Per-Run Ephemeral Random Display Card
# Run ONLY on your authorized single-vCPU QNX 8.0 test guest (QEMU TCG x86_64).
#
# Does NOT alter native-gate.mjs, tracegate-workload.c, the 50ms budget, or core evidence formats.
# R41 QNX 8.0 POSIX Portability: parses manifest.sha256 using pure POSIX sh built-ins (zero sed).

set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  printf '%s\n' 'Usage: sh ./v9-qnx-single-camera-run.sh NEW_RUN_DIR /authorized/path/to/traceprinter [OPTIONAL_8HEX_SESSION]' >&2
  exit 64
fi

RUN_DIR="$1"
TP_BIN="$2"
USER_SESSION="${3:-}"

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

if [ "$(uname -s 2>/dev/null || printf 'NON_QNX')" != "QNX" ]; then
  printf '%s\n' '[ERROR] Refusing to execute: this private guest script runs ONLY on a real QNX 8.0 guest.' >&2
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
[ -x ./tracegate-workload ] || { printf '%s\n' 'Missing ./tracegate-workload in current directory' >&2; exit 2; }
[ ! -e "$RUN_DIR" ] || { printf '%s\n' "Refusing to overwrite existing path: $RUN_DIR" >&2; exit 2; }

RAND_HEX="$(openssl rand -hex 13 | tr 'a-f' 'A-F')"
if [ -n "$USER_SESSION" ]; then
  SESSION="$USER_SESSION"
else
  SESS_TAIL="$(printf '%s' "$RAND_HEX" | cut -c1-6 | tr 'A-F' 'a-f')"
  SESSION="39${SESS_TAIL}"
fi

case "$SESSION" in
  [1-7][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
  *)
    printf '%s\n' "SESSION must be 8 lowercase hex digits starting with 1..7 (got: $SESSION)" >&2
    exit 64
    ;;
esac
[ "${#SESSION}" -eq 8 ] || { printf '%s\n' "Invalid SESSION length: $SESSION" >&2; exit 64; }

RUN_SUFFIX="$(printf '%s' "$RAND_HEX" | cut -c7-10 | tr 'A-F' 'a-f')"
P1="$(printf '%s' "$RAND_HEX" | cut -c11-14)"
P2="$(printf '%s' "$RAND_HEX" | cut -c15-18)"
P3="$(printf '%s' "$RAND_HEX" | cut -c19-22)"
P4="$(printf '%s' "$RAND_HEX" | cut -c23-26)"
EPHEMERAL_VAL="${P1}-${P2}-${P3}-${P4}"
if [ "$EPHEMERAL_VAL" = "0000-0000-0000-0000" ]; then
  EPHEMERAL_VAL="A7F3-91C2-4E8B-D056"
fi
RUN_ID="TG39-RUN-${SESSION}-${RUN_SUFFIX}"

mkdir "$RUN_DIR"
uname -a > "$RUN_DIR/target-uname.txt"
printf '{"session":"%s","count":8,"budgetNs":50000000}\n' "$SESSION" > "$RUN_DIR/plan.json"

tracelogger -s 3 -F1 -F2 -F6 -F7 -f "$RUN_DIR/raw.kev" > "$RUN_DIR/tracelogger.log" 2>&1 &
LOGGER_PID=$!
sleep 1

if ! ./tracegate-workload "$SESSION" 8 normal > "$RUN_DIR/ledger.original" 2> "$RUN_DIR/workload.log"; then
  wait "$LOGGER_PID" || :
  printf '%s\n' "Workload failed in $RUN_DIR" >&2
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
  openssl dgst -sha256 raw.kev plan.json ledger.original trace.original format-z.nowrap
) > "$RUN_DIR/manifest.sha256"

# Pure POSIX sh manifest digest extraction (zero sed regex quantifiers)
CR="$(printf '\r')"
RAW_FULL=""
ORIG_FULL=""
while IFS= read -r raw_mline || [ -n "$raw_mline" ]; do
  mline="${raw_mline%"$CR"}"
  case "$mline" in
    *"(raw.kev)= "*|*"/raw.kev)= "*)
      RAW_FULL="${mline##*= }"
      ;;
    *"(trace.original)= "*|*"/trace.original)= "*)
      ORIG_FULL="${mline##*= }"
      ;;
  esac
done < "$RUN_DIR/manifest.sha256"

case "$RAW_FULL" in
  ''|*[!0-9a-f]*)
    printf '%s\n' "Failed to parse raw.kev SHA-256 from $RUN_DIR/manifest.sha256" >&2
    exit 2
    ;;
esac
[ "${#RAW_FULL}" -eq 64 ] || { printf '%s\n' "Invalid raw.kev SHA-256 length in $RUN_DIR/manifest.sha256" >&2; exit 2; }

case "$ORIG_FULL" in
  ''|*[!0-9a-f]*)
    printf '%s\n' "Failed to parse trace.original SHA-256 from $RUN_DIR/manifest.sha256" >&2
    exit 2
    ;;
esac
[ "${#ORIG_FULL}" -eq 64 ] || { printf '%s\n' "Invalid trace.original SHA-256 length in $RUN_DIR/manifest.sha256" >&2; exit 2; }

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

sh "$(dirname "$0")/print-guest-screen-badge.sh" "$RUN_DIR"
