#!/bin/sh
# Run only on your authorized instrumented single-vCPU QNX 8 test guest.
set -eu
test "$(uname -s)" = QNX
case "$(uname -r)" in 8.*) ;; *) printf '%s\n' 'Expected QNX 8'; exit 2;; esac
test "$(id -u)" = 0
test -x ./tracegate-workload
out="${1:?new output directory required}"
mode_requested="${2:-matrix}"
case "$mode_requested" in
 pilot) fixtures=normal; repetitions=1 ;;
 matrix) fixtures='normal delay skipped truncated no_ledger'; repetitions='1 2 3 4 5' ;;
 *) printf '%s\n' 'Choose pilot or matrix.' >&2; exit 2 ;;
esac
mkdir "$out"
uname -a > "$out/target-uname.txt"
printf '%s\n' 'tracelogger -s 3 -F1 -F2 -F6 -F7 -f <raw.kev>' "traceprinter -f <raw.kev> -p 'c:0x%016c CPU:%02C %-16Z:%-18z'" > "$out/capture-commands.txt"
for fixture in $fixtures; do
 for rep in $repetitions; do
  case "$fixture" in normal) n=1;; delay) n=2;; skipped) n=3;; truncated) n=4;; no_ledger) n=5;; esac
  d="$out/$fixture-$rep"; mkdir "$d"
  session="19de${n}00${rep}"
  case "$fixture" in delay) mode=delay;; skipped) mode=skip;; *) mode=normal;; esac
  printf '{"session":"%s","count":8,"budgetNs":50000000}\n' "$session" > "$d/plan.json"
  tracelogger -s 3 -F1 -F2 -F6 -F7 -f "$d/raw.kev" > "$d/tracelogger.log" 2>&1 &
  logger=$!
  sleep 1
  # Preserve native files even when intentionally evaluating damaged copies.
  if ! ./tracegate-workload "$session" 8 "$mode" > "$d/ledger.original" 2> "$d/workload.log"; then
   wait "$logger" || :
   printf '%s\n' "Workload failed: $d" >&2; exit 2
  fi
  wait "$logger"
  test -s "$d/raw.kev"
  if grep -Eiq '(^|[[:space:]])(loss|lost|overflow|dropped|error|warning)([[:space:]]|:|$)' "$d/tracelogger.log"; then
   printf '%s\n' "Inspect logger diagnostics: $d" >&2; exit 2
  fi
  traceprinter -f "$d/raw.kev" -p 'c:0x%016c CPU:%02C %-16Z:%-18z' > "$d/trace.original" 2> "$d/traceprinter.log"
  test -s "$d/trace.original"
  if [ -s "$d/traceprinter.log" ]; then
   printf '%s\n' "Inspect decoder diagnostics: $d" >&2; exit 2
  fi
  if [ "$fixture" = truncated ]; then
   # Intentionally remove the tail before the expected END marker.
   awk '/USREVENT/ && /EVENT:163/ {exit} {print}' "$d/trace.original" > "$d/trace.txt"
  else cp "$d/trace.original" "$d/trace.txt"; fi
  if [ "$fixture" != no_ledger ]; then cp "$d/ledger.original" "$d/ledger.tsv"; fi
 done
done
