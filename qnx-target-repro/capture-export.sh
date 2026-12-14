#!/bin/sh
set -eu
[ "$#" -eq 2 ] || { echo 'Usage: capture-export.sh OUTPUT_DIR /authorized/path/to/traceprinter' >&2; exit 64; }
case "$1" in ''|.*|*/*|*[!A-Za-z0-9_-]*) echo 'OUTPUT_DIR must be a new simple directory name' >&2; exit 64;; esac
case "$2" in /*/traceprinter) ;; *) echo 'Use the absolute path to the authorized traceprinter' >&2; exit 64;; esac
[ "$(uname -s)" = QNX ]
case "$(uname -r)" in 8.*) ;; *) exit 64;; esac
[ -x "$2" ] && [ -x ./tracegate-workload ] && [ ! -e "$1" ]
PATH="${2%/*}:$PATH"; export PATH
[ "$(command -v traceprinter)" = "$2" ]
sh ./v9-qnx-capture.sh "$1" matrix
count=0
for d in "$1"/*; do
  [ -d "$d" ] || continue
  [ -s "$d/raw.kev" ] && [ -s "$d/trace.original" ] && [ -s "$d/ledger.original" ]
  "$2" -n -f "$d/raw.kev" -p 'c:0x%016c CPU:%02C %-16Z:%z' > "$d/format-z.nowrap"
  [ -s "$d/format-z.nowrap" ]
  (cd "$d"; openssl dgst -sha256 raw.kev plan.json ledger.original trace.original format-z.nowrap) > "$d/manifest.sha256"
  count=$((count+1))
done
[ "$count" -eq 25 ]
printf '%s\n' 'CAPTURE_EXPORT_COMPLETE_25'
