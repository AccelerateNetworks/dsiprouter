#!/usr/bin/env bash
#
# compare.sh <labelA> <labelB> [-v] [--only REGEX]
#
# Per-scenario diff of two runs' canonical transcripts
# (/root/harness/out/<label>/transcripts/*.txt). Prints one line per scenario:
#   same | DIFF (n lines: sections) | only in A | only in B
# -v also prints the unified diffs. --only limits to scenarios matching REGEX
# (e.g. '^o' for the outbound/LCR ones, '^(i|k)' for inbound/SBC).
# Exit status 0 when every compared scenario is identical, 1 otherwise.
set -uo pipefail
H=$(cd "$(dirname "$0")" && pwd)
A=${1:?usage: compare.sh <labelA> <labelB> [-v] [--only REGEX]}; B=${2:?labelB}; shift 2
VERBOSE=0; ONLY=""
while (( $# )); do
    case $1 in -v) VERBOSE=1; shift ;; --only) ONLY=$2; shift 2 ;; *) echo "unknown arg $1" >&2; exit 2 ;; esac
done
DA=$H/out/$A/transcripts; DB=$H/out/$B/transcripts
[[ -d $DA ]] || { echo "no run $A" >&2; exit 2; }
[[ -d $DB ]] || { echo "no run $B" >&2; exit 2; }
same=0; diff=0; miss=0
printf '%-40s %s\n' "scenario" "$A vs $B"
for n in $( (ls "$DA"; ls "$DB") | sort -u ); do
    s=${n%.txt}
    [[ -n $ONLY && ! $s =~ $ONLY ]] && continue
    if [[ ! -f $DA/$n ]]; then printf '%-40s only in %s\n' "$s" "$B"; miss=$((miss+1)); continue; fi
    if [[ ! -f $DB/$n ]]; then printf '%-40s only in %s\n' "$s" "$A"; miss=$((miss+1)); continue; fi
    if cmp -s "$DA/$n" "$DB/$n"; then
        printf '%-40s same\n' "$s"; same=$((same+1))
    else
        d=$(diff -u "$DA/$n" "$DB/$n")
        cnt=$(grep -cvE '^(---|\+\+\+|@@| )' <<<"$d")
        # which sections differ: walk the diff, remembering the last "## section" header seen
        secs=$(diff --unchanged-line-format='%L' --old-line-format='-%L' --new-line-format='+%L' "$DA/$n" "$DB/$n" |
            awk '/^[ ]?## /{sub(/^[ ]?## /,""); sec=$1} /^[-+]/{if(sec!="") s[sec]=1} /^[-+]# |^[-+]status|^[-+]check/{s["result"]=1}
                 END{for(k in s) printf "%s ", k}')
        printf '%-40s DIFF (%d lines: %s)\n' "$s" "$cnt" "${secs% }"; diff=$((diff+1))
        (( VERBOSE )) && { echo "$d" | sed 's/^/    /'; }
    fi
done
echo "summary: $same same, $diff differ, $miss missing"
(( diff == 0 && miss == 0 ))
