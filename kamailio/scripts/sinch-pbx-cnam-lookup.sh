#!/bin/bash
# CNAM (Caller ID Name) dip for the CNAM_LOOKUP_PBX_SINCH kamailio route.
#
# Usage: sinch-pbx-cnam-lookup.sh <11-digit-e164-number-without-plus>
#   e.g. sinch-pbx-cnam-lookup.sh 12065550100
#
# Queries BulkVS's public ENUM/NAPTR CNAM service (cnam.e164.arpa hosted
# directly on enum.bulkvs.com - not part of the delegated e164.arpa tree,
# so it must be queried against that nameserver explicitly). On a hit,
# prints the caller name (and only the name) to stdout on a single line.
# On any failure - timeout, no answer, NXDOMAIN, malformed record - prints
# nothing and exits non-zero. Hard-capped at 1000ms total via `timeout`,
# since dig's own +time= is only accurate to whole seconds.
#
# Equivalent manual check:
#   dig -t naptr 0.0.1.0.5.5.5.6.0.2.1.cnam.e164.arpa @enum.bulkvs.com

set -o pipefail

readonly CNAM_NS="enum.bulkvs.com"
readonly CNAM_SUFFIX="cnam.e164.arpa"
readonly TIMEOUT_SECS="1.0"

num="$1"

# strict validation: exactly 11 digits, NANP country code 1 - also acts as
# defense in depth against shell/command injection from the caller's input
if [[ ! "$num" =~ ^1[0-9]{10}$ ]]; then
    exit 1
fi

# reverse digits, dot-separated, per e164.arpa ENUM convention
query=""
for ((i = ${#num} - 1; i >= 0; i--)); do
    query="${query}${num:$i:1}."
done
query="${query}${CNAM_SUFFIX}"

naptr=$(timeout "$TIMEOUT_SECS" dig +time=1 +tries=1 +short -t naptr "$query" "@${CNAM_NS}" 2>/dev/null)
rc=$?
if [[ $rc -ne 0 || -z "$naptr" ]]; then
    # rc 124 = killed by timeout; anything else = dig/network failure or no record
    exit 1
fi

# NAPTR regexp field looks like: "!^.*$!<replacement>!" - pull the replacement.
# BulkVS wraps the name as "pstndata:cnam/+1XXXXXXXXXX;;charset=us-ascii,NAME";
# fall back to treating the whole replacement as the name for other formats.
replacement=$(printf '%s\n' "$naptr" | head -n1 | sed -n 's/.*![^!]*!\([^!]*\)!.*/\1/p')
if [[ -z "$replacement" ]]; then
    exit 1
fi

if [[ "$replacement" == pstndata:cnam/* ]]; then
    # strip only through the FIRST comma - the one separating the
    # ";;charset=us-ascii" prefix from the name. '##' (greedy) would strip
    # through the LAST comma instead, eating names that contain a comma
    # themselves: "...us-ascii,CARTER,JIM" -> "JIM", "...,SEATTLE, WA" -> "WA".
    name="${replacement#*,}"
    # any comma left is inside the name itself. It can't go into the From
    # display-name as-is: kamailio's uac module does not quote the value set
    # via $fn, and an unquoted display-name containing a comma is invalid SIP
    # (the comma reads as a header-value separator downstream). Fold to a
    # space, matching the space-padded style LIDB already uses for city/state.
    name="${name//,/ }"
else
    name="$replacement"
fi

# BulkVS returns a record with a blank/whitespace-only name when it has no
# CNAM on file for the number - that's a miss, not a hit
name="$(printf '%s' "$name" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
if [[ -z "$name" ]]; then
    exit 1
fi

# sanitize before it ever reaches a SIP header: keep only a safe charset
name=$(printf '%s' "$name" | tr -cd 'A-Za-z0-9 .,'"'"'-' | cut -c1-64)
if [[ -z "$name" ]]; then
    exit 1
fi

printf '%s\n' "$name"
