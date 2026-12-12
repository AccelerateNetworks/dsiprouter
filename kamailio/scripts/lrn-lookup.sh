#!/bin/bash
# Live LRN dip for route[LRN_RESOLVE] in kamailio.cfg.
#
# Usage: lrn-lookup.sh <11-digit-e164-without-plus>
#   e.g. lrn-lookup.sh 12065550100
#
# On success prints ONE line to stdout:  <spid>|<ocn>|<class>
#   spid  - NPAC service provider ID, empty when the number was never ported
#   ocn   - carrier-of-record OCN, empty when the number is unallocated
#   class - IPES | UNALLOC | CLEC | ILEC | RBOC | WIRELESS | PCS | OTHER
# `class` is computed here to exactly match the dsip_lrn_class_map view, so a
# live-dipped htable entry is indistinguishable from a DB-loaded one.
#
# On any failure - timeout, HTTP error, malformed JSON - prints NOTHING and
# exits non-zero, which the route treats as "no usable answer" and lets the call
# through. Failing open is deliberate: a BulkVS outage must never start
# rejecting traffic.
#
# Why this can live in the call path at all: only fires on a cache MISS, which
# is a first sighting of a caller ID - about 337/day (~14/hour) against ~45k
# legs/30d, because caller IDs repeat heavily. The same route tree already makes
# a live blocking CNAM dip per call (sinch-pbx-cnam-lookup.sh) with a 1000ms
# cap, so this is a smaller commitment than what is already accepted here.
#
# Timing measured 2026-09-03: ~120-275ms per call over HTTPS, dominated by the
# TLS handshake (the request itself is ~32ms on a warm connection). Capped at
# 1500ms below - under exec's own time_to_kill of 3s.
#
# Also fire-and-forgets a write into dsip_lrn_cache so the dip is persisted
# (survives an htable reload, and stops the hourly backfill re-buying the same
# answer). Backgrounded so it adds no latency to call setup.

set -o pipefail

readonly API_URL="https://lrn.bulkvs.com/"
# Kamailio runs as the `kamailio` user, which CANNOT read settings.py (mode 0600,
# owned by dsiprouter, and it also holds the DB credentials and the dSIPRouter
# admin hash -- it must not be opened up). So the API id is mirrored into a
# dedicated 0640 root:kamailio file holding nothing else. settings.py stays as a
# fallback for running this by hand as root.
readonly API_ID_FILE="/etc/dsiprouter/lrn-api-id"
readonly SETTINGS="/etc/dsiprouter/gui/settings.py"
# Same reason the cache write is spooled rather than done inline: reaching the
# database needs credentials this user has no business holding. A file lands
# here and the hourly ocnfraud lrnbackfill job (which runs as dsiprouter)
# ingests it. Enforcement does not wait for that -- LRN_RESOLVE writes the
# htables directly, so the block is live on this very call.
readonly SPOOL_DIR="/var/spool/dsiprouter/lrn"
readonly TIMEOUT_SECS="1.5"

num="$1"

# strict validation: exactly 11 digits, NANP country code 1. Also defence in
# depth against shell/URL injection from the caller's input, same as the CNAM
# script - this value reaches a URL.
if [[ ! "$num" =~ ^1[0-9]{10}$ ]]; then
    exit 1
fi

api_id=""
if [[ -r "$API_ID_FILE" ]]; then
    api_id=$(tr -d ' \t\r\n' < "$API_ID_FILE")
fi
if [[ -z "$api_id" && -r "$SETTINGS" ]]; then
    api_id=$(sed -n "s/^BULKVS_LRN_API_ID *= *['\"]\([^'\"]*\)['\"].*/\1/p" "$SETTINGS" 2>/dev/null | head -n1)
fi
if [[ -z "$api_id" ]]; then
    exit 1
fi

# the API id goes to curl as config on stdin, not on its command line, where
# any local user could read it (ps, /proc/<pid>/cmdline); it is checked to be
# a plain token first, so it can not add options to that config. A bad id
# turns every dip off: said once in syslog (never the id itself), again only
# after a good id was seen. The marker sits in the spool dir, the one place
# this user can write; the drainer only reads <tn>.json files there.
bad_id_marker="${SPOOL_DIR}/.bad-api-id"
if [[ ! "$api_id" =~ ^[A-Za-z0-9._-]+$ ]]; then
    if [[ ! -e "$bad_id_marker" ]]; then
        : >"$bad_id_marker" 2>/dev/null
        logger -t lrn-lookup -p user.err "LRN API id is not a plain token (letters, digits, . _ -): live LRN dips are off until ${API_ID_FILE} holds a valid id" 2>/dev/null
    fi
    exit 1
fi
[[ -e "$bad_id_marker" ]] && rm -f "$bad_id_marker" 2>/dev/null
json=$(printf 'data-urlencode = "id=%s"\n' "$api_id" | timeout "$TIMEOUT_SECS" curl -s -f -m "$TIMEOUT_SECS" \
    -K - \
    --get "$API_URL" \
    --data-urlencode "did=${num}" \
    --data-urlencode "ani=${num}" \
    --data-urlencode "format=json" 2>/dev/null)
rc=$?
if [[ $rc -ne 0 || -z "$json" ]]; then
    exit 1
fi

# Pull the three fields with a real JSON parser, not a regex: `lec` is a
# free-text carrier name that can contain commas, quotes and braces. The class
# expression mirrors the dsip_lrn_class_map view exactly, and `sub` strips any
# '|' so a hostile value can't forge extra fields in the line the route splits.
parsed=$(printf '%s' "$json" | jq -er '
    def clean: (. // "") | tostring | gsub("\\|"; "");
    (.spid | clean) as $spid
    | (.ocn | clean) as $ocn
    | (.lectype | clean) as $lectype
    | (if $lectype == "IPES" then "IPES"
       elif $ocn == "" then "UNALLOC"
       else $lectype end) as $class
    | if $class == "" then empty else "\($spid)|\($ocn)|\($class)" end
' 2>/dev/null)
rc=$?
if [[ $rc -ne 0 || -z "$parsed" ]]; then
    exit 1
fi

# Spool the raw response for later persistence, off the critical path. Failure
# here is invisible on purpose: the route already has its answer from stdout,
# and the hourly backfill would re-dip the number anyway if the row never lands.
# Written to a temp name and renamed so the ingester can never read a half-file.
if [[ -d "$SPOOL_DIR" && -w "$SPOOL_DIR" ]]; then
    tmp="${SPOOL_DIR}/.${num}.$$"
    if printf '%s' "$json" > "$tmp" 2>/dev/null; then
        mv -f "$tmp" "${SPOOL_DIR}/${num}.json" 2>/dev/null || rm -f "$tmp" 2>/dev/null
    else
        rm -f "$tmp" 2>/dev/null
    fi
fi

printf '%s\n' "$parsed"
