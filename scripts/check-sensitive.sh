#!/usr/bin/env bash
#
# Block commits that leak site secrets, customer data, call records or
# site-only patches kept out of tree. Contains only generic patterns, never real values.
#
# Usage:
#   scripts/check-sensitive.sh                 # check staged changes (pre-commit)
#   scripts/check-sensitive.sh <rev-range>     # check commits (and messages), e.g. 9fd2f01d..HEAD
#   scripts/check-sensitive.sh --message FILE  # check a commit message (commit-msg hook)
#
# Install as hooks:
#   ln -sf ../../scripts/check-sensitive.sh .git/hooks/pre-commit
#   printf '#!/bin/sh\nexec bash scripts/check-sensitive.sh --message "$1"\n' > .git/hooks/commit-msg
#
# Exit 0 when clean, 1 when something needs a look.

set -u

# This script holds the patterns themselves, so it is not scanned.
SELF=':(exclude)scripts/check-sensitive.sh'
MESSAGES="" RANGE="" MODE=staged
if [[ "${1:-}" == --message ]]; then
    MODE=message
    # commit-msg hook: only the message (the staged changes had the pre-commit check)
    NAMES="" ADDED=""
    MESSAGES=$(grep -v '^#' "${2:?--message needs the message file}")
elif (( $# > 0 )); then
    MODE=range RANGE=$1
    MESSAGES=$(git log --format=%B "$RANGE")
    NAMES=$(git log --format= --name-only --diff-filter=AMCR "$RANGE" -- . "$SELF" | sort -u)
    ADDED=$(git log --format= -p -U0 "$RANGE" -- . "$SELF" | grep -E '^\+[^+]')
else
    NAMES=$(git diff --cached --name-only --diff-filter=AMCR -- . "$SELF")
    ADDED=$(git diff --cached -U0 -- . "$SELF" | grep -E '^\+[^+]')
fi

fail=0
report() {
    printf '\n[check-sensitive] %s\n' "$1" >&2
    printf '%s\n' "$2" | head -20 | cut -c1-160 >&2
    fail=1
}

# 1. Files that must never be committed
bad_files=$(printf '%s\n' "$NAMES" | grep -E \
    '\.pcapn?g?$|\.bak|(^|/)__pycache__/|\.stirshaken_ingest_state\.json$|kamailio_local\.cfg$|(^|/)privkey$|\.(pem|key|p12|pfx)$|(^|/)lrn-api-id$|\.(csv|sql\.gz|dump)$')
[[ -n "$bad_files" ]] && report "forbidden file types (captures, backups, keys, data dumps)" "$bad_files"

# 2. Private key material
hits=$(printf '%s\n' "$ADDED" | grep -E 'BEGIN ([A-Z]+ )?PRIVATE KEY')
[[ -n "$hits" ]] && report "private key material" "$hits"

# 3. Rendered credentials (upstream template defaults are allowed)
hits=$(printf '%s\n' "$ADDED" | grep -E 'mysql://[^:/"@ ]+:[^@" ]+@' | grep -v ':kamailiorw@')
[[ -n "$hits" ]] && report "database URL with a real password" "$hits"
hits=$(printf '%s\n' "$ADDED" | grep -E '^\+\s*server\.api_token = "' | grep -v '= "admin"')
[[ -n "$hits" ]] && report "rendered kamailio API token" "$hits"
hits=$(printf '%s\n' "$ADDED" | grep -E '^\+\s*#!substdef "!(DSIP_ID|INTERNAL_IP_ADDR|EXTERNAL_IP_ADDR|INTERNAL_FQDN|EXTERNAL_FQDN|UAC_REG_ADDR|HOMER_HOST|HOMER_ID)![^!]+!')
[[ -n "$hits" ]] && report "rendered site substdef (put back the empty template value)" "$hits"
hits=$(printf '%s\n' "$ADDED" | grep -iE "(api_?key|api_?id|token|secret|passw(or)?d|_pass)[A-Za-z_]*\s*[:=]\s*['\"][A-Za-z0-9+/_.=-]{16,}['\"]" \
    | grep -viE "csrf|example|placeholder|getenv|environ|getattr|kamailiorw|'admin'|\"admin\"|/etc/|\.pem")
[[ -n "$hits" ]] && report "literal credential assignment" "$hits"


# 4. Our notes and out-of-tree patches
#    Our .md notes (plans, site docs) stay local and are never committed.
#    Patches kept out of tree (CHECK_SENSITIVE_PATCH_DIR, default
#    ~/dsiprouter-local/patches/*.patch) must never reach the repo either:
#    any added line equal to one their patches add is blocked. Their lines
#    are read at check time, so this script never contains them.
md=$(printf '%s\n' "$NAMES" | grep -iE '\.md$')
[[ -n "$md" ]] && report "our .md notes stay untracked (upstream .md in a merge: review, then --no-verify)" "$md"
#    A hit names the files it is in, never the line.
PATCHES=${CHECK_SENSITIVE_PATCH_DIR:-${HOME:-}/dsiprouter-local/patches}
if compgen -G "$PATCHES/*.patch" >/dev/null; then
    trim() { sed -E 's/^\+[[:space:]]*//; s/[[:space:]]*$//'; }
    # each file on its own (grep -h): cat would join a last line without a
    # newline to the next file's first line
    patch_lines=$(grep -h -E '^\+' "$PATCHES"/*.patch | grep -vE '^\+\+\+ ' | trim |
                  awk 'length($0) >= 12' | sort -u)
    for f in "$PATCHES"/*.patch; do
        [[ -r "$f" ]] || report "can not read the out-of-tree patch $f" "fix its permissions"
    done
    if [[ -n "$patch_lines" && "$MODE" != message ]]; then
        if [[ "$MODE" == range ]]; then
            DIFF=$(git log --format= -p -U0 --src-prefix=a/ --dst-prefix=b/ "$RANGE" -- . "$SELF")
        else
            DIFF=$(git diff --cached -U0 --src-prefix=a/ --dst-prefix=b/ -- . "$SELF")
        fi
        # added lines, trimmed like the patch lines, as "file<TAB>line"
        by_file=$(printf '%s\n' "$DIFF" | awk '
            /^\+\+\+ (b\/|\/dev\/null)/ { f = substr($0, 7); next }
            /^\+/ { l = substr($0, 2); sub(/^[[:space:]]+/, "", l); sub(/[[:space:]]+$/, "", l); print f "\t" l }')
        hits=$(awk 'NR == FNR { p[$0] = 1; next }
                    { i = index($0, "\t"); if (substr($0, i + 1) in p) print substr($0, 1, i - 1) }' \
                   <(printf '%s\n' "$patch_lines") <(printf '%s\n' "$by_file"))
        rc=$?
        # fail closed: a comparison that did not run blocks the commit
        if (( rc != 0 )); then
            report "could not compare with the out-of-tree patches ($PATCHES)" "awk exit $rc"
        elif [[ -n "$hits" ]]; then
            report "lines from an out-of-tree patch ($PATCHES), lines not shown" "$(printf '%s\n' "$hits" | sort | uniq -c)"
        fi
    fi
fi

# 5. Phone numbers outside the fictional 555-0100..0199 range
#    (6467687570/6467687572 are upstream MS Teams examples)
hits=$(printf '%s\n' "$ADDED" | grep -oP '(?<![\w.$/-])(\+?1)?[2-9]\d{2}[2-9]\d{6}(?!\w)(?!\.\d)' \
    | grep -vE '^(\+?1)?[2-9][0-9]{2}5550[0-9]{3}$|6467687570|6467687572' | sort -u)
[[ -n "$hits" ]] && report "phone-number-like values (use 555-01xx placeholders)" "$hits"

# 6. Call-ids / UUIDs (call records)
hits=$(printf '%s\n' "$ADDED" | grep -E '\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b')
[[ -n "$hits" ]] && report "UUID / call-id values" "$hits"

# 6b. Short call-id / tag fragments written up in comments ("call 84f0…", "to_tag=gK…")
hits=$(printf '%s\n' "$ADDED" | grep -iE '\bcalls? (id )?[0-9a-f]{8}\b|pcaps? of [0-9a-f]{8}|(to|from)_tag=[A-Za-z0-9]{8,}')
[[ -n "$hits" ]] && report "call-id or SIP tag fragments (call records)" "$hits"

# 6c. 32+ hex digit literals (API keys, hashes copied from hosts). Upstream gist links are allowed,
#     and so is a public git commit pin: a 40-digit lowercase id assigned to a NAME_COMMIT
#     variable (NAME_COMMIT='<id>'). Any other long hex on the same line is still reported.
HEX_RE='\b[0-9a-fA-F]{32,}\b'
PIN_RE="[A-Z0-9_]+_COMMIT=(['\"])[0-9a-f]{40}\\1"
hits=$(printf '%s\n' "$ADDED" | grep -E "$HEX_RE" | grep -v 'gist.github.com' |
    while IFS= read -r line; do
        sed -E "s/$PIN_RE//g" <<<"$line" | grep -qE "$HEX_RE" && printf '%s\n' "$line"
    done)
[[ -n "$hits" ]] && report "long hex literal (key or hash?)" "$hits"

# 7. Site-specific deny list kept outside the repo (one fixed string per line):
#    hostnames, customer names, emails, public IPs of our own hosts, vendor names
#    that live only in the database. With a rev-range the commit messages are
#    checked too; for a commit being made, the commit-msg hook does that:
#    scripts/check-sensitive.sh --message <file>
DENY=${CHECK_SENSITIVE_DENYLIST:-${HOME:-}/.config/dsiprouter/denylist.txt}
if [[ -r "$DENY" ]]; then
    hits=$(printf '%s\n' "$ADDED" | grep -iFf "$DENY")
    [[ -n "$hits" ]] && report "deny-listed value ($DENY)" "$hits"
    if [[ -n "$MESSAGES" ]]; then
        hits=$(printf '%s\n' "$MESSAGES" | grep -iFf "$DENY")
        [[ -n "$hits" ]] && report "deny-listed value in a commit message ($DENY)" "$hits"
    fi
fi

if (( fail )); then
    printf '\n[check-sensitive] blocked. Fix the lines above, or bypass once with --no-verify if you are sure.\n' >&2
    exit 1
fi
exit 0
