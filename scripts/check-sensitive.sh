#!/usr/bin/env bash
#
# Block commits that leak site secrets, customer data, call records or
# site-only patches kept out of tree. Contains only generic patterns, never real values.
#
# Usage:
#   scripts/check-sensitive.sh                 # check staged changes (pre-commit)
#   scripts/check-sensitive.sh <rev-range>     # check commits, e.g. 9fd2f01d..HEAD
#
# Install as a hook:
#   ln -sf ../../scripts/check-sensitive.sh .git/hooks/pre-commit
#
# Exit 0 when clean, 1 when something needs a look.

set -u

# This script holds the patterns themselves, so it is not scanned.
SELF=':(exclude)scripts/check-sensitive.sh'
if (( $# > 0 )); then
    NAMES=$(git log --format= --name-only --diff-filter=AM "$1" -- . "$SELF" | sort -u)
    ADDED=$(git log --format= -p -U0 "$1" -- . "$SELF" | grep -E '^\+[^+]')
else
    NAMES=$(git diff --cached --name-only --diff-filter=AM -- . "$SELF")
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
md=$(printf '%s\n' "$NAMES" | grep -E '\.md$')
[[ -n "$md" ]] && report "our .md notes stay untracked (upstream .md in a merge: review, then --no-verify)" "$md"
PATCHES=${CHECK_SENSITIVE_PATCH_DIR:-$HOME/dsiprouter-local/patches}
if compgen -G "$PATCHES/*.patch" >/dev/null; then
    trim() { sed -E 's/^\+[[:space:]]*//; s/[[:space:]]*$//'; }
    patch_lines=$(cat "$PATCHES"/*.patch | grep -E '^\+[^+]' | trim | awk 'length($0) >= 12' | sort -u)
    if [[ -n "$patch_lines" ]]; then
        n=$(printf '%s\n' "$ADDED" | trim | grep -cFxf <(printf '%s\n' "$patch_lines"))
        (( n > 0 )) && report "lines from an out-of-tree patch ($PATCHES), not shown" "$n line(s)"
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

# 6c. 32+ hex digit literals (API keys, hashes copied from hosts). Upstream gist links are allowed.
hits=$(printf '%s\n' "$ADDED" | grep -E '\b[0-9a-fA-F]{32,}\b' | grep -v 'gist.github.com')
[[ -n "$hits" ]] && report "long hex literal (key or hash?)" "$hits"

# 7. Site-specific deny list kept outside the repo (one fixed string per line):
#    hostnames, customer names, emails, public IPs of our own hosts.
DENY=${CHECK_SENSITIVE_DENYLIST:-$HOME/.config/dsiprouter/denylist.txt}
if [[ -r "$DENY" ]]; then
    hits=$(printf '%s\n' "$ADDED" | grep -iFf "$DENY")
    [[ -n "$hits" ]] && report "deny-listed value ($DENY)" "$hits"
fi

if (( fail )); then
    printf '\n[check-sensitive] blocked. Fix the lines above, or bypass once with --no-verify if you are sure.\n' >&2
    exit 1
fi
exit 0
