#!/bin/bash
# Keep Kamailio's log beyond the system journal's few days.
#
# The journal is the only place some records exist: every signature made
# (STIRSHAKEN_SIGN with its certificate-URL token), inbound verification results,
# spam / reputation / FAS guard decisions, carrier refusals (IDENTITYREJECT),
# trunk limit breaches. journald keeps a fixed size (a few days on a busy
# router) and an OS upgrade can drop it. This writes one compressed file per
# day and keeps KEEP_DAYS of them.
#
#   kamailio_log_archive.sh              yesterday
#   kamailio_log_archive.sh 2026-12-01   that day (backfill; skipped if present)
#
# Daily from root's crontab, after midnight:
#   35 0 * * * /opt/dsiprouter/scripts/kamailio_log_archive.sh
set -eu
DIR=${KAMAILIO_LOG_ARCHIVE:-/var/log/kamailio-archive}
KEEP_DAYS=${KEEP_DAYS:-180}
day=${1:-$(date -d yesterday +%F)}
[[ $day =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "usage: $0 [YYYY-MM-DD]" >&2; exit 2; }
install -d -m 750 "$DIR"
out="$DIR/kamailio-$day.log.gz"
tmp="$out.$$.tmp"
if [ ! -s "$out" ]; then
    trap 'rm -f "$tmp"' EXIT
    nice -n 19 ionice -c3 journalctl -u kamailio --since "$day 00:00:00" --until "$day 23:59:59.999999" \
        -o short-iso --no-pager 2>/dev/null | nice -n 19 gzip -6 > "$tmp"
    # an empty day (nothing left in the journal) leaves no file, so a later run can still fill it
    if [ "$(zcat "$tmp" | head -c 200 | wc -c)" -ge 100 ]; then
        chmod 640 "$tmp"
        mv "$tmp" "$out"
    fi
fi
find "$DIR" -name 'kamailio-*.log.gz' -mtime +"$KEEP_DAYS" -delete

# The certificate server's access log is the record of who downloaded our
# signing certificate for which call (one URL token per signed call). logrotate
# keeps it by size, a few weeks at most; keep one file per day here as well.
# Only present on the host that serves the certificate.
WEBLOG=${CERT_ACCESS_LOG:-/var/log/nginx/147l.us/access.log}
if [ -e "$WEBLOG" ]; then
    wout="$DIR/cert-access-$day.log.gz"
    if [ ! -s "$wout" ]; then
        wtmp="$wout.$$.tmp"
        trap 'rm -f "$tmp" "$wtmp"' EXIT
        stamp="[$(LC_ALL=C date -d "$day" +%d/%b/%Y):"
        # a file last written before that day cannot hold any of its lines
        find "$(dirname "$WEBLOG")" -maxdepth 1 -name "$(basename "$WEBLOG")*" -newermt "$day 00:00:00" -print0 \
            | sort -z -r | xargs -0 -r nice -n 19 zgrep -h -F -- "$stamp" 2>/dev/null \
            | nice -n 19 gzip -6 > "$wtmp" || true
        if [ "$(zcat "$wtmp" | head -c 200 | wc -c)" -ge 100 ]; then
            chmod 640 "$wtmp"
            mv "$wtmp" "$wout"
        fi
    fi
    find "$DIR" -name 'cert-access-*.log.gz' -mtime +"$KEEP_DAYS" -delete
fi
