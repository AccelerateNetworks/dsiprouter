#!/usr/bin/env python3
"""
Weekly summary of the per-trunk outbound limits (route[TRUNK_WATCH], log only).

Reads the TRUNKWATCH lines Kamailio logged in the last N days, counts them per
trunk and kind, and mails the summary so someone reviews the limits before any
enforcement is switched on. Sends even when there is nothing to report: an
empty week is the answer to "are the limits loose enough".

Run weekly as root (journal access) from the GUI's virtualenv, which has the
settings module with the SMTP account:
  /opt/dsiprouter/venv/bin/python /opt/dsiprouter/scripts/trunk_watch_report.py --to ops@example.com
Options: --days N (default 7), --dry-run (print instead of sending).
"""
import argparse
import collections
import json
import re
import os
import smtplib
import subprocess
import sys
from email.mime.text import MIMEText

LINE = re.compile(r'TRUNKWATCH (\{.*\})')


def read_hits(days):
    out = subprocess.run(['journalctl', '-u', 'kamailio', '--since', f'-{int(days)}d', '--no-pager', '-o', 'cat',
                          '--grep', 'TRUNKWATCH'], capture_output=True, text=True).stdout
    hits = []
    for line in out.splitlines():
        m = LINE.search(line)
        if not m:
            continue
        try:
            hits.append(json.loads(m.group(1)))
        except ValueError:
            continue
    return hits


def summarize(hits, days, limits):
    lines = [f'Per-trunk outbound limits (log only): last {days} days', '']
    lines.append('Limits in force: %s calls a minute, %s calls a day per trunk; mode %s (1 = log only).'
                 % (limits.get('calls_per_minute', '?'), limits.get('calls_per_day', '?'), limits.get('mode', '?')))
    lines.append('Carrier rate above %s USD a minute is high_rate; a carrier with no rate for the destination is'
                 % _usd(limits.get('max_rate')))
    lines.append('unrated (unrated_failover on a failover carrier); an international, premium, Caribbean or 867')
    lines.append('number at or below that rate, or unpriced, is rate_suspect. Rates are the LCR rate deck\'s.')
    lines.append('')
    if not hits:
        lines.append('No breaches were logged: no call above the rate limit or to a destination our carriers do not')
        lines.append('price, and no trunk went over either calls limit.')
    else:
        by = collections.Counter((h.get('trunk', '?'), h.get('kind', '?')) for h in hits)
        lines.append('%-8s %-18s %s' % ('trunk', 'kind', 'count'))
        for (trunk, kind), n in sorted(by.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append('%-8s %-18s %d' % (trunk, kind, n))
        car = collections.Counter((h.get('kind'), h.get('carrier') or h.get('gw') or '?', h.get('rate'),
                                   h.get('class', ''))
                                  for h in hits if h.get('kind') in ('high_rate', 'rate_suspect', 'unrated',
                                                                     'unrated_failover'))
        if car:
            lines += ['', 'Rate breaches by carrier, rate (USD a minute) and number class:']
            for (kind, carrier, rate, cls), n in car.most_common(10):
                lines.append('  %-17s %-20s %-10s %-14s %d' % (kind, carrier, 'none' if rate is None else rate, cls, n))
        dests = collections.Counter((h.get('kind'), h.get('dst', '')[:7]) for h in hits if h.get('dst'))
        if dests:
            lines += ['', 'Most-called flagged destinations (first digits only):']
            for (kind, prefix), n in dests.most_common(10):
                lines.append('  %-14s %s...  %d' % (kind, prefix, n))
    lines += ['', 'To decide: are the limits right, and whether to add enforcement (nothing is refused today).',
              'Change a limit at runtime with:',
              '  kamcmd cfg.seti trunk_watch calls_per_minute <n>',
              '  kamcmd cfg.seti trunk_watch max_rate <millionths of a USD a minute, 60000 = 0.06>']
    return '\n'.join(lines) + '\n'


def _usd(micro):
    try:
        return '%g' % (int(micro) / 1e6)
    except (TypeError, ValueError):
        return '?'


def current_limits():
    limits = {}
    for name in ('mode', 'calls_per_minute', 'calls_per_day', 'max_rate'):
        res = subprocess.run(['kamcmd', 'cfg.get', 'trunk_watch', name], capture_output=True, text=True)
        limits[name] = res.stdout.strip() or '?'
    return limits


def send(recipients, subject, body):
    # the live settings (with the SMTP account) are in /etc; the copy under
    # /opt/dsiprouter/gui is the shipped template with empty mail settings
    for d in ('/opt/dsiprouter/gui', '/etc/dsiprouter/gui'):
        if os.path.isdir(d):
            sys.path.insert(0, d)
    import settings
    if not getattr(settings, 'CARRIER_SMTP_SERVER', ''):
        raise SystemExit('trunk_watch_report: CARRIER_SMTP_SERVER is not set in %s' % settings.__file__)
    msg = MIMEText(body, 'plain', 'utf-8')
    msg['From'] = settings.CARRIER_SMTP_USER
    msg['To'] = ', '.join(recipients)
    msg['Subject'] = subject
    with smtplib.SMTP(settings.CARRIER_SMTP_SERVER, int(settings.CARRIER_SMTP_PORT), timeout=30) as s:
        s.ehlo()
        s.starttls()
        s.ehlo()
        s.login(settings.CARRIER_SMTP_USER, settings.CARRIER_SMTP_PASS)
        s.sendmail(settings.CARRIER_SMTP_USER, list(recipients), msg.as_string())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--to', action='append', default=[])
    ap.add_argument('--days', type=int, default=7)
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args()
    hits = read_hits(args.days)
    body = summarize(hits, args.days, current_limits())
    subject = 'Outbound trunk limits review: %d breach%s logged in %d days' % (
        len(hits), '' if len(hits) == 1 else 'es', args.days)
    if args.dry_run or not args.to:
        print(subject + '\n\n' + body)
        return 0
    send(args.to, subject, body)
    return 0


if __name__ == '__main__':
    sys.exit(main())
