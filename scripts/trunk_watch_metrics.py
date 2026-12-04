#!/usr/bin/env python3
"""
Prometheus metrics for the per-trunk outbound limits (route[TRUNK_WATCH]).

Kamailio logs each breach as a TRUNKWATCH JSON line. This reads the new lines
since its last run (journal cursor), adds them to running totals kept in a
state file, and writes a text-format metrics file for Prometheus to scrape
(served by nginx as a static file, or picked up by node_exporter's textfile
collector):

  trunk_watch_breaches_total{kind="international",trunk="13"} 3
  trunk_watch_last_run_timestamp_seconds 1796371000

Run every minute as root (journal access):
  /usr/bin/python3 /opt/dsiprouter/scripts/trunk_watch_metrics.py
Options: --out FILE (default /var/lib/dsiprouter/metrics/trunk_watch.prom),
         --state DIR (default /var/lib/dsiprouter/trunk_watch).
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

LINE = re.compile(r'TRUNKWATCH (\{.*\})')
KINDS = ('international', 'premium', 'caribbean', 'calls_per_minute', 'calls_per_day')
LABEL_OK = re.compile(r'^[A-Za-z0-9_.:-]{1,40}$')


def new_lines(cursor_file):
    cmd = ['journalctl', '-u', 'kamailio', '--no-pager', '-o', 'cat', '--grep', 'TRUNKWATCH',
           '--cursor-file', cursor_file]
    if not os.path.exists(cursor_file):
        cmd += ['--since', '-5min']            # first run: do not replay history as new breaches
    res = subprocess.run(cmd, capture_output=True, text=True)
    return res.stdout.splitlines()


def count(lines, totals):
    """add each TRUNKWATCH line to totals {(kind, trunk): n}; returns how many were added"""
    added = 0
    for line in lines:
        m = LINE.search(line)
        if not m:
            continue
        try:
            d = json.loads(m.group(1))
        except ValueError:
            continue
        kind, trunk = str(d.get('kind', '')), str(d.get('trunk', ''))
        if kind not in KINDS or not LABEL_OK.match(trunk):
            continue
        totals[(kind, trunk)] = totals.get((kind, trunk), 0) + 1
        added += 1
    return added


def render(totals, now):
    out = ['# HELP trunk_watch_breaches_total Per-trunk outbound limit breaches logged by Kamailio (log only).',
           '# TYPE trunk_watch_breaches_total counter']
    for (kind, trunk), n in sorted(totals.items()):
        out.append('trunk_watch_breaches_total{kind="%s",trunk="%s"} %d' % (kind, trunk, n))
    out += ['# HELP trunk_watch_last_run_timestamp_seconds When this file was last written.',
            '# TYPE trunk_watch_last_run_timestamp_seconds gauge',
            'trunk_watch_last_run_timestamp_seconds %d' % now]
    return '\n'.join(out) + '\n'


def load(path):
    try:
        with open(path) as f:
            return {tuple(k.split('|', 1)): int(v) for k, v in json.load(f).items()}
    except (OSError, ValueError):
        return {}


def write_atomic(path, text, mode=0o644):
    tmp = '%s.%d.tmp' % (path, os.getpid())
    with open(tmp, 'w') as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--out', default='/var/lib/dsiprouter/metrics/trunk_watch.prom')
    ap.add_argument('--state', default='/var/lib/dsiprouter/trunk_watch')
    args = ap.parse_args()
    os.makedirs(args.state, exist_ok=True)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    totals_file = os.path.join(args.state, 'totals.json')
    totals = load(totals_file)
    count(new_lines(os.path.join(args.state, 'cursor')), totals)
    write_atomic(totals_file, json.dumps({'|'.join(k): v for k, v in totals.items()}), 0o600)
    write_atomic(args.out, render(totals, int(time.time())))
    return 0


if __name__ == '__main__':
    sys.exit(main())
