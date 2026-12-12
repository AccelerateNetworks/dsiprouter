#!/usr/bin/env python3
"""
Prometheus metrics for the per-trunk outbound limits (route[TRUNK_WATCH]).

Kamailio logs each breach as a TRUNKWATCH JSON line. This reads the new lines
since its last run (journal cursor), adds them to running totals kept in a
state file, and writes a text-format metrics file for Prometheus to scrape
(served by nginx as a static file, or picked up by node_exporter's textfile
collector):

  trunk_watch_breaches_total{kind="calls_per_minute",trunk="13"} 3
  trunk_watch_breaches_total{carrier="X",kind="high_rate",trunk="13"} 1
  trunk_watch_last_rate_usd_per_minute{carrier="X",kind="high_rate",trunk="13"} 0.25
  trunk_watch_last_run_timestamp_seconds 1796371000

Kinds: high_rate (the carrier's per-minute rate from the LCR rate deck is above
trunk_watch.max_rate), rate_suspect (an international, premium, Caribbean or 867
number priced at or below it, or not at all; also labelled with its class),
unrated / unrated_failover (the carrier has no rate for
the destination, on the first carrier / on a failover carrier), calls_per_minute,
calls_per_day. international, premium and caribbean are no longer logged (the
destination is judged by its rate); their old totals are still reported.
The rate kinds carry the carrier as a label, and the rate of the latest breach
is a gauge, so an alert can say which carrier and what rate. The latest call of
each rate series is also kept as an info gauge (value 1) naming who placed it,
from the PBX's X-PBX-* tags (a FusionPBX's pbx-origin-headers): the customer
domain, caller (extension or number), caller name, the From user and the
destination:

  trunk_watch_last_call_info{carrier="X",class="caribbean",kind="rate_suspect",trunk="13",
      dst="18765550100",from="12065550101",pbx_domain="customer.pbx.example.net",
      pbx_caller="101",pbx_caller_name="Front Desk"} 1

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
KINDS = ('high_rate', 'rate_suspect', 'unrated', 'unrated_failover', 'calls_per_minute', 'calls_per_day',
         'international', 'premium', 'caribbean')
RATE_KINDS = ('high_rate', 'rate_suspect', 'unrated', 'unrated_failover')
CLASSES = ('international', 'premium', 'caribbean', 'canada_north', 'tollfree', 'nanp')
LABEL_OK = re.compile(r'^[A-Za-z0-9_.:-]{1,40}$')
LABEL_BAD = re.compile(r'[^A-Za-z0-9_.:-]')


def carrier_label(d):
    """the carrier of a rate breach as a label value: its name, or gw:<address> when the
    gateway belongs to no LCR carrier"""
    c = str(d.get('carrier') or '')
    if not c and d.get('gw'):
        c = 'gw:%s' % d.get('gw')
    return LABEL_BAD.sub('_', c)[:40]


def new_lines(cursor_file):
    cmd = ['journalctl', '-u', 'kamailio', '--no-pager', '-o', 'cat', '--grep', 'TRUNKWATCH',
           '--cursor-file', cursor_file]
    if not os.path.exists(cursor_file):
        cmd += ['--since', '-5min']            # first run: do not replay history as new breaches
    res = subprocess.run(cmd, capture_output=True, text=True)
    return res.stdout.splitlines()


INFO_FIELDS = ('dst', 'from', 'pbx_domain', 'pbx_caller', 'pbx_caller_name')


def info_of(d):
    """who placed the call, from a TRUNKWATCH line (empty strings for lines
    written before Kamailio logged these fields)"""
    return {k: str(d.get(k) or '')[:64] for k in INFO_FIELDS}


def count(lines, totals, rates=None, infos=None):
    """add each TRUNKWATCH line to totals {(kind, trunk, carrier): n} (carrier '' for the
    kinds without one) and the rate of each rate breach to rates {(kind, trunk, carrier):
    USD a minute}; returns how many were added"""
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
        carrier = carrier_label(d) if kind in RATE_KINDS else ''
        if kind == 'rate_suspect':
            # the class (a fixed set) is part of the series: the alert names it
            cls = str(d.get('class', ''))
            carrier = '%s|%s' % (carrier, cls if cls in CLASSES else 'other')
        key = (kind, trunk, carrier)
        totals[key] = totals.get(key, 0) + 1
        if rates is not None and kind in RATE_KINDS:
            r = d.get('rate')
            # -1: no rate (null in the line), so an alert can say "none"
            rates[key] = float(r) if isinstance(r, (int, float)) and not isinstance(r, bool) else -1.0
        if infos is not None and kind in RATE_KINDS:
            infos[key] = info_of(d)
        added += 1
    return added


def labels(kind, trunk, carrier):
    if '|' in carrier:
        carrier, cls = carrier.split('|', 1)
        return 'carrier="%s",class="%s",kind="%s",trunk="%s"' % (carrier, cls, kind, trunk)
    if carrier:
        return 'carrier="%s",kind="%s",trunk="%s"' % (carrier, kind, trunk)
    return 'kind="%s",trunk="%s"' % (kind, trunk)


def esc(v):
    return str(v).replace('\\', '\\\\').replace('"', '\\"').replace('\n', ' ')


def render(totals, now, rates=None, infos=None):
    out = ['# HELP trunk_watch_breaches_total Per-trunk outbound limit breaches logged by Kamailio (log only).',
           '# TYPE trunk_watch_breaches_total counter']
    for (kind, trunk, carrier), n in sorted(totals.items()):
        out.append('trunk_watch_breaches_total{%s} %d' % (labels(kind, trunk, carrier), n))
    if rates:
        out += ['# HELP trunk_watch_last_rate_usd_per_minute Carrier rate a minute (LCR rate deck) of the latest '
                'rate breach; -1 when the carrier has no rate.',
                '# TYPE trunk_watch_last_rate_usd_per_minute gauge']
        for (kind, trunk, carrier), r in sorted(rates.items()):
            out.append('trunk_watch_last_rate_usd_per_minute{%s} %s' % (labels(kind, trunk, carrier), repr(r)))
    if infos:
        out += ['# HELP trunk_watch_last_call_info Who placed the latest call of each rate breach series '
                '(PBX domain, caller, caller name, From user, destination); always 1.',
                '# TYPE trunk_watch_last_call_info gauge']
        for (kind, trunk, carrier), i in sorted(infos.items()):
            extra = ','.join('%s="%s"' % (k, esc(i.get(k, ''))) for k in INFO_FIELDS)
            out.append('trunk_watch_last_call_info{%s,%s} 1' % (labels(kind, trunk, carrier), extra))
    out += ['# HELP trunk_watch_last_run_timestamp_seconds When this file was last written.',
            '# TYPE trunk_watch_last_run_timestamp_seconds gauge',
            'trunk_watch_last_run_timestamp_seconds %d' % now]
    return '\n'.join(out) + '\n'


def load(path, cast=int):
    """state file {"kind|trunk[|carrier[|class]]": value} -> {(kind, trunk, carrier): value}
    (rate_suspect keeps "carrier|class" as its third part); files written before the
    carrier label have two-part keys"""
    try:
        with open(path) as f:
            out = {}
            for k, v in json.load(f).items():
                parts = k.split('|', 2)
                out[tuple((parts + ['', ''])[:3])] = cast(v)
            return out
    except (OSError, ValueError, TypeError):
        return {}


def dump(d):
    return json.dumps({'|'.join(k if k[2] else k[:2]): v for k, v in d.items()})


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
    rates_file = os.path.join(args.state, 'rates.json')
    totals = load(totals_file)
    rates = load(rates_file, float)
    infos_file = os.path.join(args.state, 'infos.json')
    infos = load(infos_file, dict)
    count(new_lines(os.path.join(args.state, 'cursor')), totals, rates, infos)
    write_atomic(totals_file, dump(totals), 0o600)
    write_atomic(rates_file, dump(rates), 0o600)
    write_atomic(infos_file, dump(infos), 0o600)
    write_atomic(args.out, render(totals, int(time.time()), rates, infos))
    return 0


if __name__ == '__main__':
    sys.exit(main())
