#!/usr/bin/env python3
"""
Second opinions on caller-ID reputation, measured before they decide anything.

  ftc-sync   copy the FTC Do-Not-Call complaint feed (api.ftc.gov
             /v0/dnc-complaints, updated each weekday by noon Eastern) into
             dsip_ftc_complaint, one hour of complaints at a time, from where the
             last run stopped (or --days back on the first run). Only the
             reported number, dates, robocall flag, subject and the consumer's
             state are kept; never the consumer's city or area code.
  ipqs       look caller IDs up at IPQualityScore (phone reputation) into
             dsip_ipqs_cache: the callers Hiya called spam in the last --days,
             plus --control callers it did not, within a --max lookup budget.
             Cached numbers are not looked up again within --refresh-days.
  compare    how often each source flags the Hiya-spam callers versus the
             others in the same window: a source that flags both alike tells
             us nothing.

Nothing here changes call handling. Keys come from KEYS_FILE (root-only):
  FTC_API_KEY=...    free api.data.gov key (DEMO_KEY works, ~10 requests/hour)
  IPQS_API_KEY=...
Run as root on the SBC (mysql over the local socket), e.g.
  reputation_sources.py ftc-sync --days 30 --max-requests 900
  reputation_sources.py ipqs --days 7 --control 100 --max 400
  reputation_sources.py compare --days 7
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta

KEYS_FILE = os.environ.get('REPUTATION_KEYS_FILE', '/etc/dsiprouter/reputation_keys.env')
FTC_URL = 'https://api.ftc.gov/v0/dnc-complaints'
IPQS_URL = 'https://www.ipqualityscore.com/api/json/phone/{key}/{tn}'
UA = 'dsiprouter-reputation/1.0'

SCHEMA = """
CREATE TABLE IF NOT EXISTS dsip_ftc_complaint (
  id char(32) NOT NULL COMMENT 'FTC record id',
  tn varchar(16) NOT NULL COMMENT 'reported number, 11 digits with country code',
  created_at datetime NOT NULL,
  violation_at datetime DEFAULT NULL,
  robocall tinyint(1) DEFAULT NULL,
  subject varchar(128) NOT NULL DEFAULT '',
  consumer_state varchar(32) NOT NULL DEFAULT '',
  PRIMARY KEY (id),
  KEY idx_tn_created (tn, created_at),
  KEY idx_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci;
CREATE TABLE IF NOT EXISTS dsip_ftc_sync (
  id tinyint(4) NOT NULL DEFAULT 1,
  done_through datetime NOT NULL COMMENT 'every complaint created before this has been copied',
  updated_at datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci;
CREATE TABLE IF NOT EXISTS dsip_ipqs_cache (
  tn varchar(16) NOT NULL,
  fraud_score smallint(6) DEFAULT NULL,
  recent_abuse tinyint(1) DEFAULT NULL,
  spammer tinyint(1) DEFAULT NULL,
  risky tinyint(1) DEFAULT NULL,
  voip tinyint(1) DEFAULT NULL,
  active tinyint(1) DEFAULT NULL,
  line_type varchar(32) NOT NULL DEFAULT '',
  carrier varchar(128) NOT NULL DEFAULT '',
  payload text DEFAULT NULL,
  error varchar(255) NOT NULL DEFAULT '' COMMENT 'non-empty = lookup failed',
  looked_up_at datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (tn),
  KEY idx_looked_up_at (looked_up_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci;
""".strip()


# ------------------------------------------------------------------ helpers

def load_keys(path=KEYS_FILE):
    keys = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    k, v = line.split('=', 1)
                    keys[k.strip()] = v.strip().strip('"\'')
    except OSError:
        pass
    return keys


def norm_tn(value):
    """11-digit NANP number or ''."""
    d = re.sub(r'\D', '', value or '')
    if len(d) == 10:
        d = '1' + d
    return d if len(d) == 11 and d[0] == '1' and d[1] in '23456789' else ''


def sql_str(value):
    if value is None:
        return 'NULL'
    if isinstance(value, bool):
        return str(int(value))
    if isinstance(value, int):
        return str(value)
    value = str(value).replace('\\', '\\\\').replace("'", "\\'").replace('\0', '').replace('\n', ' ').replace('\r', ' ')
    return "'" + value + "'"


def mysql(sql, table=False):
    args = ['/usr/bin/mysql', '-B', 'kamailio'] + (['-t'] if table else ['-N'])
    res = subprocess.run(args, input=sql, text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError('mysql: ' + res.stderr.strip()[:300])
    return res.stdout


def http_json(url, headers=None, timeout=30):
    req = urllib.request.Request(url, headers=dict({'User-Agent': UA}, **(headers or {})))
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode('utf-8', 'replace'))


def parse_dt(value):
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d'):
        try:
            return datetime.strptime((value or '').strip(), fmt)
        except ValueError:
            pass
    return None


# ------------------------------------------------------------------ FTC

def ftc_row(item):
    """One complaint record as a row, or None when it is malformed. Some
    records come back with their fields shifted (a date in the phone-number
    field, a company name in consumer-state): those are dropped."""
    a = item.get('attributes') or {}
    tn = norm_tn(a.get('company-phone-number'))
    created = parse_dt(a.get('created-date'))
    rid = str(item.get('id') or '')
    if not tn or not created or not re.match(r'^[0-9a-f]{32}$', rid):
        return None
    rc = (a.get('recorded-message-or-robocall') or '').upper()
    return {'id': rid, 'tn': tn, 'created_at': created, 'violation_at': parse_dt(a.get('violation-date')),
            'robocall': 1 if rc == 'Y' else (0 if rc == 'N' else None),
            'subject': (a.get('subject') or '')[:128], 'consumer_state': (a.get('consumer-state') or '')[:32]}


def ftc_insert_sql(rows):
    if not rows:
        return ''
    vals = ',\n'.join('(' + ','.join(sql_str(r[c].strftime('%Y-%m-%d %H:%M:%S') if isinstance(r[c], datetime) else r[c])
                                     for c in ('id', 'tn', 'created_at', 'violation_at', 'robocall', 'subject',
                                               'consumer_state')) + ')' for r in rows)
    return ('INSERT IGNORE INTO dsip_ftc_complaint (id, tn, created_at, violation_at, robocall, subject, '
            f'consumer_state) VALUES\n{vals};\n')


def ftc_window(key, start, end, budget):
    """All complaints created in [start, end): (rows, requests used, complete)."""
    rows, used, offset = [], 0, 0
    while used < budget:
        q = urllib.parse.urlencode({
            'api_key': key, 'items_per_page': 50, 'offset': offset, 'sort_order': 'ASC',
            'created_date_from': '"%s"' % start.strftime('%Y-%m-%d %H:%M:%S'),
            'created_date_to': '"%s"' % (end - timedelta(seconds=1)).strftime('%Y-%m-%d %H:%M:%S')})
        data = http_json(f'{FTC_URL}?{q}')
        used += 1
        items = data.get('data') if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise ValueError('reply without a data list: ' + json.dumps(data)[:200])
        for it in items:
            r = ftc_row(it)
            if r:
                rows.append(r)
        if len(items) < 50:
            return rows, used, True
        offset += 50
    return rows, used, False


def ftc_latest(key):
    """Creation time of the newest published complaint. The feed lags about a
    business day: hours after this are not empty, just not out yet."""
    q = urllib.parse.urlencode({'api_key': key, 'items_per_page': 5, 'sort_order': 'DESC'})
    data = http_json(f'{FTC_URL}?{q}')
    times = [r['created_at'] for r in (ftc_row(it) for it in (data.get('data') or [])) if r]
    if not times:
        raise ValueError('could not read the newest complaint time')
    return max(times)


def cmd_ftc_sync(args):
    key = load_keys().get('FTC_API_KEY') or 'DEMO_KEY'
    mysql(SCHEMA)
    out = mysql('SELECT done_through FROM dsip_ftc_sync WHERE id = 1;').strip()
    start = parse_dt(out) or (datetime.now() - timedelta(days=args.days)).replace(minute=0, second=0, microsecond=0)
    # only whole hours before the newest published complaint: later hours are not out yet
    try:
        stop = ftc_latest(key).replace(minute=0, second=0, microsecond=0)
    except (urllib.error.URLError, TimeoutError, ValueError) as ex:
        print(f'ftc-sync: cannot read the feed: {ex}', file=sys.stderr)
        return 1
    used = 1
    total = 0
    while start < stop and used < args.max_requests:
        end = start + timedelta(hours=args.window_hours)
        try:
            rows, n, complete = ftc_window(key, start, end, args.max_requests - used)
        except urllib.error.HTTPError as ex:
            print(f'ftc-sync: HTTP {ex.code} at {start} (429 = rate limit for this key)', file=sys.stderr)
            break
        except (urllib.error.URLError, TimeoutError, ValueError) as ex:
            print(f'ftc-sync: {type(ex).__name__}: {ex} at {start}', file=sys.stderr)
            break
        used += n
        if not complete:
            break                       # budget ran out inside this window: redo it next run
        mysql(ftc_insert_sql(rows) + 'REPLACE INTO dsip_ftc_sync (id, done_through) VALUES (1, %s);'
              % sql_str(end.strftime('%Y-%m-%d %H:%M:%S')))
        total += len(rows)
        start = end
    print(f'ftc-sync: {total} complaints copied, {used} requests, done through {start}')
    return 0


# ------------------------------------------------------------------ IPQS

def ipqs_row(tn, data):
    if not data.get('success'):
        return {'tn': tn, 'error': (data.get('message') or 'lookup failed')[:255], 'payload': json.dumps(data)[:60000]}
    b = lambda k: None if data.get(k) is None else int(bool(data.get(k)))
    fs = data.get('fraud_score')
    return {'tn': tn, 'fraud_score': int(fs) if isinstance(fs, (int, float)) else None,
            'recent_abuse': b('recent_abuse'), 'spammer': b('spammer'), 'risky': b('risky'), 'voip': b('VOIP'),
            'active': b('active'), 'line_type': (data.get('line_type') or '')[:32],
            'carrier': (data.get('carrier') or '')[:128], 'payload': json.dumps(data)[:60000], 'error': ''}


IPQS_COLS = ('tn', 'fraud_score', 'recent_abuse', 'spammer', 'risky', 'voip', 'active', 'line_type', 'carrier',
             'payload', 'error')


def ipqs_upsert_sql(row):
    vals = ','.join(sql_str(row.get(c, '' if c in ('line_type', 'carrier', 'error') else None)) for c in IPQS_COLS)
    upd = ', '.join(f'{c} = VALUES({c})' for c in IPQS_COLS[1:])
    return (f"INSERT INTO dsip_ipqs_cache ({', '.join(IPQS_COLS)}, looked_up_at) VALUES ({vals}, NOW()) "
            f'ON DUPLICATE KEY UPDATE {upd}, looked_up_at = NOW();\n')


def candidates(days, control, refresh_days):
    fresh = (f"AND c.orig_tn NOT IN (SELECT tn FROM dsip_ipqs_cache WHERE error = '' "
             f"AND looked_up_at > NOW() - INTERVAL {int(refresh_days)} DAY)")
    spam = mysql(f"SELECT c.orig_tn FROM dsip_did_reputation_cache c WHERE c.lookup_error = '' "
                 f"AND c.looked_up_at > NOW() - INTERVAL {int(days)} DAY AND c.risk = 'spam' {fresh} "
                 f"ORDER BY c.looked_up_at DESC;").split()
    ctrl = mysql(f"SELECT c.orig_tn FROM dsip_did_reputation_cache c WHERE c.lookup_error = '' "
                 f"AND c.looked_up_at > NOW() - INTERVAL {int(days)} DAY AND c.risk <> 'spam' {fresh} "
                 f"ORDER BY RAND() LIMIT {int(control)};").split() if control > 0 else []
    return [t for t in spam if norm_tn(t)], [t for t in ctrl if norm_tn(t)]


def cmd_ipqs(args):
    key = load_keys().get('IPQS_API_KEY')
    if not key:
        print(f'ipqs: no IPQS_API_KEY in {KEYS_FILE}', file=sys.stderr)
        return 2
    mysql(SCHEMA)
    spam, ctrl = candidates(args.days, args.control, args.refresh_days)
    todo = (spam + ctrl)[:args.max]
    print(f'ipqs: {len(spam)} Hiya-spam and {len(ctrl)} control callers to look up; doing {len(todo)}')
    done = 0
    for tn in todo:
        url = IPQS_URL.format(key=urllib.parse.quote(key, safe=''), tn=norm_tn(tn)) + '?country[]=US&strictness=0'
        try:
            data = http_json(url)
        except urllib.error.HTTPError as ex:
            print(f'ipqs: HTTP {ex.code}; stopping', file=sys.stderr)
            break
        except (urllib.error.URLError, TimeoutError, ValueError) as ex:
            print(f'ipqs: {type(ex).__name__}; stopping', file=sys.stderr)
            break
        row = ipqs_row(norm_tn(tn), data)
        mysql(ipqs_upsert_sql(row))
        done += 1
        if row['error'] and re.search(r'credit|quota|limit|exceed', row['error'], re.I):
            print(f'ipqs: {row["error"]}; stopping', file=sys.stderr)
            break
        time.sleep(args.pause)
    print(f'ipqs: {done} looked up')
    return 0


# ------------------------------------------------------------------ compare

COMPARE_SQL = """
SELECT g.grp, COUNT(*) AS callers,
  SUM(f.n > 0) AS ftc_any, SUM(f.n >= {ftc_min}) AS ftc_min, SUM(f.robo > 0) AS ftc_robocall,
  SUM(q.tn IS NOT NULL AND q.error = '') AS ipqs_looked_up,
  SUM(q.fraud_score >= {fraud_min}) AS ipqs_fraud_high, SUM(q.spammer = 1) AS ipqs_spammer,
  SUM(q.recent_abuse = 1) AS ipqs_recent_abuse, SUM(q.voip = 1) AS ipqs_voip
FROM (SELECT c.orig_tn, IF(c.risk = 'spam', 'hiya_spam', 'not_spam') AS grp, c.looked_up_at
      FROM dsip_did_reputation_cache c
      WHERE c.lookup_error = '' AND c.looked_up_at > NOW() - INTERVAL {days} DAY) g
LEFT JOIN (SELECT tn, COUNT(*) AS n, SUM(robocall = 1) AS robo FROM dsip_ftc_complaint
           WHERE created_at > NOW() - INTERVAL {ftc_days} DAY GROUP BY tn) f ON f.tn = g.orig_tn
LEFT JOIN dsip_ipqs_cache q ON q.tn = g.orig_tn
GROUP BY g.grp ORDER BY g.grp;
"""


def compare_report(rows):
    """Rates per group from the COMPARE_SQL rows (dicts). IPQS rates are over the
    callers actually looked up in each group."""
    lines = []
    by = {r['grp']: r for r in rows}
    cols = [('ftc_any', 'FTC complaint (any)', 'callers'), ('ftc_min', 'FTC complaints >= min', 'callers'),
            ('ftc_robocall', 'FTC robocall complaint', 'callers'),
            ('ipqs_fraud_high', 'IPQS fraud score >= min', 'ipqs_looked_up'),
            ('ipqs_spammer', 'IPQS spammer', 'ipqs_looked_up'),
            ('ipqs_recent_abuse', 'IPQS recent abuse', 'ipqs_looked_up'), ('ipqs_voip', 'IPQS VoIP line', 'ipqs_looked_up')]
    hs, ns = by.get('hiya_spam', {}), by.get('not_spam', {})
    lines.append(f"{'signal':28} {'Hiya spam':>16} {'not spam':>16}  lift")
    lines.append(f"{'callers':28} {int(hs.get('callers', 0)):>16} {int(ns.get('callers', 0)):>16}")
    for col, label, base in cols:
        def cell(g):
            n, d = int(g.get(col) or 0), int(g.get(base) or 0)
            return (f'{n}/{d} ({100.0 * n / d:.0f}%)' if d else '-'), (n / d if d else None)
        (hc, hr), (nc, nr) = cell(hs), cell(ns)
        lift = f'{hr / nr:.1f}x' if hr is not None and nr else ('inf' if hr and nr == 0 else '-')
        lines.append(f'{label:28} {hc:>16} {nc:>16}  {lift}')
    return '\n'.join(lines)


def cmd_compare(args):
    mysql(SCHEMA)
    out = mysql(COMPARE_SQL.format(days=int(args.days), ftc_days=int(args.ftc_days), ftc_min=int(args.ftc_min),
                                   fraud_min=int(args.fraud_min)))
    names = ['grp', 'callers', 'ftc_any', 'ftc_min', 'ftc_robocall', 'ipqs_looked_up', 'ipqs_fraud_high',
             'ipqs_spammer', 'ipqs_recent_abuse', 'ipqs_voip']
    rows = [dict(zip(names, ln.split('\t'))) for ln in out.splitlines() if ln.strip()]
    rows = [{k: (v if k == 'grp' else (0 if v in ('NULL', '') else int(v))) for k, v in r.items()} for r in rows]
    cover = mysql("SELECT MIN(created_at), MAX(created_at), COUNT(*) FROM dsip_ftc_complaint;").strip()
    print(f'Callers looked up in the last {args.days} days; FTC complaints from the last {args.ftc_days} days '
          f'(copied: {cover}); FTC min {args.ftc_min}, IPQS fraud min {args.fraud_min}.')
    print(compare_report(rows))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='cmd', required=True)
    f = sub.add_parser('ftc-sync')
    f.add_argument('--days', type=int, default=30, help='how far back the first run starts')
    f.add_argument('--max-requests', type=int, default=900)
    f.add_argument('--window-hours', type=int, default=1)
    q = sub.add_parser('ipqs')
    q.add_argument('--days', type=int, default=7)
    q.add_argument('--control', type=int, default=100, help='callers Hiya did not flag, for comparison')
    q.add_argument('--max', type=int, default=400, help='lookups this run (the free tier is small)')
    q.add_argument('--refresh-days', type=int, default=30)
    q.add_argument('--pause', type=float, default=1.0)
    c = sub.add_parser('compare')
    c.add_argument('--days', type=int, default=7)
    c.add_argument('--ftc-days', type=int, default=90)
    c.add_argument('--ftc-min', type=int, default=3)
    c.add_argument('--fraud-min', type=int, default=85)
    args = p.parse_args(argv)
    try:
        return {'ftc-sync': cmd_ftc_sync, 'ipqs': cmd_ipqs, 'compare': cmd_compare}[args.cmd](args)
    except RuntimeError as ex:
        print(f'reputation_sources: {ex}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
