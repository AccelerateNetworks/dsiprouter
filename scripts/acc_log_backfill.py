#!/usr/bin/env python3
"""
Re-insert acc rows that Kamailio logged but failed to write to the database.

Before route[ACC_TS_SYNC], acc's db_extra could write '' into the NOT NULL INT
columns invite_ts/ring_ts; strict mode rejected the INSERT and the row was
lost. The same record still went to syslog (log_extra carries every db_extra
field), immediately followed in the same process by
"acc_db_request(): failed to insert into database". This script pairs the two,
skips records already in the table (safe to re-run), and inserts the rest with
empty timestamps as 0.

Runs as root (the Kamailio log is root-only) at the lowest CPU and I/O
priority, e.g. from cron:
  nice -n 19 ionice -c3 /usr/bin/python3 /opt/dsiprouter/scripts/acc_log_backfill.py
Options: --days N (log files to read, default 2: today and yesterday),
--dry-run (print what would be inserted).
"""
import argparse
import glob
import gzip
import os
import re
import subprocess
import sys

LOG = '/var/log/kamailio.log'

ACC_RE = re.compile(r'kamailio\[(?P<pid>\d+)\]: .*acc_log_request\(\): ACC: transaction answered: (?P<body>.*)$')
FAIL_RE = re.compile(r'kamailio\[(?P<pid>\d+)\]: .*acc_db_request\(\): failed to insert into database')

# log_extra order (kamailio.cfg modparam("acc", "log_extra")), after the core fields
KEYS = ['timestamp', 'method', 'from_tag', 'to_tag', 'call_id', 'code', 'reason',
        'src_user', 'src_domain', 'src_ip', 'dst_ouser', 'dst_user', 'dst_domain', 'calltype',
        'src_gwgroupid', 'dst_gwgroupid', 'media_ip', 'lrn', 'lata', 'lcr_carrier', 'lcr_ocn',
        'invite_ts', 'ring_ts', 'x_ai_call_id']

# added to log_extra 2026-10-18; older log lines end at ring_ts
OPTIONAL_TAIL = ('x_ai_call_id',)

INT_COLS = ('invite_ts', 'ring_ts')
NULLABLE = ('calltype', 'media_ip', 'x_ai_call_id')
LIMITS = {'method': 16, 'from_tag': 128, 'to_tag': 128, 'callid': 255, 'sip_code': 3, 'sip_reason': 255,
          'src_user': 128, 'src_domain': 255, 'src_ip': 64, 'dst_ouser': 128, 'dst_user': 128,
          'dst_domain': 255, 'calltype': 20, 'src_gwgroupid': 10, 'dst_gwgroupid': 10, 'media_ip': 255,
          'lrn': 20, 'lata': 10, 'lcr_carrier': 64, 'lcr_ocn': 10, 'x_ai_call_id': 64}


def parse_body(body):
    """key=value;... in KEYS order. Values may contain ';' (a reason phrase), so
    split on ';<next key>=' rather than on every ';'."""
    out = {}
    rest = body
    for i, key in enumerate(KEYS):
        if not rest.startswith(key + '='):
            return None
        rest = rest[len(key) + 1:]
        if i + 1 < len(KEYS):
            sep = ';' + KEYS[i + 1] + '='
            j = rest.find(sep)
            if j < 0:
                # lines from before a trailing field existed end early
                if all(k in OPTIONAL_TAIL for k in KEYS[i + 1:]):
                    out[key] = rest
                    out.update({k: '' for k in KEYS[i + 1:]})
                    return out
                return None
            out[key], rest = rest[:j], rest[j + 1:]
        else:
            out[key] = rest
    return out


def lost_records(lines):
    """acc log records each directly followed (same pid) by a failed DB insert."""
    last = {}
    for line in lines:
        m = ACC_RE.search(line)
        if m:
            last[m.group('pid')] = m.group('body')
            continue
        m = FAIL_RE.search(line)
        if m and m.group('pid') in last:
            rec = parse_body(last.pop(m.group('pid')))
            if rec:
                yield rec


def log_files(days):
    files = [LOG, LOG + '.1'] + sorted(glob.glob(LOG + '.*.gz'), key=lambda p: int(p.split('.')[-2]))
    return [f for f in files if os.path.exists(f)][:days]


def read_lines(path):
    opener = gzip.open if path.endswith('.gz') else open
    with opener(path, 'rt', errors='replace') as f:
        for line in f:
            yield line.rstrip('\n')


def sql_str(value, limit=None):
    value = value if limit is None else value[:limit]
    value = value.replace('\\', '\\\\').replace("'", "\\'").replace('\0', '').replace('\n', ' ').replace('\r', ' ')
    return "'" + value + "'"


def row_values(rec):
    cols = {
        'method': rec['method'], 'from_tag': rec['from_tag'], 'to_tag': rec['to_tag'], 'callid': rec['call_id'],
        'sip_code': rec['code'], 'sip_reason': rec['reason'],
        'src_user': rec['src_user'], 'src_domain': rec['src_domain'], 'src_ip': rec['src_ip'],
        'dst_ouser': rec['dst_ouser'], 'dst_user': rec['dst_user'], 'dst_domain': rec['dst_domain'],
        'calltype': rec['calltype'], 'src_gwgroupid': rec['src_gwgroupid'], 'dst_gwgroupid': rec['dst_gwgroupid'],
        'media_ip': rec['media_ip'], 'lrn': rec['lrn'], 'lata': rec['lata'], 'lcr_carrier': rec['lcr_carrier'],
        'lcr_ocn': rec['lcr_ocn'], 'x_ai_call_id': rec['x_ai_call_id'],
    }
    vals = {}
    for k, v in cols.items():
        if k in NULLABLE and v in ('', '<null>'):
            vals[k] = 'NULL'
        else:
            vals[k] = sql_str('' if v == '<null>' else v, LIMITS.get(k))
    for k in INT_COLS:
        v = rec[k]
        vals[k] = str(int(v)) if re.fullmatch(r'-?\d{1,10}', v or '') else '0'
    ts = rec['timestamp'] if re.fullmatch(r'\d{9,11}', rec['timestamp'] or '') else None
    if ts is None:
        return None
    vals['time'] = f'FROM_UNIXTIME({ts})'
    return vals


def insert_sql(vals):
    cols = ', '.join(vals)
    key = (f"callid = {vals['callid']} AND method = {vals['method']} AND from_tag = {vals['from_tag']} "
           f"AND to_tag = {vals['to_tag']} AND sip_code = {vals['sip_code']}")
    return (f"INSERT INTO acc ({cols}) SELECT {', '.join(vals.values())} FROM DUAL "
            f"WHERE NOT EXISTS (SELECT 1 FROM acc WHERE {key});")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--days', type=int, default=2)
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args()

    stmts = []
    for path in log_files(args.days):
        for rec in lost_records(read_lines(path)):
            vals = row_values(rec)
            if vals:
                stmts.append(insert_sql(vals))
    if not stmts:
        print('acc_log_backfill: nothing to re-insert')
        return 0
    if args.dry_run:
        print('\n'.join(stmts))
        return 0
    # one statement per record, so report how many rows the batch actually added
    sql = 'SET @n := 0;\n' + '\n'.join(s + '\nSET @n := @n + ROW_COUNT();' for s in stmts) + '\nSELECT @n;\n'
    res = subprocess.run(['mysql', '-N', '-B', 'kamailio'], input=sql, text=True, capture_output=True)
    if res.returncode != 0:
        print('acc_log_backfill: mysql failed: ' + res.stderr.strip()[:300], file=sys.stderr)
        return 1
    added = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else '0'
    print(f'acc_log_backfill: {len(stmts)} lost record(s) found, {added} re-inserted')
    return 0


if __name__ == '__main__':
    sys.exit(main())
