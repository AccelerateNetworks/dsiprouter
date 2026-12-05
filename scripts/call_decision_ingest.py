#!/usr/bin/env python3
"""
Every call refusal as a row: drain Kamailio's decision log lines into
dsip_call_decision, and look a refusal up by Call-ID, block id or number.

Kamailio writes one JSON line per decision and never SQL in the SIP path:
  DIDREP {...}        caller-ID reputation verdict (stir-shaken.cfg), allows too
  TNSPAM {...}        spam-list tier decision (stir-shaken.cfg)
  CALLDECISION {...}  every INVITE refused through route[FINAL_REPLY] (kamailio.cfg)
  MEDIAPOLICY {...}   SDP media address on the dsip_media_ip_policy block list
  OUTBOUNDCID {...}   customer call with a caller ID that cannot exist (kamailio.cfg)
Each becomes one row keyed (callid, kind), so re-reading a log is harmless and
the first ingest wins. Rows from DIDREP/TNSPAM also get the caller's
reputation breakdown (Hiya level/tag/name, YouMail, Blacklist Alliance, DNO,
FTC complaints) copied from dsip_did_reputation_cache, with the time of that
lookup, so the evidence for a block survives the cache being refreshed.
The block id quoted to a blocked caller (603+ Reason header id=) is
md5(Call-ID)[:16] and is stored for every row.

Runs as root (the Kamailio log is root/kamailio only) at the lowest priority:
  */5 * * * * nice -n 19 ionice -c3 /usr/bin/python3 /opt/dsiprouter/scripts/call_decision_ingest.py ingest
  call_decision_ingest.py ingest --days 5     also read the rotated logs (backfill)
  call_decision_ingest.py show <Call-ID | block id | phone number> [--limit N]
Reads /var/log/kamailio.log (and .1, .N.gz with --days). Nothing is deleted.
"""
import argparse
import glob
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime

LOG = os.environ.get('CALL_DECISION_LOG', '/var/log/kamailio.log')
TABLE = 'dsip_call_decision'

LINE_RE = re.compile(r'\b(DIDREP|TNSPAM|CALLDECISION|MEDIAPOLICY|OUTBOUNDCID) (\{.*\})\s*$')
SYSLOG_TS_RE = re.compile(r'^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s')
ISO_TS_RE = re.compile(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})')
BLK_RE = re.compile(r'^[0-9a-f]{16}$')
TN_RE = re.compile(r'^\+?1?(\d{10})$')

COLUMNS = ('callid', 'kind', 'event_time', 'blk_id', 'orig_tn', 'dest_tn', 'reply_code',
           'reply_text', 'verdict', 'action', 'tier', 'dest_kind', 'attest', 'signer_ocn',
           'src_ip', 'detail')

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS `{TABLE}` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `callid` varchar(255) NOT NULL,
  `kind` varchar(16) NOT NULL COMMENT 'didrep | tnspam | reply (route FINAL_REPLY) | media | ocid',
  `event_time` datetime NOT NULL,
  `blk_id` char(16) NOT NULL DEFAULT '' COMMENT 'md5(Call-ID)[:16], the id= of a 603+ Reason header',
  `orig_tn` varchar(32) NOT NULL DEFAULT '',
  `dest_tn` varchar(32) NOT NULL DEFAULT '',
  `reply_code` smallint(5) unsigned NOT NULL DEFAULT 0 COMMENT '0 = no reply of ours (an allow)',
  `reply_text` varchar(255) NOT NULL DEFAULT '',
  `verdict` varchar(16) NOT NULL DEFAULT '' COMMENT 'didrep: spam | dno | clean | ...',
  `action` varchar(16) NOT NULL DEFAULT '' COMMENT 'didrep: log | 603plus; tnspam: 603 | 503 | allow',
  `tier` varchar(16) NOT NULL DEFAULT '' COMMENT 'tnspam: potential | confirmed',
  `dest_kind` varchar(16) NOT NULL DEFAULT '' COMMENT 'didrep: subscriber | canary | ...; ocid: source gwgroupid',
  `attest` varchar(8) NOT NULL DEFAULT '',
  `signer_ocn` varchar(16) NOT NULL DEFAULT '',
  `src_ip` varchar(64) NOT NULL DEFAULT '',
  `rep_hiya_level` varchar(32) DEFAULT NULL,
  `rep_hiya_tag` varchar(64) DEFAULT NULL,
  `rep_hiya_name` varchar(255) DEFAULT NULL,
  `rep_youmail` tinyint(4) DEFAULT NULL,
  `rep_ba` tinyint(4) DEFAULT NULL,
  `rep_dno` tinyint(4) DEFAULT NULL,
  `rep_ftc_complaints` int(11) DEFAULT NULL,
  `rep_looked_up_at` datetime DEFAULT NULL COMMENT 'when the copied reputation was looked up; NULL = not copied',
  `detail` varchar(1024) NOT NULL DEFAULT '' COMMENT 'the log line JSON as written',
  `ingested_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_call_decision` (`callid`,`kind`),
  KEY `idx_event_time` (`event_time`),
  KEY `idx_orig_tn` (`orig_tn`),
  KEY `idx_dest_tn` (`dest_tn`),
  KEY `idx_blk_id` (`blk_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 COLLATE=utf8mb3_general_ci
""".strip()

# the reputation the caller had when we decided (first fill only)
SNAPSHOT_SQL = f"""
UPDATE `{TABLE}` d JOIN dsip_did_reputation_cache c ON c.orig_tn = d.orig_tn
SET d.rep_hiya_level = c.hiya_reputation_level, d.rep_hiya_tag = c.hiya_profile_tag,
    d.rep_hiya_name = c.hiya_display_name, d.rep_youmail = c.youmail_listed,
    d.rep_ba = c.ba_listed, d.rep_dno = c.dno_listed,
    d.rep_ftc_complaints = c.callerapi_complaints, d.rep_looked_up_at = c.looked_up_at
WHERE d.rep_looked_up_at IS NULL AND d.kind IN ('didrep', 'tnspam') AND d.orig_tn <> ''
  AND c.lookup_error = '' AND d.event_time > NOW() - INTERVAL 7 DAY
""".strip()


def blk_id(callid):
    return hashlib.md5(callid.encode('utf-8', 'surrogateescape')).hexdigest()[:16]


def _s(value, limit):
    return ('' if value is None else str(value))[:limit]


def line_time(line, year, epoch=None):
    if epoch:
        try:
            return datetime.fromtimestamp(int(epoch))
        except (TypeError, ValueError, OverflowError, OSError):
            pass
    m = ISO_TS_RE.match(line)
    if m:
        return datetime.strptime(m.group(1), '%Y-%m-%dT%H:%M:%S')
    m = SYSLOG_TS_RE.match(line)
    if m:
        try:
            return datetime.strptime(f'{year} {" ".join(m.group(1).split())}', '%Y %b %d %H:%M:%S')
        except ValueError:
            return None
    return None


def parse_line(line, year):
    """One decision row from a log line, or None."""
    m = LINE_RE.search(line)
    if not m:
        return None
    tag, raw = m.groups()
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    callid = d.get('ci') if tag == 'CALLDECISION' else d.get('callid')
    if not callid or not isinstance(callid, str):
        return None
    when = line_time(line, year, d.get('t') if tag == 'CALLDECISION' else None)
    if when is None:
        return None
    row = dict.fromkeys(COLUMNS, '')
    row.update(callid=callid[:255], event_time=when, blk_id=blk_id(callid),
               reply_code=0, detail=raw[:1024])
    if tag == 'CALLDECISION':
        try:
            code = int(d.get('rs', 0))
        except (TypeError, ValueError):
            code = 0
        row.update(kind='reply', reply_code=code if 0 <= code < 1000 else 0,
                   reply_text=_s(d.get('rt'), 255), src_ip=_s(d.get('si'), 64),
                   orig_tn=_s(d.get('fu'), 32), dest_tn=_s(d.get('ru'), 32))
    elif tag == 'MEDIAPOLICY':
        action = _s(d.get('action'), 16)
        row.update(kind='media', action=action, src_ip=_s(d.get('si'), 64),
                   orig_tn=_s(d.get('fu'), 32), dest_tn=_s(d.get('ru'), 32))
        if action == '488':
            row.update(reply_code=488, reply_text='Not Acceptable Here - media source not permitted')
    elif tag == 'OUTBOUNDCID':
        action = _s(d.get('action'), 16)
        row.update(kind='ocid', orig_tn=_s(d.get('tn'), 32), dest_tn=_s(d.get('ru'), 32),
                   verdict='invalid', action=action, src_ip=_s(d.get('si'), 64),
                   dest_kind=_s(d.get('gw'), 16), reply_text=_s(d.get('reason'), 255))
        if action == '603':
            row.update(reply_code=603)
    elif tag == 'DIDREP':
        action = _s(d.get('action'), 16)
        row.update(kind='didrep', orig_tn=_s(d.get('orig_tn'), 32), verdict=_s(d.get('verdict'), 16),
                   action=action, attest=_s(d.get('attest'), 8), signer_ocn=_s(d.get('signer'), 16),
                   dest_kind=_s(d.get('dest'), 16))
        if action == '603plus':
            row.update(reply_code=603, reply_text='Network Blocked')
    else:
        action = _s(d.get('action'), 16)
        row.update(kind='tnspam', orig_tn=_s(d.get('orig_tn'), 32), tier=_s(d.get('tier'), 16),
                   action=action, attest=_s(d.get('attest'), 8), signer_ocn=_s(d.get('signer'), 16))
        if action in ('603', '503'):
            row.update(reply_code=int(action),
                       reply_text='Network Blocked' if action == '603' else 'Route Advance')
    return row


def log_files(days):
    files = [LOG, LOG + '.1'] + sorted(glob.glob(LOG + '.*.gz'), key=lambda p: int(p.split('.')[-2]))
    return [f for f in files if os.path.exists(f)][:max(days, 1)]


def read_rows(path):
    # syslog lines carry no year: take it from the file's mtime, and step back a
    # year for a line dated after that (December lines read in January)
    mtime = datetime.fromtimestamp(os.path.getmtime(path))
    opener = gzip.open if path.endswith('.gz') else open
    with opener(path, 'rt', errors='replace') as f:
        for line in f:
            if not any(t in line for t in ('DIDREP {', 'TNSPAM {', 'CALLDECISION {', 'MEDIAPOLICY {',
                                           'OUTBOUNDCID {')):
                continue
            row = parse_line(line.rstrip('\n'), mtime.year)
            if row is None:
                continue
            if row['event_time'] > mtime and (row['event_time'] - mtime).days > 1:
                row['event_time'] = row['event_time'].replace(year=row['event_time'].year - 1)
            yield row


def sql_str(value):
    value = str(value)
    value = value.replace('\\', '\\\\').replace("'", "\\'").replace('\0', '').replace('\n', ' ').replace('\r', ' ')
    return "'" + value + "'"


def sql_value(value):
    if isinstance(value, int):
        return str(value)
    if isinstance(value, datetime):
        return sql_str(value.strftime('%Y-%m-%d %H:%M:%S'))
    return sql_str(value)


def mysql(sql, table=False):
    args = ['mysql', '-B', 'kamailio'] + (['-t'] if table else ['-N'])
    res = subprocess.run(args, input=sql, text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError('mysql failed: ' + res.stderr.strip()[:300])
    return res.stdout


def insert_sql(rows):
    cols = ','.join(f'`{c}`' for c in COLUMNS)
    out = []
    for i in range(0, len(rows), 500):
        vals = ',\n'.join('(' + ','.join(sql_value(r[c]) for c in COLUMNS) + ')' for r in rows[i:i + 500])
        out.append(f'INSERT IGNORE INTO `{TABLE}` ({cols}) VALUES\n{vals};')
    return '\n'.join(out)


def cmd_ingest(args):
    rows = {}
    for path in log_files(args.days):
        for row in read_rows(path):
            rows.setdefault((row['callid'], row['kind']), row)
    sql = SCHEMA + ';\n' + (insert_sql(list(rows.values())) + '\n' if rows else '') + SNAPSHOT_SQL + ';\n'
    if args.dry_run:
        print(f'{len(rows)} decision rows parsed')
        return 0
    mysql(sql)
    return 0


def lookup_where(key):
    key = key.strip()
    if BLK_RE.match(key):
        return f'd.blk_id = {sql_str(key)}'
    m = TN_RE.match(re.sub(r'[\s().-]', '', key))
    if m:
        ten = m.group(1)
        forms = {ten, '1' + ten, '+1' + ten}
        lst = ','.join(sql_str(f) for f in sorted(forms))
        return f'(d.orig_tn IN ({lst}) OR d.dest_tn IN ({lst}))'
    return f'd.callid = {sql_str(key)}'


def cmd_show(args):
    sql = (f"SELECT d.event_time, d.kind, d.callid, d.blk_id, d.orig_tn, d.dest_tn, d.reply_code AS code, "
           f"d.reply_text, d.verdict, d.action, d.tier, d.dest_kind, "
           f"COALESCE(NULLIF(d.attest, ''), s.attest, '') AS attest, "
           f"COALESCE(NULLIF(d.signer_ocn, ''), s.ocn_code, '') AS signer, d.src_ip, "
           f"d.rep_hiya_level AS hiya, d.rep_hiya_tag AS hiya_tag, d.rep_youmail AS ym, d.rep_ba AS ba, "
           f"d.rep_dno AS dno, d.rep_ftc_complaints AS ftc, d.rep_looked_up_at AS rep_at "
           f"FROM `{TABLE}` d LEFT JOIN dsip_shaken_log s ON s.callid = d.callid "
           f"WHERE {lookup_where(args.key)} ORDER BY d.event_time DESC, d.kind LIMIT {int(args.limit)};")
    sys.stdout.write(mysql(sql, table=True) or 'no decision recorded\n')
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='cmd', required=True)
    pi = sub.add_parser('ingest', help='read the Kamailio log into dsip_call_decision')
    pi.add_argument('--days', type=int, default=2, help='log files to read (default 2: current and .1)')
    pi.add_argument('--dry-run', action='store_true')
    ps = sub.add_parser('show', help='decisions for a Call-ID, 603+ block id or phone number')
    ps.add_argument('key')
    ps.add_argument('--limit', type=int, default=50)
    args = p.parse_args(argv)
    try:
        return cmd_ingest(args) if args.cmd == 'ingest' else cmd_show(args)
    except RuntimeError as ex:
        print(f'call_decision_ingest: {ex}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
