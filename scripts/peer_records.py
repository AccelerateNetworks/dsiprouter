#!/usr/bin/env python3
"""
Copy the other host's call records into the local `kamailio_peer` schema.

Each host keeps its own call records (`cdrs`, `missed_calls`, STIR/SHAKEN and
fraud logs); their ids overlap, so the peer's rows can't go into `kamailio`.
This copies them, read-only, into `kamailio_peer` on the receiving host, where
reports can read both. Nothing is ever written to the source host.

Two halves, both run as the OS user `dsippeer`, which logs in to MariaDB
through the unix socket (no password anywhere):

  export   on the source host, as the forced command of the receiver's SSH
           key (authorized_keys: command="... peer_records.py export").
           The request comes from SSH_ORIGINAL_COMMAND and is validated
           against TABLES; the reply is JSON lines, never SQL.
  pull     on the receiving host, from cron:
               peer_records.py pull dsippeer@<peer>
           Asks the peer for rows newer than what kamailio_peer holds and
           writes them with parameterized statements. Only columns that exist
           in the local table are written.

DB grants (one user per host, created by resources/peer/setup.sh):
  SELECT ON kamailio.<each table in TABLES>
  SELECT, INSERT, UPDATE, DELETE, CREATE ON kamailio_peer.*
"""

import base64
import datetime
import decimal
import fcntl
import json
import os
import re
import shlex
import subprocess
import sys

SOCKET = os.environ.get('PEER_RECORDS_SOCKET', '/run/mysqld/mysqld.sock')
SRC_DB = 'kamailio'
DST_DB = 'kamailio_peer'
PAGE = 5000            # rows per request
MAX_PAGES = 200        # per table per run; the rest follows on the next run

# table: (id column or None, time column, days to backfill on the first copy)
#   id column set: append-only, copied by increasing id (INSERT IGNORE)
#   id column None: rows are updated in place, copied by the time column,
#                   which must move forward on every update (REPLACE)
TABLES = {
    'cdrs':                         ('cdr_id', 'created', 90),
    'missed_calls':                 ('id', 'time', 90),
    'dsip_decline_log':             (None, 'updated_at', 90),
    'carrier_call_media':           ('id', 'created', 30),
    'dsip_call_recordings':         (None, 'matched_at', 90),
    'dsip_complaint_reports':       ('id', 'created_at', 3650),
    'dsip_media_ip_quality':        (None, 'updated_at', 3650),
    'dsip_stirshaken_verification': (None, 'fetch_at', 30),
    'dsip_stirshaken_fetches':      ('id', 'fetch_at', 7),
    'dsip_shaken_log':              ('id', 'created', 90),
    'ai_screening_result':          ('id', 'created_at', 90),
    'ai_screening_call_details':    (None, 'updated_at', 90),
    'ocn_flagged_calls':            (None, 'flagged_at', 90),
    'ocn_signer_flip_log':          ('id', 'detected_at', 90),
    'ocn_tn_mismatch_log':          ('id', 'detected_at', 90),
    'dsip_tn_spam_event':           ('id', 'event_time', 90),
}

IDENT = re.compile(r'[A-Za-z0-9_]{1,64}')


class Refused(ValueError):
    pass


def q(name):
    """Backtick-quote an identifier that already passed IDENT."""
    if not IDENT.fullmatch(name or ''):
        raise Refused('bad identifier')
    return '`%s`' % name


def connect(database):
    import pymysql
    return pymysql.connect(unix_socket=SOCKET, user=os_user(), database=database,
                           charset='utf8mb4', autocommit=False)


def os_user():
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_name


# ------------------------------------------------------------------ requests

def parse_request(line):
    """Validate an export request. Returns a dict, raises Refused.

    start <table>                          first position for an empty copy
    rows <table> id <after-id> <limit>     append-only tables
    rows <table> ts <since> <offset> <limit>   updated-in-place tables
    """
    try:
        words = shlex.split(line or '')
    except ValueError:
        raise Refused('unparsable request')
    if not words:
        raise Refused('empty request')
    verb, args = words[0], words[1:]
    if verb not in ('start', 'rows') or not args or args[0] not in TABLES:
        raise Refused('unknown request')
    table = args[0]
    idcol = TABLES[table][0]
    if verb == 'start':
        if len(args) != 1:
            raise Refused('bad start request')
        return {'verb': 'start', 'table': table}
    if len(args) < 2 or args[1] != ('id' if idcol else 'ts'):
        raise Refused('wrong mode for table')
    try:
        if idcol:
            if len(args) != 4:
                raise Refused('bad id request')
            after, limit = int(args[2]), int(args[3])
            if after < 0:
                raise Refused('bad id')
            req = {'verb': 'rows', 'table': table, 'after': after, 'limit': limit}
        else:
            if len(args) != 5:
                raise Refused('bad ts request')
            since = datetime.datetime.fromisoformat(args[2])
            offset, limit = int(args[3]), int(args[4])
            if offset < 0 or offset > 10_000_000:
                raise Refused('bad offset')
            req = {'verb': 'rows', 'table': table, 'since': since, 'offset': offset, 'limit': limit}
    except ValueError:
        raise Refused('bad number or time')
    if not 1 <= req['limit'] <= PAGE:
        raise Refused('bad limit')
    return req


def encode(v):
    if v is None or isinstance(v, (int, float, str)):
        return v
    if isinstance(v, (datetime.datetime, datetime.date, datetime.time)):
        return v.isoformat(sep=' ') if isinstance(v, datetime.datetime) else v.isoformat()
    if isinstance(v, datetime.timedelta):
        return str(v)
    if isinstance(v, decimal.Decimal):
        return str(v)
    if isinstance(v, (bytes, bytearray)):
        return {'b64': base64.b64encode(bytes(v)).decode()}
    return str(v)


def decode(v):
    if isinstance(v, dict):
        if set(v) != {'b64'}:
            raise ValueError('unexpected object in row')
        return base64.b64decode(v['b64'], validate=True)
    if isinstance(v, (list, bool)):
        raise ValueError('unexpected value in row')
    return v


def export(line, out=sys.stdout):
    req = parse_request(line)
    table = req['table']
    idcol, tcol, days = TABLES[table]
    db = connect(SRC_DB)
    try:
        cur = db.cursor()
        cur.execute('SET SESSION TRANSACTION READ ONLY')
        if req['verb'] == 'start':
            if idcol:
                cur.execute('SELECT MIN(%s) FROM %s WHERE %s >= NOW() - INTERVAL %%s DAY'
                            % (q(idcol), q(table), q(tcol)), (days,))
                first = cur.fetchone()[0]
                if first is None:
                    cur.execute('SELECT COALESCE(MAX(%s), 0) FROM %s' % (q(idcol), q(table)))
                    after = cur.fetchone()[0]
                else:
                    after = first - 1
                out.write(json.dumps({'after': int(after)}) + '\n')
            else:
                cur.execute('SELECT NOW() - INTERVAL %s DAY', (days,))
                out.write(json.dumps({'since': encode(cur.fetchone()[0])}) + '\n')
            return
        if idcol:
            cur.execute('SELECT * FROM %s WHERE %s > %%s ORDER BY %s LIMIT %%s'
                        % (q(table), q(idcol), q(idcol)), (req['after'], req['limit']))
        else:
            cur.execute('SELECT * FROM %s WHERE %s >= %%s ORDER BY %s, %s LIMIT %%s OFFSET %%s'
                        % (q(table), q(tcol), q(tcol), pk_order(cur, table)),
                        (req['since'], req['limit'], req['offset']))
        out.write(json.dumps({'cols': [d[0] for d in cur.description]}) + '\n')
        for row in cur:
            out.write(json.dumps([encode(v) for v in row]) + '\n')
    finally:
        db.rollback()
        db.close()


def pk_order(cur, table):
    """Primary key columns, for a stable order within one timestamp."""
    cur.execute("SELECT column_name FROM information_schema.key_column_usage "
                "WHERE table_schema = DATABASE() AND table_name = %s AND constraint_name = 'PRIMARY' "
                "ORDER BY ordinal_position", (table,))
    cols = [r[0] for r in cur.fetchall()]
    if not cols:
        # no primary key: order by every column so OFFSET paging stays stable
        cur.execute("SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = DATABASE() AND table_name = %s ORDER BY ordinal_position", (table,))
        cols = [r[0] for r in cur.fetchall()]
    return ', '.join(q(c) for c in cols)


# ---------------------------------------------------------------------- pull

def ask(target, request, key=None):
    """Run one export request on the peer; returns its JSON lines."""
    cmd = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
           '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=15']
    if key:
        cmd += ['-i', key, '-o', 'IdentitiesOnly=yes']
    cmd += [target, request]
    p = subprocess.run(cmd, capture_output=True, timeout=600)
    if p.returncode != 0:
        raise RuntimeError('peer refused or failed (%d): %s'
                           % (p.returncode, p.stderr.decode(errors='replace').strip()[-300:]))
    return [json.loads(l) for l in p.stdout.decode().splitlines() if l.strip()]


def build_write(table, cols, local_cols, replace):
    """Statement and column indexes for the columns both sides have."""
    keep = [i for i, c in enumerate(cols) if c in local_cols]
    if not keep:
        raise RuntimeError('%s: no common columns' % table)
    names = ', '.join(q(cols[i]) for i in keep)
    marks = ', '.join(['%s'] * len(keep))
    verb = 'REPLACE' if replace else 'INSERT IGNORE'
    return '%s INTO %s (%s) VALUES (%s)' % (verb, q(table), names, marks), keep


def next_ts_position(rows, tcol_index, since, offset):
    """Where the next ts page starts: the last timestamp seen, skipping the
    rows already read at that timestamp."""
    last = rows[-1][tcol_index]
    same = 0
    for r in reversed(rows):
        if r[tcol_index] != last:
            break
        same += 1
    if str(last) == str(since):
        return since, offset + same
    return last, same


def pull_table(target, key, db, table, log):
    idcol, tcol, _ = TABLES[table]
    cur = db.cursor()
    cur.execute('CREATE TABLE IF NOT EXISTS %s.%s LIKE %s.%s' % (q(DST_DB), q(table), q(SRC_DB), q(table)))
    cur.execute('SELECT column_name FROM information_schema.columns WHERE table_schema = %s AND table_name = %s',
                (DST_DB, table))
    local_cols = {r[0] for r in cur.fetchall()}
    if idcol:
        cur.execute('SELECT MAX(%s) FROM %s' % (q(idcol), q(table)))
        after = cur.fetchone()[0]
        if after is None:
            after = ask(target, 'start %s' % table, key)[0]['after']
        pos = {'after': int(after)}
    else:
        cur.execute('SELECT MAX(%s) FROM %s' % (q(tcol), q(table)))
        since = cur.fetchone()[0]
        if since is None:
            since = ask(target, 'start %s' % table, key)[0]['since']
        pos = {'since': encode(since) if not isinstance(since, str) else since, 'offset': 0}
    db.commit()

    total = 0
    for _ in range(MAX_PAGES):
        if idcol:
            req = 'rows %s id %d %d' % (table, pos['after'], PAGE)
        else:
            req = 'rows %s ts %s %d %d' % (table, shlex.quote(pos['since']), pos['offset'], PAGE)
        lines = ask(target, req, key)
        if not lines or 'cols' not in lines[0]:
            raise RuntimeError('%s: bad reply' % table)
        cols, rows = lines[0]['cols'], [[decode(v) for v in r] for r in lines[1:]]
        if not all(isinstance(c, str) for c in cols) or any(len(r) != len(cols) for r in rows):
            raise RuntimeError('%s: malformed rows' % table)
        if rows:
            sql, keep = build_write(table, cols, local_cols, replace=idcol is None)
            cur.executemany(sql, [[r[i] for i in keep] for r in rows])
            db.commit()
            total += len(rows)
            if idcol:
                pos['after'] = int(rows[-1][cols.index(idcol)])
            else:
                pos['since'], pos['offset'] = next_ts_position(rows, cols.index(tcol), pos['since'], pos['offset'])
        if len(rows) < PAGE:
            break
    log('%s: %d row(s)' % (table, total))
    return total


def pull(target, key=None, tables=None, log=print):
    lockf = open(os.path.join(os.path.expanduser('~'), '.peer_records.lock'), 'w')
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log('another pull is running')
        return 0
    db = connect(DST_DB)
    failed = 0
    try:
        for table in tables or TABLES:
            try:
                pull_table(target, key, db, table, log)
            except Exception as ex:
                db.rollback()
                failed += 1
                log('%s: failed: %s' % (table, ex))
    finally:
        db.close()
    return 1 if failed else 0


def main(argv):
    if len(argv) >= 1 and argv[0] == 'export':
        try:
            export(os.environ.get('SSH_ORIGINAL_COMMAND', ''))
        except Refused as ex:
            sys.stderr.write('refused: %s\n' % ex)
            return 2
        return 0
    if len(argv) >= 2 and argv[0] == 'pull':
        key = os.environ.get('PEER_RECORDS_KEY')
        tables = [t for t in argv[2:]] or None
        if tables and any(t not in TABLES for t in tables):
            sys.stderr.write('unknown table\n')
            return 2
        stamp = lambda m: print('%s %s' % (datetime.datetime.now().strftime('%F %T'), m), flush=True)
        return pull(argv[1], key, tables, stamp)
    sys.stderr.write(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
