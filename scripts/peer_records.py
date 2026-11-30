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
  SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX ON kamailio_peer.*
  (ALTER and INDEX only to add a missing time-column index to a copy)
"""

import base64
import datetime
import decimal
import fcntl
import json
import os
import re
import shlex
import selectors
import signal
import subprocess
import sys
import time

SOCKET = os.environ.get('PEER_RECORDS_SOCKET', '/run/mysqld/mysqld.sock')
SRC_DB = 'kamailio'
DST_DB = 'kamailio_peer'
PAGE = 5000            # rows per request
MAX_PAGES = 200        # per table per run; the rest follows on the next run
MAX_REPLY = 64 << 20   # bytes per reply; a larger one is refused
STATEMENT_TIME = 30    # seconds per query on the source (max_statement_time)
# Rows can commit out of id and time order (an insert gets its id or time
# before it commits). Each run re-reads this much behind its last position,
# and the writes are idempotent, so a late commit is still copied.
OVERLAP_IDS = 2000
OVERLAP_TIME = datetime.timedelta(minutes=10)
# Peer timestamps later than this host's clock plus MAX_SKEW are refused:
# a forged future time would park the copy past real rows. Both hosts keep
# the same time zone; DATETIME columns hold local wall time and TIMESTAMP
# columns travel as UTC (the session time zone), so the bound and the backfill
# cutoff use the clock that matches the column's type (see clock()).
MAX_SKEW = datetime.timedelta(minutes=5)
REPLY_DEADLINE = 600   # seconds for one export request, end to end
MAX_ERR = 1 << 20      # bytes of ssh stderr tolerated before the child is killed
ERR_KEEP = 4096        # last bytes of stderr kept for the error message
TS_INDEX = 'dsip_peer_ts'   # index on the time column of an updated-in-place table

# table: (id column or None, time column, days to backfill on the first copy)
#   id column set: append-only, copied by increasing id (INSERT IGNORE)
#   id column None: rows are updated in place, copied by the time column,
#                   which must move forward on every update (REPLACE)
#                   (apply.sh indexes that column; no index, no cheap paging)
# Known limits, accepted:
#   - id mode: a row replaced at the source under a higher id with the same
#     unique callid keeps its stale copy here: the receiver's unique key makes
#     the new row a duplicate, and the upsert leaves the existing row as is.
#   - DATETIME ts tables hold local wall time; when the clocks go back an hour
#     in autumn, about 45 minutes of rows (the hour minus OVERLAP_TIME of 10
#     minutes) can be skipped once a year. TIMESTAMP columns are not affected.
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


def connect(database, source=False):
    import pymysql
    import pymysql.cursors
    # UTC on both sides, so TIMESTAMP columns travel as the same instant
    init = "SET time_zone = '+00:00'"
    if source:
        init += ', max_statement_time = %d' % STATEMENT_TIME
    return pymysql.connect(unix_socket=SOCKET, user=os_user(), database=database,
                           charset='utf8mb4', autocommit=False, init_command=init,
                           cursorclass=pymysql.cursors.SSCursor if source else pymysql.cursors.Cursor)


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
            if since.tzinfo is not None:
                raise Refused('time zones are not accepted')
            offset, limit = int(args[3]), int(args[4])
            if offset < 0 or offset > 100_000:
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
    if isinstance(v, float) and (v != v or v in (float('inf'), float('-inf'))):
        raise ValueError('non-finite number in row')
    return v


def export(line, out=sys.stdout):
    req = parse_request(line)
    table = req['table']
    idcol, tcol, days = TABLES[table]
    db = connect(SRC_DB, source=True)
    try:
        cur = db.cursor()
        cur.execute('SET SESSION TRANSACTION READ ONLY')
        if req['verb'] == 'start':
            # TIMESTAMP columns compare in UTC (the session time zone),
            # DATETIME columns hold local wall time
            dtype = col_type(cur, SRC_DB, table, tcol)
            cutoff = clock(dtype) - datetime.timedelta(days=days)
            if idcol:
                out.write(json.dumps({'after': first_after(cur, table, idcol, tcol, cutoff)}) + '\n')
            else:
                out.write(json.dumps({'since': encode(cutoff)}) + '\n')
            return
        if idcol:
            cur.execute('SELECT * FROM %s WHERE %s > %%s ORDER BY %s LIMIT %%s'
                        % (q(table), q(idcol), q(idcol)), (req['after'], req['limit']))
        else:
            order = pk_order(cur, table)
            cur.execute('SELECT * FROM %s WHERE %s >= %%s ORDER BY %s, %s LIMIT %%s OFFSET %%s'
                        % (q(table), q(tcol), q(tcol), order),
                        (req['since'], req['limit'], req['offset']))
        out.write(json.dumps({'cols': [d[0] for d in cur.description], 'tz': local_tz()}) + '\n')
        for row in cur:
            out.write(json.dumps([encode(v) for v in row]) + '\n')
    finally:
        # no rollback: on a streaming cursor with unread rows it raises and
        # would mask the real error; closing ends the read-only transaction
        try:
            db.close()
        except Exception:
            pass


def one(cur, sql, args=()):
    cur.execute(sql, args)
    rows = cur.fetchall()
    return rows[0][0] if rows else None


def first_after(cur, table, idcol, tcol, cutoff):
    """The id to copy after, for rows newer than cutoff. A binary search on
    the primary key (ids grow with time), so it reads a few dozen rows, not
    the whole table: the time column has no index on every table."""
    lo = one(cur, 'SELECT MIN(%s) FROM %s' % (q(idcol), q(table)))
    hi = one(cur, 'SELECT MAX(%s) FROM %s' % (q(idcol), q(table)))
    if lo is None or hi is None:
        return 0
    first_row = 'SELECT %s, %s FROM %s WHERE %s >= %%s ORDER BY %s LIMIT 1' % (
        q(idcol), q(tcol), q(table), q(idcol), q(idcol))

    def newer(i):
        cur.execute(first_row, (i,))
        r = cur.fetchall()
        if not r:
            # rows deleted since MAX(): no row at or after i
            return None, False
        return r[0][0], (r[0][1] is not None and r[0][1] >= cutoff)
    # smallest id whose row is newer than cutoff; a row at or after mid
    # normally exists (mid <= MAX(id)), unless it was deleted meanwhile
    top, found = hi, None
    while lo <= hi:
        mid = (lo + hi) // 2
        rid, ok = newer(mid)
        if rid is None:
            hi = mid - 1
        elif ok:
            found, hi = rid, mid - 1
        else:
            lo = rid + 1
    return max(0, int(found - 1) if found is not None else int(top))


def col_type(cur, schema, table, column):
    """The column's data_type ('timestamp', 'datetime', ...), lower case."""
    t = one(cur, 'SELECT data_type FROM information_schema.columns WHERE table_schema = %s '
                 'AND table_name = %s AND column_name = %s', (schema, table, column))
    return str(t).lower() if t else None


def clock(dtype):
    """Now in the form the column holds: UTC for TIMESTAMP (the session time
    zone is UTC), local wall time for DATETIME."""
    if dtype == 'timestamp':
        return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    return datetime.datetime.now()


def local_tz():
    """This host's UTC offset now, e.g. '-0800'."""
    import time
    return time.strftime('%z')


def pk_order(cur, table):
    """Primary key columns, for a stable order within one timestamp."""
    cur.execute("SELECT column_name FROM information_schema.key_column_usage "
                "WHERE table_schema = DATABASE() AND table_name = %s AND constraint_name = 'PRIMARY' "
                "ORDER BY ordinal_position", (table,))
    cols = [r[0] for r in cur.fetchall()]
    if not cols:
        # without one, paging inside a timestamp is not stable and the
        # receiver can't replace updated rows
        raise Refused('table has no primary key')
    return ', '.join(q(c) for c in cols)


# ---------------------------------------------------------------------- pull

TARGET = re.compile(r'dsippeer@[A-Za-z0-9][A-Za-z0-9.-]{0,252}')


def ask(target, request, key=None):
    """Run one export request on the peer; returns its JSON lines."""
    if not TARGET.fullmatch(target or ''):
        raise RuntimeError('target must be dsippeer@<host>')
    cmd = [os.environ.get('PEER_RECORDS_SSH', 'ssh'), '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
           '-o', 'ControlMaster=no', '-o', 'ControlPath=none',
           '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=15']
    if key:
        cmd += ['-i', key, '-o', 'IdentitiesOnly=yes']
    cmd += ['--', target, request]
    # One thread, one deadline: both pipes are read with select, stdout is
    # capped, stderr keeps only its tail. The child runs in its own process
    # group, so a kill also reaches anything it started.
    deadline = time.monotonic() + REPLY_DEADLINE
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                         start_new_session=True)
    sel = selectors.DefaultSelector()
    out, err, err_total = bytearray(), b'', 0
    problem, rc = None, None
    try:
        sel.register(p.stdout, selectors.EVENT_READ, 'out')
        sel.register(p.stderr, selectors.EVENT_READ, 'err')
        while sel.get_map() and problem is None:
            wait = deadline - time.monotonic()
            if wait <= 0:
                problem = 'peer did not answer in %d s' % REPLY_DEADLINE
                break
            for k, _ in sel.select(wait):
                chunk = os.read(k.fd, 65536)
                if not chunk:
                    sel.unregister(k.fileobj)
                elif k.data == 'out':
                    out += chunk
                    if len(out) > MAX_REPLY:
                        problem = 'peer reply too large'
                else:
                    err_total += len(chunk)
                    err = (err + chunk)[-ERR_KEEP:]
                    if err_total > MAX_ERR:
                        problem = 'peer sent too much on stderr'
        if problem is None:
            try:
                rc = p.wait(timeout=max(1.0, min(30.0, deadline - time.monotonic())))
            except subprocess.TimeoutExpired:
                problem = 'peer did not exit'
    finally:
        if rc is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        sel.close()
        for f in (p.stdout, p.stderr):
            try:
                f.close()
            except Exception:
                pass
        if rc is None:
            p.wait()
    if problem:
        raise RuntimeError(problem)
    if rc != 0:
        raise RuntimeError('peer refused or failed (%d): %s' % (rc, err.decode(errors='replace').strip()[-300:]))
    lines = [json.loads(l, parse_constant=_no_constant) for l in bytes(out).decode().splitlines() if l.strip()]
    if len(lines) > PAGE + 1:
        raise RuntimeError('peer sent more rows than asked')
    return lines


def _no_constant(name):
    raise ValueError('non-finite number in reply')


def build_write(table, cols, local_cols, idcol=None):
    """Statement and column indexes for the columns both sides have.
    Append-only tables skip rows already copied (the overlap re-read);
    updated-in-place tables replace them. Both stay strict otherwise, so a
    value that doesn't fit fails loudly instead of being truncated."""
    keep = [i for i, c in enumerate(cols) if c in local_cols]
    if not keep:
        raise RuntimeError('%s: no common columns' % table)
    names = ', '.join(q(cols[i]) for i in keep)
    marks = ', '.join(['%s'] * len(keep))
    if idcol:
        return ('INSERT INTO %s (%s) VALUES (%s) ON DUPLICATE KEY UPDATE %s = %s'
                % (q(table), names, marks, q(idcol), q(idcol)), keep)
    return 'REPLACE INTO %s (%s) VALUES (%s)' % (q(table), names, marks), keep


def next_ts_position(rows, tcol_index, since, offset):
    """Where the next ts page starts. Normally the last timestamp seen with
    offset 0: its rows are read again (REPLACE is idempotent), so a row
    updated away from that second between pages can't shift an offset and
    skip a neighbour. Only a page that lies entirely inside one timestamp
    keeps an offset, because without it the next page would be the same
    one. A page that spans several timestamps always ends later than it
    started, so the position moves forward and can't loop."""
    first, last = as_time(rows[0][tcol_index]), as_time(rows[-1][tcol_index])
    if first != last:
        return encode(last), 0
    if last == as_time(since):
        return since, offset + len(rows)
    return encode(last), len(rows)


def as_time(v):
    """A naive timestamp, from a datetime or an ISO string. Time zones are
    refused: every column is naive local or UTC wall time."""
    if not isinstance(v, datetime.datetime):
        try:
            v = datetime.datetime.fromisoformat(str(v))
        except ValueError:
            raise RuntimeError('bad timestamp from peer')
    if v.tzinfo is not None:
        raise RuntimeError('bad timestamp from peer (time zone)')
    return v


def check_start(reply, idcol):
    """The peer's answer to 'start <table>': the first position to copy from."""
    if not isinstance(reply, dict):
        raise RuntimeError('bad start reply')
    if idcol:
        after = reply.get('after')
        if not isinstance(after, int) or isinstance(after, bool) or after < 0:
            raise RuntimeError('bad start reply (after)')
        return after
    since = reply.get('since')
    if not isinstance(since, str):
        raise RuntimeError('bad start reply (since)')
    return as_time(since)


def has_key(cur, table, column=None):
    """A unique index on the local copy (on `column` alone, if given)."""
    if column is None:
        cur.execute("SELECT 1 FROM information_schema.statistics WHERE table_schema = %s AND table_name = %s "
                    "AND non_unique = 0 LIMIT 1", (DST_DB, table))
    else:
        cur.execute("SELECT 1 FROM information_schema.statistics s WHERE s.table_schema = %s "
                    "AND s.table_name = %s AND s.non_unique = 0 AND s.column_name = %s AND NOT EXISTS ("
                    "SELECT 1 FROM information_schema.statistics o WHERE o.table_schema = s.table_schema "
                    "AND o.table_name = s.table_name AND o.index_name = s.index_name AND o.seq_in_index > 1) "
                    "LIMIT 1", (DST_DB, table, column))
    return cur.fetchone() is not None


def has_time_index(cur, table, column):
    cur.execute("SELECT 1 FROM information_schema.statistics WHERE table_schema = %s AND table_name = %s "
                "AND column_name = %s AND seq_in_index = 1 LIMIT 1", (DST_DB, table, column))
    return cur.fetchone() is not None


def pull_table(target, key, db, table, log, now=None):
    idcol, tcol, _ = TABLES[table]
    cur = db.cursor()
    # DDL (and its metadata lock) only when the copy is missing
    cur.execute('SELECT 1 FROM information_schema.tables WHERE table_schema = %s AND table_name = %s',
                (DST_DB, table))
    if cur.fetchone() is None:
        cur.execute('CREATE TABLE IF NOT EXISTS %s.%s LIKE %s.%s' % (q(DST_DB), q(table), q(SRC_DB), q(table)))
    cur.execute('SELECT column_name, data_type FROM information_schema.columns '
                'WHERE table_schema = %s AND table_name = %s', (DST_DB, table))
    local_types = {r[0]: str(r[1]).lower() for r in cur.fetchall()}
    local_cols = set(local_types)
    if not has_key(cur, table, idcol):
        raise RuntimeError('%s: local copy has no unique key%s, re-read rows would duplicate'
                           % (table, ' on ' + idcol if idcol else ''))
    if not idcol and not has_time_index(cur, table, tcol):
        # a copy made before the source had the index; without it every run
        # scans and sorts the table. Not fatal: paging still works.
        try:
            cur.execute('SET SESSION lock_wait_timeout = 10')
            cur.execute('ALTER TABLE %s ADD INDEX IF NOT EXISTS %s (%s), ALGORITHM=INPLACE, LOCK=NONE'
                        % (q(table), q(TS_INDEX), q(tcol)))
        except Exception as ex:
            log('%s: could not add the %s index: %s' % (table, tcol, ex))
    if idcol:
        cur.execute('SELECT MAX(%s) FROM %s' % (q(idcol), q(table)))
        after = cur.fetchone()[0]
        if after is None:
            after = check_start((ask(target, 'start %s' % table, key) or [None])[0], idcol)
        else:
            after = max(0, int(after) - OVERLAP_IDS)
        pos = {'after': after}
    else:
        cur.execute('SELECT MAX(%s) FROM %s' % (q(tcol), q(table)))
        since = cur.fetchone()[0]
        if since is None:
            since = check_start((ask(target, 'start %s' % table, key) or [None])[0], idcol)
        else:
            since = as_time(since) - OVERLAP_TIME
        pos = {'since': encode(since), 'offset': 0}
    db.commit()

    total = 0
    for _ in range(MAX_PAGES):
        if idcol:
            req = 'rows %s id %d %d' % (table, pos['after'], PAGE)
        else:
            req = 'rows %s ts %s %d %d' % (table, shlex.quote(pos['since']), pos['offset'], PAGE)
        lines = ask(target, req, key)
        if not lines or not isinstance(lines[0], dict) or not isinstance(lines[0].get('cols'), list):
            raise RuntimeError('%s: bad reply' % table)
        cols = lines[0]['cols']
        if lines[0].get('tz') != local_tz():
            # DATETIME columns hold each host's wall time: a different zone
            # would shift the overlap and trip the future-time check
            raise RuntimeError('%s: peer time zone %r differs from ours %r'
                               % (table, lines[0].get('tz'), local_tz()))
        if not all(isinstance(r, list) for r in lines[1:]):
            raise RuntimeError('%s: malformed rows' % table)
        rows = [[decode(v) for v in r] for r in lines[1:]]
        if not all(isinstance(c, str) for c in cols) or any(len(r) != len(cols) for r in rows) \
                or len(rows) > PAGE or (idcol or tcol) not in cols:
            raise RuntimeError('%s: malformed rows' % table)
        if rows:
            # the peer must move forward and stay in the present: a forged
            # id or future time would park the copy past real rows
            if idcol:
                ids = [r[cols.index(idcol)] for r in rows]
                if not all(isinstance(i, int) for i in ids) or ids[0] <= pos['after'] \
                        or any(b <= a for a, b in zip(ids, ids[1:])):
                    raise RuntimeError('%s: ids out of order from peer' % table)
            else:
                # taken after the reply: a slow request must not make the
                # peer's newest rows look like the future
                limit = (now or clock(local_types.get(tcol))) + MAX_SKEW
                ts = [as_time(r[cols.index(tcol)]) for r in rows]
                if ts[0] < as_time(pos['since']) or any(b < a for a, b in zip(ts, ts[1:])) or ts[-1] > limit:
                    raise RuntimeError('%s: timestamps out of order or in the future from peer' % table)
            sql, keep = build_write(table, cols, local_cols, idcol)
            cur.executemany(sql, [[r[i] for i in keep] for r in rows])
            db.commit()
            total += len(rows)
            if idcol:
                pos['after'] = rows[-1][cols.index(idcol)]
            else:
                pos['since'], pos['offset'] = next_ts_position(rows, cols.index(tcol), pos['since'], pos['offset'])
        if len(rows) < PAGE:
            break
    log('%s: %d row(s)' % (table, total))
    return total


def recover(db, log):
    """After a failed table: roll back, or when the connection is gone
    reconnect, so the next table doesn't fail with it. None if that fails."""
    try:
        db.rollback()
        return db
    except Exception:
        pass
    try:
        db.ping(reconnect=True)
        db.rollback()
        return db
    except Exception:
        pass
    try:
        db.close()
    except Exception:
        pass
    try:
        return connect(DST_DB)
    except Exception as ex:
        log('reconnect failed: %s' % ex)
        return None


def pull(target, key=None, tables=None, log=print):
    lockf = open(os.path.join(os.path.expanduser('~'), '.peer_records.lock'), 'w')
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lockf.close()
        log('another pull is running')
        return 0
    db = None
    failed = 0
    try:
        db = connect(DST_DB)
        for table in tables or TABLES:
            try:
                pull_table(target, key, db, table, log)
            except Exception as ex:
                failed += 1
                log('%s: failed: %s' % (table, ex))
                db = recover(db, log)
                if db is None:
                    failed += 1
                    log('no database connection; remaining tables skipped')
                    break
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
                pass
        lockf.close()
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
