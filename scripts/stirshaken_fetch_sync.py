#!/opt/dsiprouter/venv/bin/python
"""
Copy lcr's STIR/SHAKEN cert fetches for THIS host's signed calls into the
local kamailio.dsip_stirshaken_fetches, so stirshaken_route_monitor.py here
sees them.

Why: every host signs with x5u https://147l.us/<token>, and 147l.us resolves
to lcr only, so lcr's nginx sees every fetch, including fetches of tokens this
host signed. This host's own nginx sees none, its fetch table stays empty and
its monitor marks every call 'excluded' (lookup rate collapsed).

How:
  * Asks lcr over SSH for fetch rows with id > the last one copied, through
    peer_records.py export (forced command, narrowed on lcr by
    scripts/stirshaken_fetch_export.sh to this one table). Read-only on lcr.
  * Keeps only rows whose token is in the local dsip_stirshaken_verification
    (signed here). A row whose token is not there yet is held in the state
    file for PENDING_S, because the local ingest may not have read the
    signing line yet; after that it is dropped (lcr's own token, or junk).
  * Converts fetch_at from lcr's wall time (the export sends its UTC offset)
    to this host's wall time: signed_at here is local wall time.
  * Inserts with lcr's id as id (INSERT IGNORE), so a run that committed but
    failed before saving its state does not duplicate rows next time.
    Caveat: if this host's own ingest ever records a fetch, its
    auto-increment id may later collide with an lcr id and that lcr row is
    skipped.
  * Recomputes the verification row's fetch columns for the touched tokens,
    with the same UPDATE ... JOIN the ingest uses (the ingest only does it
    for tokens in its own logs).
  * Freshness marker (FRESH_FILE): once caught up, its mtime is set to
    min(newest copied lcr fetch time, local ingest state mtime). The monitor's
    evaluate cron runs with STIRSHAKEN_INGEST_STATE=FRESH_FILE, so it never
    judges a call before lcr's fetches for it can have arrived here.

First run needs a starting lcr id:  stirshaken_fetch_sync.py --init-after N
Cron (root), every minute, before evaluate:
  stirshaken_fetch_sync.py; STIRSHAKEN_INGEST_STATE=<FRESH_FILE> stirshaken_route_monitor.py evaluate
"""
import datetime
import fcntl
import json
import os
import re
import stat
import sys
import tempfile
import time

sys.path.insert(0, "/opt/dsiprouter/scripts")
import peer_records  # noqa: E402  (ask(), decode())

import pymysql  # noqa: E402

TARGET = os.environ.get("STIRSHAKEN_FETCH_SYNC_TARGET", "dsippeer@lcr.callpipe.com")
KEY = "/root/.ssh/stirshaken_fetch_sync_ed25519"
STATE_DIR = "/var/lib/dsiprouter-ingest"
STATE_FILE = os.path.join(STATE_DIR, "stirshaken_fetch_sync_state.json")
FRESH_FILE = os.path.join(STATE_DIR, "stirshaken_fetch_sync_fresh")
INGEST_STATE = os.path.join(STATE_DIR, "stirshaken_ingest_state.json")
LOCK_NAME = ".stirshaken_fetch_sync.lock"
SOCKET = "/run/mysqld/mysqld.sock"
TABLE = "dsip_stirshaken_fetches"
PAGE = 5000
MAX_PAGES = 30          # per run; a backlog continues next minute
PENDING_S = 600
REPLY_DEADLINE = 50     # seconds per SSH request
CHUNK = 500
RETRIES = 3
TOKEN_RE = re.compile(r"[a-f0-9]{10}")
TZ_RE = re.compile(r"([+-])(\d\d)(\d\d)")


def log(msg):
    print(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} {msg}", flush=True)


def check_dir():
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    st = os.lstat(STATE_DIR)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise SystemExit(f"{STATE_DIR} must be a root-owned dir not writable by others")


def load_state():
    try:
        fd = os.open(STATE_FILE, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise SystemExit(f"{STATE_FILE} is not a root-owned regular file")
        s = json.load(f)
    if not isinstance(s.get("after"), int) or not isinstance(s.get("pending"), list):
        raise SystemExit(f"{STATE_FILE}: bad contents")
    return s


def save_state(s):
    with tempfile.NamedTemporaryFile("w", dir=STATE_DIR, prefix=".fetch_sync.", delete=False) as f:
        json.dump(s, f)
        f.flush()
        os.fsync(f.fileno())
        tmp = f.name
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE_FILE)


def touch_fresh(epoch):
    fd = os.open(FRESH_FILE, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.utime(fd, (epoch, epoch))
    finally:
        os.close(fd)


def peer_tz(header):
    m = TZ_RE.fullmatch(str(header.get("tz", "")))
    if not m:
        raise RuntimeError("export header has no usable tz")
    mins = int(m.group(2)) * 60 + int(m.group(3))
    return datetime.timezone(datetime.timedelta(minutes=-mins if m.group(1) == "-" else mins))


def fetch_new(after):
    """Rows after `after` from lcr -> (rows, new_after, caught_up). Each row is
    [id, token, fetch_at local iso, epoch, ip, ua]."""
    out, caught_up = [], False
    for _ in range(MAX_PAGES):
        lines = peer_records.ask(TARGET, f"rows {TABLE} id {after} {PAGE}", key=KEY)
        if not lines or not isinstance(lines[0], dict):
            raise RuntimeError("bad reply header")
        cols = lines[0].get("cols") or []
        need = ("id", "token", "fetch_at", "fetch_ip", "fetch_ua")
        if any(c not in cols for c in need):
            raise RuntimeError(f"reply lacks columns {need}")
        ix = {c: cols.index(c) for c in need}
        tz = peer_tz(lines[0])
        rows = lines[1:]
        for raw in rows:
            if not isinstance(raw, list) or len(raw) != len(cols):
                raise RuntimeError("bad row shape")
            r = [peer_records.decode(v) for v in raw]
            rid = r[ix["id"]]
            if not isinstance(rid, int) or isinstance(rid, bool) or rid <= after:
                raise RuntimeError("ids not increasing")
            after = rid
            token, ip, ua = r[ix["token"]], r[ix["fetch_ip"]], r[ix["fetch_ua"]]
            if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
                continue
            if not isinstance(ip, str) or not ip or len(ip) > 64:
                continue
            if isinstance(ua, bytes):
                ua = ua.decode("utf-8", "replace")
            if ua is not None and not isinstance(ua, str):
                continue
            at = datetime.datetime.fromisoformat(str(r[ix["fetch_at"]]))
            if at.tzinfo is not None:
                raise RuntimeError("fetch_at carries a time zone")
            aware = at.replace(tzinfo=tz)
            local = aware.astimezone().replace(tzinfo=None)
            out.append([rid, token, local.isoformat(sep=" ", timespec="milliseconds"),
                        aware.timestamp(), ip, ua[:512] if ua else ua])
        if len(rows) < PAGE:
            caught_up = True
            break
    return out, after, caught_up


def with_retry(db, fn):
    for attempt in range(RETRIES):
        try:
            with db.cursor() as cur:
                fn(cur)
            db.commit()
            return
        except pymysql.err.OperationalError as ex:
            db.rollback()
            if attempt == RETRIES - 1 or ex.args[0] not in (1205, 1213):
                raise
            time.sleep(1 + attempt)


def chunks(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


SEP = chr(1)
UPDATE_SQL = (
    "UPDATE dsip_stirshaken_verification v JOIN ("
    " SELECT token, MIN(fetch_at) AS first_fetch_at, COUNT(*) AS cnt,"
    " SUBSTRING_INDEX(GROUP_CONCAT(fetch_ip ORDER BY fetch_at, id SEPARATOR ','), ',', 1) AS first_ip,"
    f" SUBSTRING_INDEX(GROUP_CONCAT(fetch_ua ORDER BY fetch_at, id SEPARATOR '{SEP}'), '{SEP}', 1) AS first_ua"
    " FROM dsip_stirshaken_fetches WHERE token IN ({ph}) GROUP BY token"
    ") f ON f.token = v.token SET v.fetched = 1, v.fetch_at = f.first_fetch_at,"
    " v.fetch_ip = f.first_ip, v.fetch_ua = LEFT(f.first_ua, 255), v.fetch_count = f.cnt,"
    " v.fetch_delay_ms = GREATEST(0, TIMESTAMPDIFF(MICROSECOND, v.signed_at, f.first_fetch_at) DIV 1000)"
    " WHERE v.token IN ({ph})"
)


def main():
    if os.geteuid() != 0:
        raise SystemExit("run as root")
    check_dir()
    lock_fd = os.open(os.path.join(STATE_DIR, LOCK_NAME),
                      os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0  # previous run still going

    state = load_state()
    if len(sys.argv) == 3 and sys.argv[1] == "--init-after":
        if state is not None:
            raise SystemExit(f"{STATE_FILE} exists; remove it to re-initialise")
        save_state({"after": int(sys.argv[2]), "pending": []})
        log(f"initialised after id {int(sys.argv[2])}")
        return 0
    if state is None:
        raise SystemExit(f"no {STATE_FILE}; run once with --init-after <lcr fetch id>")

    peer_records.REPLY_DEADLINE = REPLY_DEADLINE
    new, after, caught_up = fetch_new(state["after"])
    candidates = state["pending"] + new

    db = pymysql.connect(unix_socket=SOCKET, user="root", database="kamailio",
                         charset="utf8mb4", autocommit=False)
    try:
        present = set()
        tokens = sorted({c[1] for c in candidates})
        with db.cursor() as cur:
            for ch in chunks(tokens, CHUNK):
                cur.execute("SELECT DISTINCT token FROM dsip_stirshaken_verification WHERE token IN (%s)"
                            % ", ".join(["%s"] * len(ch)), ch)
                present.update(r[0] for r in cur.fetchall())
        db.commit()

        now = time.time()
        insert = [c for c in candidates if c[1] in present]
        pending = [c for c in candidates if c[1] not in present and c[3] >= now - PENDING_S]

        def do_insert(rows):
            def fn(cur):
                cur.executemany(
                    "INSERT IGNORE INTO dsip_stirshaken_fetches (id, token, fetch_at, fetch_ip, fetch_ua) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    [(c[0], c[1], c[2], c[4], c[5]) for c in rows])
            return fn

        for ch in chunks(insert, CHUNK):
            with_retry(db, do_insert(ch))

        touched = sorted({c[1] for c in insert})
        for ch in chunks(touched, CHUNK):
            ph = ", ".join(["%s"] * len(ch))
            with_retry(db, lambda cur: cur.execute(UPDATE_SQL.format(ph=ph), ch + ch))
    finally:
        db.close()

    save_state({"after": after, "pending": pending})

    if caught_up and candidates:
        newest = max(c[3] for c in candidates)
        try:
            newest = min(newest, os.stat(INGEST_STATE).st_mtime)
        except FileNotFoundError:
            newest = None
        if newest is not None:
            try:
                prev = os.lstat(FRESH_FILE).st_mtime
            except FileNotFoundError:
                prev = 0
            if newest > prev:
                touch_fresh(newest)

    if new or insert:
        log(f"lcr rows {len(new)} (after id {after}{'' if caught_up else ', backlog'}), "
            f"inserted {len(insert)} for {len(touched)} tokens, pending {len(pending)}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError, pymysql.MySQLError) as ex:
        # ValueError: a bad --init-after id, a state file or reply that does not parse
        log(f"ERROR {type(ex).__name__}: {ex}")
        sys.exit(1)
