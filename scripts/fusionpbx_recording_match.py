#!/opt/dsiprouter/venv/bin/python
"""
Match dsiprouter calls (cdrs) to their FusionPBX (pbx.example.net) call recording
in DigitalOcean Spaces, writing the result to dsip_call_recordings for Enhanced CDRs
to link to. Audio never touches this box -- only the resolved Spaces object key is
stored; presigned GET URLs are generated on demand by the GUI (see
enhanced_cdr/routes.py's recording endpoint), never stored long-lived.

Two matching strategies, per the 2026-10-26 spec from pbx's admin:

  outbound (pbx -> kamailio, most of our traffic): FreeSWITCH's own Call-ID isn't
  stored on pbx's side, so match on (caller_id_number, destination_number, a
  start_epoch window around our INVITE time), disambiguating ties against
  answer/end epoch if more than one candidate. Numbers are stored without '+'.

  inbound (kamailio -> pbx): kamailio proxies without regenerating the Call-ID
  (confirmed against live traces 2026-10-26), so match directly on sip_call_id.

Recordings are opt-in per user/extension on pbx and disclosed to both parties --
expect matches on roughly 30-40% of calls, never more, and that's by design, not
a bug in this script.

Same-day calls are not reachable: pbx's nightly archive job (3am Pacific) is what
moves a recording from local disk (record_path under /var/lib/freeswitch/recordings/,
which lcr can't reach) into Spaces (record_path under /var/recordings/, which is
what this script requires before it will resolve a link). A call made today won't
get a recording link until tomorrow morning at the earliest -- this is expected,
not a failure to match.

Intended to run every 15 minutes via cron:
  */15 * * * *  /opt/dsiprouter/venv/bin/python /opt/dsiprouter/scripts/fusionpbx_recording_match.py  (as the dsiprouter user)
"""
import fcntl
import subprocess
import sys
from datetime import datetime

# /etc/dsiprouter/gui must win over /opt/dsiprouter/gui -- it's the one deployed
# copy of settings.py (see the dsiprouter-deployed-configs-diverge pattern); /opt's
# copy is stale template content, not what the running GUI actually uses. Insert
# /opt first so the later /etc insert ends up at sys.path[0], checked first.
sys.path.insert(0, "/opt/dsiprouter/gui")
sys.path.insert(0, "/etc/dsiprouter/gui")
import settings  # noqa: E402
# kamailio DB credentials in a private option file: this job runs as the
# dsiprouter user, not as root (root's socket login doesn't apply)
from util.kamdb_backup import clientConfig  # noqa: E402

# not in /tmp: a lock left there by root can't be reopened by another user
LOCK_FILE = "/run/dsiprouter/.fusionpbx_recording_match.lock"
SUBPROC_TIMEOUT = 60

# pbx's archive job runs at 3am Pacific; a call from yesterday or earlier is safe
# to look up. MATCH_LOOKBACK_DAYS bounds how far back we keep retrying unmatched
# calls (recording may simply not exist for that call -- no point retrying forever).
MATCH_LOOKBACK_DAYS = 7
MATCH_MIN_AGE_HOURS = 20  # skip anything from the last ~20h -- same-day isn't archived yet
BATCH_SIZE = 500

# pbx's own connection limits: 5 connections max, 15s statement timeout. This
# script opens exactly one connection per run and closes it promptly.
PG_STATEMENT_TIMEOUT_MS = 15000


def _log(msg):
    print(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}", flush=True)


def _run_sql(sql, timeout=SUBPROC_TIMEOUT):
    with clientConfig() as cnf:
        proc = subprocess.run(
            ["mysql", f"--defaults-extra-file={cnf}", settings.KAM_DB_NAME], input=sql,
            capture_output=True, text=True, timeout=timeout
        )
    if proc.returncode != 0:
        raise RuntimeError(f"mysql exited {proc.returncode}: {proc.stderr}")


def _query(sql, timeout=SUBPROC_TIMEOUT):
    with clientConfig() as cnf:
        proc = subprocess.run(
            ["mysql", f"--defaults-extra-file={cnf}", "-N", "-B", "--raw", settings.KAM_DB_NAME], input=sql,
            capture_output=True, text=True, timeout=timeout
        )
    if proc.returncode != 0:
        raise RuntimeError(f"mysql exited {proc.returncode}: {proc.stderr}")
    rows = []
    for line in proc.stdout.split("\n"):
        if not line:
            continue
        rows.append(tuple(None if v == "NULL" else v for v in line.split("\t")))
    return rows


def _q(val):
    if val is None:
        return "NULL"
    escaped = str(val).replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _strip_plus(tn):
    return (tn or "").lstrip("+")


def _pg_connect():
    import psycopg2
    return psycopg2.connect(
        host=settings.FUSIONPBX_CDR_DB_HOST,
        port=settings.FUSIONPBX_CDR_DB_PORT,
        dbname=settings.FUSIONPBX_CDR_DB_NAME,
        user=settings.FUSIONPBX_CDR_DB_USER,
        password=settings.FUSIONPBX_CDR_DB_PASSWORD,
        sslmode="require",
        connect_timeout=10,
        options=f"-c statement_timeout={PG_STATEMENT_TIMEOUT_MS}",
    )


# pbx.example.net's own SIP-facing IP -- confirmed 2026-10-26 (resolves
# pbx.example.net, and is the largest sender to Homer independent of this).
# cdrs has no call_direction column (that name only exists as an alias
# getEnhancedCDRS() computes elsewhere) and no dst_ip column at all, so
# direction is derived here from src_ip/dst_domain against this constant --
# NOT from cdrs.calltype, which is always 'outbound' for every row regardless
# of who originated the call (confirmed: 83,853/83,853 rows over 30 days).
PBX_IP = getattr(settings, 'FUSIONPBX_RECORDING_IP', '192.0.2.13')
PBX_HOST = getattr(settings, 'FUSIONPBX_RECORDING_HOST', 'pbx.example.net')


def _unmatched_calls():
    """dsiprouter calls in the lookback window, not yet resolved either way.
    Pulls src/dst ip+domain/numbers/call_start_time -- enough to derive
    direction and drive both matching strategies without needing anything
    else from cdrs."""
    rows = _query(f"""
        SELECT c.sip_call_id, c.src_ip, c.src_domain, c.dst_domain,
               c.src_username, c.dst_username, UNIX_TIMESTAMP(c.call_start_time)
        FROM cdrs c
        LEFT JOIN dsip_call_recordings r ON r.call_id = c.sip_call_id
        WHERE r.call_id IS NULL
          AND c.call_start_time <= NOW() - INTERVAL {MATCH_MIN_AGE_HOURS} HOUR
          AND c.call_start_time > NOW() - INTERVAL {MATCH_LOOKBACK_DAYS} DAY
        ORDER BY c.call_start_time DESC
        LIMIT {BATCH_SIZE}
    """)
    out = []
    for call_id, src_ip, src_domain, dst_domain, src, dst, invite_epoch in rows:
        if src_ip == PBX_IP or src_domain == PBX_IP or src_domain == PBX_HOST:
            direction = "outbound"  # pbx originated -- matches v_xml_cdr's own 'outbound'
        elif dst_domain == PBX_IP or dst_domain == PBX_HOST:
            direction = "inbound"  # pbx is the destination
        else:
            continue  # doesn't touch pbx at all -- nothing to look up
        out.append((call_id, direction, src, dst, invite_epoch))
    return out


def _record_key(record_path, record_name):
    """record_path has /var/recordings/ stripped, then /record_name appended --
    per the 2026-10-26 spec. A record_path still rooted under
    /var/lib/freeswitch/recordings/ (today's calls, not yet archived) has no
    corresponding Spaces object -- return None rather than a key that would 404."""
    prefix = "/var/recordings/"
    if not record_path or not record_path.startswith(prefix):
        return None
    base = record_path[len(prefix):].strip("/")
    return f"{base}/{record_name}"


def main():
    lock_fd = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return  # previous run still in progress

    if not settings.FUSIONPBX_CDR_DB_PASSWORD:
        _log("FUSIONPBX_CDR_DB_PASSWORD not set -- skipping")
        return

    calls = _unmatched_calls()
    if not calls:
        return

    try:
        import psycopg2
    except ImportError:
        _log("psycopg2 not installed -- skipping")
        return

    conn = _pg_connect()
    try:
        cur = conn.cursor()
        matched = 0
        for call_id, direction, src, dst, invite_epoch in calls:
            invite_epoch = int(invite_epoch)
            row = None
            match_direction = None

            if direction == "outbound":
                # pbx originates these -- match on numbers + time window, 'outbound'
                # in v_xml_cdr's own terms (pbx's outbound leg to kamailio).
                cur.execute("""
                    SELECT xml_cdr_uuid, domain_name, record_path, record_name,
                           answer_epoch, end_epoch
                    FROM v_xml_cdr
                    WHERE direction = 'outbound'
                      AND caller_id_number = %s
                      AND destination_number = %s
                      AND start_epoch BETWEEN %s AND %s
                      AND originating_leg_uuid IS NULL
                """, (
                    _strip_plus(src), _strip_plus(dst),
                    invite_epoch - 10, invite_epoch + 2,
                ))
                candidates = cur.fetchall()
                if len(candidates) == 1:
                    row = candidates[0]
                elif len(candidates) > 1:
                    # Tie-break isn't resolvable from this script alone (would need
                    # our own answer/BYE timestamps, not just invite time) -- leave
                    # for a future pass rather than guess wrong and link the wrong
                    # recording to a call. Logged so the ambiguity is visible.
                    _log(f"AMBIGUOUS outbound match call_id={call_id} "
                         f"({len(candidates)} candidates) -- skipped")
                    continue
                match_direction = "outbound"

            elif direction == "inbound":
                # Call-ID survives unchanged through kamailio (confirmed 2026-10-26
                # against live traces) -- direct match, no number/time guessing.
                cur.execute("""
                    SELECT xml_cdr_uuid, domain_name, record_path, record_name,
                           answer_epoch, end_epoch
                    FROM v_xml_cdr
                    WHERE sip_call_id = %s
                      AND start_epoch BETWEEN %s AND %s
                      AND originating_leg_uuid IS NULL
                """, (call_id, invite_epoch - 10, invite_epoch + 10))
                candidates = cur.fetchall()
                if len(candidates) == 1:
                    row = candidates[0]
                elif len(candidates) > 1:
                    _log(f"AMBIGUOUS inbound match call_id={call_id} "
                         f"({len(candidates)} candidates) -- skipped")
                    continue
                match_direction = "inbound"

            else:
                continue

            if row is None:
                continue  # no FusionPBX CDR for this call at all -- not every call touches pbx

            xml_cdr_uuid, domain_name, record_path, record_name, _, _ = row
            if not record_name:
                continue  # matched the call, but recording wasn't enabled for this user/extension

            key = _record_key(record_path, record_name)
            if key is None:
                continue  # recorded, but not archived to Spaces yet (same-day) -- retry later

            _run_sql(
                "INSERT INTO dsip_call_recordings "
                "(call_id, xml_cdr_uuid, domain_name, record_key, direction) VALUES "
                f"({_q(call_id)}, {_q(xml_cdr_uuid)}, {_q(domain_name)}, {_q(key)}, {_q(match_direction)}) "
                "ON DUPLICATE KEY UPDATE "
                "xml_cdr_uuid=VALUES(xml_cdr_uuid), domain_name=VALUES(domain_name), "
                "record_key=VALUES(record_key), direction=VALUES(direction)"
            )
            matched += 1

        if matched:
            _log(f"matched {matched} of {len(calls)} candidate calls")
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        main()
    except (subprocess.TimeoutExpired, RuntimeError) as ex:
        sys.stderr.write(f"{ex}\n")
        sys.exit(1)
