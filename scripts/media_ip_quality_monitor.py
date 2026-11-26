#!/usr/bin/env python3
"""
Classify each actual RTP termination IP (carrier_call_media.actual_rtp_ip) as
'healthy' or 'degraded' based on a rolling lookback window (LOOKBACK_DAYS) of call
outcomes, independent of
which LCR carrier nominally routed the call.

Why this exists, separate from dsip_lcr_carrier_quality (keyed by lrn+carrier_id):
on 2026-10-14, 198.51.100.218 was found to average 22s/call with a 44% short-call
rate (vs ~18% baseline) across 162 calls spanning 382, Endstream, and BulkVS --
three nominally independent carriers. Keyed by (lrn, carrier_id), that damage
gets diluted across many different LRNs and three different carrier buckets and
never trips any single pair's threshold. Keyed by the actual termination IP, the
signal is unambiguous. kamailio.cfg's RTPENGINEDELETE route checks this table
after every call and writes a 'bad_termination_path' dsip_lcr_carrier_quality
flag (enabled=1 immediately -- this is a statistically-derived signal, not a
single ambiguous data point) whenever actual_rtp_ip is currently 'degraded'.

Note what this can and cannot do: the terminating IP for a given carrier/LRN
isn't knowable before the call happens (confirmed: the same destination number
through the same carrier landed on Verizon/247Datapop/raw-IP/this shared path
across different attempts), so this cannot prevent routing TO a bad path in
advance. It can only flag the LRN+carrier pair immediately after a call lands
there, so the *next* call to that same LRN avoids that carrier -- same
after-the-fact mechanism as every other dsip_lcr_carrier_quality reason_code.

Intended to run every 15 minutes via cron:
  */15 * * * *  /usr/bin/python3 /opt/dsiprouter/scripts/media_ip_quality_monitor.py
"""
import fcntl
import subprocess
import sys
from datetime import datetime

LOCK_FILE = "/tmp/.media_ip_quality_monitor.lock"
SUBPROC_TIMEOUT = 60

LOOKBACK_DAYS = 1        # was 7, then 3 -- narrowed further on 2026-10-16 so classification
                         # reflects today's traffic, not a multi-day-old burst.
# 2026-11-17: counted unit changed from "calls" to distinct answered caller->number
# pairs. Unanswered calls (487s with ringback media) all counted as 0s "short calls",
# and redials stacked: 198.51.100.198 went degraded on 20 calls where 4 were
# cancelled during ringing and 5 shorts came from two people redialing one number,
# flipping 7 times in 8 days and putting live bad_termination_path exclusions on
# normal calls. A pair counts as short only if its longest answered call was short.
# Backtest (8 days, every 15 min): degraded IP-hours -76%, status flips -87%, and
# the confirmed-bad 198.51.100.218 incident (2026-10-14) still stays degraded for
# 52.0h vs 53.5h under the old rule. MIN_PAIRS 15 cut that to 30.2h -- 12 is the cap.
MIN_PAIRS = 12
DEGRADED_PCT_SHORT = 0.35   # enter degraded at >= this (baseline ~18%, known-bad path ~44-49%)
RECOVER_PCT_SHORT = 0.25    # stay degraded until below this -- stops borderline IPs flapping
SHORT_CALL_S = 10
CHUNK_SIZE = 500


def _log(msg):
    print(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}", flush=True)


def _chunks(seq, size):
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def _run_sql(sql, timeout=SUBPROC_TIMEOUT):
    proc = subprocess.run(
        ["mysql", "kamailio"], input=sql, capture_output=True, text=True, timeout=timeout
    )
    if proc.returncode != 0:
        raise RuntimeError(f"mysql exited {proc.returncode}: {proc.stderr}")


def _query(sql, timeout=SUBPROC_TIMEOUT):
    proc = subprocess.run(
        ["mysql", "-N", "-B", "--raw", "kamailio"], input=sql,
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


def main():
    lock_fd = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return  # previous run still in progress

    # calls_window/short_calls_window/avg_duration_s now hold pair counts and
    # the mean of each pair's longest call (see MIN_PAIRS above).
    rows = _query(f"""
        SELECT ip,
               COUNT(*) AS pairs,
               SUM(max_dur < {SHORT_CALL_S}) AS short_pairs,
               AVG(max_dur) AS avg_dur
        FROM (
            SELECT m.actual_rtp_ip AS ip, c.src_username, c.dst_username,
                   MAX(c.duration) AS max_dur
            FROM carrier_call_media m
            JOIN cdrs c ON c.sip_call_id = m.call_uuid
            WHERE m.actual_rtp_ip IS NOT NULL AND m.actual_rtp_ip != ''
              AND c.call_start_time > NOW() - INTERVAL {LOOKBACK_DAYS} DAY
              AND c.sip_code = 200
            GROUP BY m.actual_rtp_ip, c.src_username, c.dst_username
        ) p
        GROUP BY ip
    """)

    prior_status = dict(_query("SELECT ip_addr, status FROM dsip_media_ip_quality"))

    stmts = []
    for ip, calls, short_calls, avg_dur in rows:
        calls = int(calls)
        short_calls = int(short_calls or 0)
        avg_dur = float(avg_dur or 0)
        pct_short = short_calls / calls if calls else 0.0
        was_status = prior_status.get(ip)
        threshold = RECOVER_PCT_SHORT if was_status == "degraded" else DEGRADED_PCT_SHORT
        degraded = calls >= MIN_PAIRS and pct_short >= threshold
        new_status = "degraded" if degraded else "healthy"

        if new_status == "degraded" and was_status != "degraded":
            _log(f"DEGRADED actual_rtp_ip={ip} pairs={calls} pct_short={pct_short:.2f} "
                 f"avg_dur={avg_dur:.1f}s")
        elif new_status == "healthy" and was_status == "degraded":
            _log(f"RECOVERED actual_rtp_ip={ip} pairs={calls} pct_short={pct_short:.2f}")

        newly_degraded = new_status == "degraded" and was_status != "degraded"
        # INSERT branch (row doesn't exist yet): no prior value to preserve.
        # UPDATE branch (row exists): preserve the existing first_degraded_at
        # unless this run is the transition into 'degraded'.
        insert_first_degraded = "NOW()" if newly_degraded else "NULL"
        update_first_degraded = "NOW()" if newly_degraded else "first_degraded_at"
        stmts.append(
            "INSERT INTO dsip_media_ip_quality "
            "(ip_addr, status, calls_window, short_calls_window, pct_short, avg_duration_s, first_degraded_at) "
            f"VALUES ({_q(ip)}, {_q(new_status)}, {calls}, {short_calls}, {pct_short*100:.2f}, {avg_dur:.2f}, "
            f"{insert_first_degraded}) "
            "ON DUPLICATE KEY UPDATE "
            f"status=VALUES(status), calls_window=VALUES(calls_window), short_calls_window=VALUES(short_calls_window), "
            f"pct_short=VALUES(pct_short), avg_duration_s=VALUES(avg_duration_s), "
            f"first_degraded_at={update_first_degraded};"
        )

    for stmt in stmts:
        _run_sql(stmt)

    # IPs that drop out of the lookback window entirely (zero calls -- gone quiet,
    # not just improved) never appear in `rows` above, so the UPDATE loop never
    # touches them. Confirmed as a real bug 2026-10-16: 198.51.100.175 (last call
    # 2026-10-13, nothing since) stayed 'degraded' run after run indefinitely,
    # not just until the window aged it out, since a row with zero current-window
    # evidence is never re-evaluated at all without this explicit reset. A quiet
    # IP has no evidence either way right now, so it goes back to 'healthy' with
    # its stats zeroed (not left showing a stale calls/pct_short from whenever it
    # last had traffic) -- if it starts taking calls again, the next run
    # re-classifies it fresh. Covers any row with stale non-zero stats, not just
    # ones still marked 'degraded' -- a row can be 'healthy' yet still carry
    # leftover numbers from its last active run before going quiet.
    seen_ips = {ip for ip, *_ in rows}
    stale = _query(
        "SELECT ip_addr FROM dsip_media_ip_quality "
        "WHERE status = 'degraded' OR calls_window != 0"
    )
    aged_out = [ip for (ip,) in stale if ip not in seen_ips]
    if aged_out:
        for ip in aged_out:
            _log(f"RECOVERED actual_rtp_ip={ip} (aged out -- no calls in last {LOOKBACK_DAYS}d)")
        ph = ", ".join(_q(ip) for ip in aged_out)
        _run_sql(
            "UPDATE dsip_media_ip_quality SET status='healthy', "
            "calls_window=0, short_calls_window=0, pct_short=0.00, avg_duration_s=0.00 "
            f"WHERE ip_addr IN ({ph})"
        )

    _reconcile_bad_termination_path_flags()


def _reconcile_bad_termination_path_flags():
    """kamailio.cfg writes a 'bad_termination_path' dsip_lcr_carrier_quality flag
    once, at call teardown, and nothing afterward ever reconsiders it -- unlike
    early_disconnect/short_call/high_pdd (kamailio.cfg's own lookback-clear block)
    or bad_identity_info/sip_reason_warning (archived immediately at write time)
    or anything STIR/SHAKEN-star-confirmed (stirshaken_route_monitor.py's sweep).
    Confirmed as a real gap 2026-10-26: 206.146.103.5 had 10 live, still-enabled
    flags against Sinch spanning 2026-10-25 14:59 through 2026-10-26 08:25, all
    still blocking hours after the IP itself had recovered to 'healthy' at 08:30.

    Re-derived fresh every run directly against the dsip_media_ip_quality
    classification this script just committed above -- same "no separate
    bookkeeping to go stale" approach as stirshaken_route_monitor.py's
    _call_ids_with_live_flags_and_fetch(): a flag whose actual_ip is no longer
    'degraded' (recovered, or aged out of the table entirely) gets archived.
    'manual' rows are never at risk here -- this only ever matches rows whose
    CURRENT reason_code is literally 'bad_termination_path'."""
    rows = _query(
        "SELECT id, actual_ip FROM dsip_lcr_carrier_quality "
        "WHERE reason_code = 'bad_termination_path' AND actual_ip IS NOT NULL AND actual_ip != ''"
    )
    if not rows:
        return

    ips = {ip for _, ip in rows}
    iph = ", ".join(_q(ip) for ip in ips)
    degraded_now = {ip for (ip,) in _query(
        f"SELECT ip_addr FROM dsip_media_ip_quality WHERE ip_addr IN ({iph}) AND status = 'degraded'"
    )}
    stale_ids = [int(id_) for id_, ip in rows if ip not in degraded_now]
    if not stale_ids:
        return

    for chunk in _chunks(stale_ids, CHUNK_SIZE):
        id_list = ", ".join(str(i) for i in chunk)
        for id_ in chunk:
            _log(f"QUALITY FLAG CLEARED (termination path recovered) quality_id={id_}")
        _run_sql(f"""
            START TRANSACTION;
            INSERT INTO dsip_lcr_carrier_quality_archive
              (original_id, lrn, phone_number, carrier_id, reason_code,
               description, call_id, flag_count, created_at, updated_at, enabled,
               media_ip, advertised_ip, actual_ip)
            SELECT id, lrn, phone_number, carrier_id, reason_code,
                   description, call_id, flag_count, created_at, updated_at, enabled,
                   media_ip, advertised_ip, actual_ip
            FROM dsip_lcr_carrier_quality
            WHERE id IN ({id_list});
            DELETE FROM dsip_lcr_carrier_quality
            WHERE id IN ({id_list});
            COMMIT;
        """)


if __name__ == "__main__":
    try:
        main()
    except (subprocess.TimeoutExpired, RuntimeError) as ex:
        sys.stderr.write(f"{ex}\n")
        sys.exit(1)
