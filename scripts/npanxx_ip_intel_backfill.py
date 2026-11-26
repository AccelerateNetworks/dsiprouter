#!/usr/bin/env python3
"""
Pre-warm dsip_npanxx_carrier (TelcoData.us) and dsip_ip_intel (ip-api.com) from
a standalone process, entirely outside the dsiprouter GUI/bjoern process.

Why this exists: dsiprouter's GUI is served by bjoern, a single-threaded WSGI
server (confirmed via systemd Tasks=1 on the dsiprouter.service main process)
that executes exactly one request at a time on its one thread. The Enhanced
CDRs page used to call TelcoData.us/ip-api.com inline, synchronously, on a
cache miss, directly from the request handlers for /enhanced-cdrs/lrn-carrier
and /enhanced-cdrs/ip-intel (both auto-fired on every page draw). A
ThreadPoolExecutor there only parallelizes *one request's own* misses --
bjoern still can't serve any *other* user while that one request waits on an
external, non-SLA'd third party. That was the confirmed root cause of the
2026-10-26 GUI-wide hang and a contributing factor in the 2026-10-27 disk-fill
incident (same stuck-request pattern, undetected for 24h+, see disk_guard.py).

Fix: the GUI routes are now cache-only (dsip_npanxx_carrier / dsip_ip_intel,
read-only, no external HTTP, ever). This script is what actually keeps those
tables warm, on a schedule, in a process bjoern knows nothing about -- no
matter how long a TelcoData/ip-api call takes, or how many are needed, it can
never block the GUI, because it never touches the GUI's process.

Trade-off: a brand new NPANXX/IP shows blank in the GUI until this next runs
(every 5 min) instead of resolving instantly on first view. Given the
alternative was repeated multi-minute GUI-wide outages, this is a clear win.

Mirrors the shell-out-to-mysql-CLI pattern already used by
media_ip_quality_monitor.py and stirshaken_route_monitor.py, rather than
importing the Flask app's DB/session helpers -- keeps this script fully
decoupled from the GUI process by construction, not just by convention.

Intended to run every 5 minutes via cron:
  */5 * * * *  /usr/bin/python3 /opt/dsiprouter/scripts/npanxx_ip_intel_backfill.py
"""
import fcntl
import subprocess
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

import requests

LOCK_FILE = "/tmp/.npanxx_ip_intel_backfill.lock"
SUBPROC_TIMEOUT = 60

# Duplicated from (the now-removed inline-fetch version of) enhanced_cdr/routes.py
# intentionally -- this script must not import gui modules, to stay fully
# decoupled from the bjoern/Flask process by construction.
import os
TELCODATA_API_KEY = os.environ.get('TELCODATA_API_KEY', '')  # kept out of git

# Generous timeouts are fine here -- this process gates nothing user-facing.
HTTP_TIMEOUT = 8

# Caps each run's duration so the lock isn't held indefinitely by one huge
# backfill; anything left over just gets picked up on the next 5-min run.
# TelcoData.us tolerates 10-concurrent fine (confirmed 2026-10-27, no rate-limit
# headers, 10/10 concurrent requests succeeded). ip-api.com's free tier is hard
# rate-limited to 45 req/min per source IP (confirmed via its own X-Rl/X-Ttl
# response headers) -- a lower worker count and per-run cap keep this script
# from burning most of each run's budget on 429s it can't avoid anyway.
NPANXX_MAX_WORKERS = 10
NPANXX_MAX_PER_RUN = 300
IP_INTEL_MAX_WORKERS = 3
IP_INTEL_MAX_PER_RUN = 40


def _log(msg):
    print(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}", flush=True)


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


def _exec(sql, timeout=SUBPROC_TIMEOUT):
    proc = subprocess.run(
        ["mysql", "kamailio"], input=sql, capture_output=True, text=True, timeout=timeout
    )
    if proc.returncode != 0:
        raise RuntimeError(f"mysql exited {proc.returncode}: {proc.stderr}")


def _q(val):
    if val is None:
        return "NULL"
    escaped = str(val).replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _query_telcodata(npa, nxx):
    """Returns dict (found), {} (definitive miss), or None (transient error)."""
    try:
        resp = requests.get(
            # Plain HTTP on purpose: TelcoData's https:// endpoint 302-redirects
            # back to http:// (checked 2026-11-26), so the apikey crosses the
            # network in clear either way. Keep this key low-privilege, rotate
            # it, and switch to https once TelcoData serves the API there.
            'http://www.telcodata.us/query/queryexchangevalid.html',
            params={'npa': npa, 'nxx': nxx, 'apikey': TELCODATA_API_KEY},
            timeout=HTTP_TIMEOUT,
            allow_redirects=True,
        )
        data = {}
        for line in resp.text.splitlines():
            if '=' in line:
                k, _, v = line.partition('=')
                data[k.strip()] = v.strip()
        if data.get('response') == '200':
            if data.get('valid') == 'YES':
                return {
                    'company':     data.get('company', ''),
                    'ocn':         data.get('ocn', ''),
                    'companytype': data.get('companytype', ''),
                    'state':       data.get('state', ''),
                    'ratecenter':  data.get('ratecenter', ''),
                }
            return {}  # valid=NO -> definitive not-found
        if data.get('response') == '500' and data.get('valid') == 'ERROR':
            # Confirmed 2026-10-27: TelcoData returns this for a structurally
            # invalid npa/nxx (e.g. npa starting with 0/1, never a real NANP
            # code) -- not a transient failure, and not something that will
            # ever become valid on retry. Source: garbage LRN data already
            # documented in dsiprouter-ssbestfetch-maxlrn-acc-bug memory (a
            # stray acc row with a placeholder LRN). Cache as a definitive
            # miss so this NPANXX isn't re-fetched forever.
            return {}
    except Exception:
        pass
    return None


def _query_ip_intel(ip):
    """Returns dict (found, possibly all-empty for a private/reserved IP), or
    None on a transient error."""
    try:
        resp = requests.get(
            'http://ip-api.com/json/' + ip,
            params={'fields': 'status,as,org,isp,reverse'},
            timeout=HTTP_TIMEOUT,
        )
        data = resp.json()
        if data.get('status') == 'success':
            return {
                'asn':  data.get('as', ''),
                'org':  data.get('org', ''),
                'isp':  data.get('isp', ''),
                'rdns': data.get('reverse', ''),
            }
        return {'asn': '', 'org': '', 'isp': '', 'rdns': ''}
    except Exception:
        pass
    return None


def _backfill_npanxx():
    rows = _query("""
        SELECT DISTINCT npanxx FROM (
            SELECT
                CASE
                    WHEN lrn LIKE '+1%'  THEN SUBSTRING(lrn, 3, 6)
                    WHEN lrn LIKE '1%' AND LENGTH(lrn) = 12 THEN SUBSTRING(lrn, 2, 6)
                    WHEN lrn IS NOT NULL AND LENGTH(lrn) >= 6 THEN LEFT(lrn, 6)
                    ELSE NULL
                END AS npanxx
            FROM cdrs
            WHERE lrn IS NOT NULL AND lrn != ''
            UNION
            SELECT
                CASE
                    WHEN lrn LIKE '+1%'  THEN SUBSTRING(lrn, 3, 6)
                    WHEN lrn LIKE '1%' AND LENGTH(lrn) = 12 THEN SUBSTRING(lrn, 2, 6)
                    WHEN lrn IS NOT NULL AND LENGTH(lrn) >= 6 THEN LEFT(lrn, 6)
                    ELSE NULL
                END AS npanxx
            FROM acc
            WHERE lrn IS NOT NULL AND lrn != ''
        ) x WHERE npanxx IS NOT NULL
    """)
    all_npanxx = {r[0] for r in rows if r[0] and len(r[0]) == 6 and r[0].isdigit()}
    if not all_npanxx:
        _log("npanxx: nothing found in cdrs/acc")
        return

    cached = {r[0] for r in _query(
        "SELECT npanxx FROM dsip_npanxx_carrier"
    )}
    to_fetch = sorted(all_npanxx - cached)[:NPANXX_MAX_PER_RUN]
    _log(f"npanxx: {len(all_npanxx)} seen, {len(cached)} cached, {len(to_fetch)} to fetch this run")
    if not to_fetch:
        return

    fetched = failed = 0
    with ThreadPoolExecutor(max_workers=NPANXX_MAX_WORKERS) as pool:
        for npanxx, info in pool.map(lambda n: (n, _query_telcodata(n[:3], n[3:])), to_fetch):
            if info is None:
                failed += 1
                continue
            _exec(f"""
                INSERT INTO dsip_npanxx_carrier
                    (npanxx, company, ocn, companytype, state, ratecenter)
                VALUES ({_q(npanxx)}, {_q(info.get('company', ''))}, {_q(info.get('ocn', ''))},
                        {_q(info.get('companytype', ''))}, {_q(info.get('state', ''))},
                        {_q(info.get('ratecenter', ''))})
                ON DUPLICATE KEY UPDATE
                    company=VALUES(company), ocn=VALUES(ocn), companytype=VALUES(companytype),
                    state=VALUES(state), ratecenter=VALUES(ratecenter), cached_at=NOW();
            """)
            fetched += 1
    _log(f"npanxx: fetched={fetched} failed={failed}")


def _backfill_ip_intel():
    rows = _query("SELECT DISTINCT fetch_ip FROM dsip_stirshaken_fetches WHERE fetch_ip IS NOT NULL AND fetch_ip != ''")
    all_ips = {r[0] for r in rows if r[0]}
    if not all_ips:
        _log("ip_intel: no fetch_ip values found")
        return

    cached = {r[0] for r in _query("SELECT ip_addr FROM dsip_ip_intel")}
    to_fetch = sorted(all_ips - cached)[:IP_INTEL_MAX_PER_RUN]
    _log(f"ip_intel: {len(all_ips)} seen, {len(cached)} cached, {len(to_fetch)} to fetch this run")
    if not to_fetch:
        return

    fetched = failed = 0
    with ThreadPoolExecutor(max_workers=IP_INTEL_MAX_WORKERS) as pool:
        for ip, info in pool.map(lambda ip: (ip, _query_ip_intel(ip)), to_fetch):
            if info is None:
                failed += 1
                continue
            _exec(f"""
                INSERT INTO dsip_ip_intel (ip_addr, asn, org, isp, rdns)
                VALUES ({_q(ip)}, {_q(info.get('asn', ''))}, {_q(info.get('org', ''))},
                        {_q(info.get('isp', ''))}, {_q(info.get('rdns', ''))})
                ON DUPLICATE KEY UPDATE
                    asn=VALUES(asn), org=VALUES(org), isp=VALUES(isp), rdns=VALUES(rdns),
                    looked_up_at=NOW();
            """)
            fetched += 1
    _log(f"ip_intel: fetched={fetched} failed={failed}")


def main():
    lock_fd = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return  # previous run still in progress

    try:
        _backfill_npanxx()
    except Exception as ex:
        _log(f"npanxx backfill failed: {ex}")

    try:
        _backfill_ip_intel()
    except Exception as ex:
        _log(f"ip_intel backfill failed: {ex}")


if __name__ == "__main__":
    main()
