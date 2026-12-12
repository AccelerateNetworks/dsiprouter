#!/usr/bin/env python3
"""
STIR/SHAKEN route whitelist + per-call "verifier did not look up our cert" flag.

Builds on the data stirshaken_verification_ingest.py already collects (one
dsip_stirshaken_verification row per signed branch, joined to its cert fetches
through the rotated x5u token) and does NOT modify that script -- a bug here
can never stall ingestion.

Definitions
-----------
* route   = (outbound LCR carrier, destination OCN). Carrier comes from the
            branch's gateway (dr_gateways "gwgroup:N" -> dsip_lcr_carriers);
            OCN from dsip_lcr_lrn_cache for the dialed TN. Per-carrier rates
            are too mixed to act on; per-(carrier, OCN) rates are stable week
            to week.
* hit     = a cert fetch within PROMPT_WINDOW_S of signing by someone other
            than the handoff carrier itself (SELF_FETCHERS). Most fetches
            of a token arrive minutes-to-days later from re-fetchers and
            analytics clients (DNL, python-requests, browsers); those say
            nothing about whether a verifier checked the call while it was
            being set up, so "fetched at all" is NOT the signal. A carrier
            re-fetching the cert we handed it is not the destination network
            either (382's own server fetched ~70% of 382 branches).

lookup_state on dsip_stirshaken_verification
--------------------------------------------
  NULL      not evaluated yet
  hit       looked up promptly
  miss      not looked up, route is not whitelisted (normal for that route)
  anomaly   not looked up on a whitelisted/degraded route -- the per-call flag
  excluded  the 10-minute window's lookup rate collapsed across the routes
            that normally get looked up, which means our side (nginx /
            certs.example.net / ingest) was down, not a carrier; excluded from flags
            and from route statistics

dest_state on dsip_stirshaken_verification (phase 2)
----------------------------------------------------
A "hit" only says *somebody* fetched promptly -- usually a third party (46
Labs, HIVELOCITY, bts.io) or the handoff carrier re-fetching its own cert, not
the destination network. dest_state asks the narrower question: did a fetcher
in the destination carrier's family (fetch IP's dsip_ip_intel org/isp +
dsip_asn_overrides label vs the OCN company, _CARRIER_FAMILY_KEYWORDS -- the
same test as the Enhanced CDRs star badge) look it up within PROMPT_WINDOW_S?
Destination-carrier fetches are fast (p99 ~9s), so the window holds.
  NULL        not evaluated yet (also: waiting up to INTEL_WAIT_MIN for a new
              fetch IP's intel row, so an unknown carrier IP is not misread
              as "destination did not verify")
  verified    destination-family fetcher looked it up promptly
  unverified  it did not; route is not dest-watched
  missing     it did not, on a route whose destination verifies >= 97% of
              calls (dest_watch) -- the per-call "dest_not_verified" flag
  na          OCN company maps to no carrier family, or lookup_state was
              excluded -- can't tell, kept out of statistics
The route-level counterpart is dest_status='degraded': the destination's
verification rate on a route fell significantly below that route's own
baseline (any baseline >= DEST_DEGRADE_FLOOR, not just whitelisted ones).

Modes (cron):
  * * * * *     stirshaken_route_monitor.py evaluate
  */15 * * * *  stirshaken_route_monitor.py rebuild
One-off:
  stirshaken_route_monitor.py backfill [days]   # hit/miss/excluded only, no anomalies
  stirshaken_route_monitor.py reclassify-self [days] [--dry-run]
      # hit -> miss for past branches only the carrier itself fetched promptly;
      # never creates anomalies. Run once after changing SELF_FETCHERS, then rebuild.

Per-call anomalies are deliberately NOT written to dsip_lcr_carrier_quality:
kamailio.cfg's LCR check skips a carrier for an LRN on any enabled flag there,
the >=20s dialog-end sweep deletes a call's flags by call_id, and that table
is keyed by LRN rather than by route. The Enhanced CDR grid derives the
"no_cert_lookup" quality flag from lookup_state instead.
"""
import fcntl
import ipaddress
import math
import os
import stat
import subprocess
import sys
import time
from datetime import datetime

# Where stirshaken_verification_ingest.py keeps its state (its save time is
# the "ingest is current" signal). It has moved twice; look in each place,
# newest first, so this keeps working across the move on any host.
INGEST_STATE_FILES = (
    [os.environ["STIRSHAKEN_INGEST_STATE"]] if os.environ.get("STIRSHAKEN_INGEST_STATE") else [
        "/var/lib/dsiprouter-ingest/stirshaken_ingest_state.json",
        "/var/lib/dsiprouter/stirshaken_ingest_state.json",
        "/opt/dsiprouter/scripts/.stirshaken_ingest_state.json",
    ])
# The lock lives in the ingest job's root-only directory (a fixed name in
# /tmp, opened by root, is a symlink target for anyone who can write there).
LOCK_DIR = "/var/lib/dsiprouter-ingest"
LOCK_NAME = ".stirshaken_route_monitor.{mode}.lock"
STATE_OWNER_UID = 0  # tests patch this

PROMPT_WINDOW_S = 60

# carrier name (dsip_lcr_carriers.name) -> that carrier's own cert-fetch IPs. A
# prompt fetch from one of these on that carrier's branch is the carrier
# re-fetching what we handed it, not the destination verifying the call, so it
# never makes a branch a "hit" (2026-11-17). Other carriers' top prompt
# fetchers are all destination carriers or third parties, not themselves.
SELF_FETCHERS = {"382": {"64.124.67.186"}}
# The ingest must have run at least this long after a branch's prompt window
# closed before the branch is judged: its fetch may still be in the
# not-yet-ingested tail of the nginx log otherwise.
INGEST_SLACK_S = 15
# Ingest normally saves state every minute; older than this = stalled, wait.
INGEST_STALE_S = 180
EVAL_LOOKBACK_H = 6
EVAL_BATCH = 5000

# Our-side outage guard, per 10-minute bucket of signed_at across watched routes
# (see _collapsed_buckets). Those normally run >= 97%.
COLLAPSE_BUCKET_MIN_N = 10     # distinct calls
COLLAPSE_RATE = 0.50

PROFILE_DAYS = 14
RECENT_HOURS = 24
MIN_BRANCHES = 30
WHITELIST_RATE = 0.97
WHITELIST_KEEP_RATE = 0.95   # hysteresis: stay whitelisted down to this
NEVER_RATE = 0.10
DEGRADED_P = 0.001           # binomial tail probability of recent misses
DEGRADED_MIN_MISSES = 3
MISS_RATE_FLOOR = 0.01       # a 100% baseline must not make 1 miss "impossible"
TOP_FETCHERS = 3

# Destination verification (dest_state). Same whitelist thresholds as lookups;
# the degraded alarm also covers routes whose destination verifies only part of
# the time (e.g. 382->T-Mobile ~87%), as long as the baseline is meaningful.
DEST_DEGRADE_FLOOR = 0.50
# A prompt fetcher with no dsip_ip_intel/dsip_asn_overrides row yet (new IP;
# npanxx_ip_intel_backfill.py caches new fetch IPs every 5 min) holds the
# branch's dest_state at NULL for up to this long instead of counting it as
# "not the destination".
INTEL_WAIT_MIN = 30

CHUNK_SIZE = 500
SUBPROC_TIMEOUT = 120


def _log(msg):
    print(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}", flush=True)


def _q(val):
    """Quote a value for inline SQL (same rules as the ingest script)."""
    if val is None:
        return "NULL"
    escaped = str(val).replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _run_sql(sql, timeout=SUBPROC_TIMEOUT):
    proc = subprocess.run(
        ["mysql", "kamailio"], input=sql, capture_output=True, text=True, timeout=timeout
    )
    if proc.returncode != 0:
        raise RuntimeError(f"mysql exited {proc.returncode}: {proc.stderr}")


UPDATE_CHUNK = 100
UPDATE_RETRIES = 3


def _run_updates(stmts):
    """Apply single-row UPDATE/INSERT statements in short transactions,
    retrying a chunk InnoDB rolled back for a deadlock (1213) or lock-wait
    timeout (1205). The ingest's per-minute UPDATE ... JOIN locks
    dsip_stirshaken_verification rows in token order and touches old rows too
    (late re-fetchers), while these batches lock by (call_id, token) -- so the
    two can deadlock, and InnoDB picks the smaller transaction (ours) as the
    victim. A rolled-back chunk changed nothing, so retrying is safe."""
    for chunk in _chunks(stmts, UPDATE_CHUNK):
        sql = "START TRANSACTION;\n" + "\n".join(chunk) + "\nCOMMIT;"
        for attempt in range(UPDATE_RETRIES):
            try:
                _run_sql(sql)
                break
            except RuntimeError as ex:
                if attempt == UPDATE_RETRIES - 1 or not any(
                        code in str(ex) for code in ("ERROR 1213", "ERROR 1205")):
                    raise
                time.sleep(1 + attempt)


def _query(sql, timeout=SUBPROC_TIMEOUT):
    """Plain SELECT -> list of row tuples (None for NULL). Plain SELECTs are
    non-locking consistent reads; never use INSERT ... SELECT / CREATE ...
    SELECT against dsip_stirshaken_verification here -- those take shared row
    locks and block the ingest's per-minute writes."""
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


# Mirrors _CARRIER_FAMILY_KEYWORDS / _carrier_families() in
# gui/modules/enhanced_cdr/routes.py (same file getSSBestFetch()'s star-badge
# logic lives in) -- keep both copies in sync by hand; there's no shared
# module between the GUI and the cron scripts to import this from.
_CARRIER_FAMILY_KEYWORDS = {
    'ATT':      ['AT&T', 'CINGULAR', 'SBC ', 'NEW CINGULAR', 'TELEPORT COMMUNICATIONS'],
    'VERIZON':  ['VERIZON', 'CELLCO', 'MCI'],
    'LUMEN':    ['LEVEL 3', 'LEVEL3', 'CENTURYLINK', 'LUMEN', 'QWEST'],
    'TMOBILE':  ['T-MOBILE', 'T MOBILE', 'OMNIPOINT', 'METROPCS', 'METRO PCS',
                 'AERIAL COMMUNICATIONS', 'POWERTEL'],
    'SPRINT':   ['SPRINT'],
    'ONVOY':    ['ONVOY', 'INTELIQUENT'],
    'BANDWIDTH':['BANDWIDTH.COM', 'BANDWIDTH INC', 'BANDWIDTH, INC'],
    'USCELLULAR': ['US CELLULAR', 'UNITED STATES CELLULAR'],
    'COMCAST':  ['COMCAST'],
    'CHARTER':  ['CHARTER', 'SPECTRUM', 'TIME WARNER', 'TWC ', 'ROAD RUNNER'],
    'GOOGLE':   ['GOOGLE'],
    'BELLCANADA': ['BELL CANADA', 'BELL MOBILITY'],
    'TELUS':    ['TELUS'],
    'ROGERS':   ['ROGERS', 'FIDO'],
}


def _match_asn_overrides(ips, override_rows):
    """Resolve bare IPs against dsip_asn_overrides rows (exact IP or CIDR).
    Exact match wins; among CIDRs, longest prefix length wins."""
    exact = {}
    cidrs = []
    for entry, label in override_rows:
        if not entry or not label:
            continue
        entry = entry.strip()
        if '/' in entry:
            try:
                cidrs.append((ipaddress.ip_network(entry, strict=False), label))
            except ValueError:
                pass
        else:
            exact[entry] = label
    cidrs.sort(key=lambda item: item[0].prefixlen, reverse=True)
    matched = {}
    for ip in ips:
        if ip in exact:
            matched[ip] = exact[ip]
            continue
        if cidrs:
            try:
                ip_obj = ipaddress.ip_address(ip)
            except ValueError:
                continue
            for net, label in cidrs:
                if ip_obj.version == net.version and ip_obj in net:
                    matched[ip] = label
                    break
    return matched

def _carrier_families(text_val):
    if not text_val:
        return set()
    upper = text_val.upper()
    return {fam for fam, keywords in _CARRIER_FAMILY_KEYWORDS.items()
            if any(kw in upper for kw in keywords)}


def _npanxx_from_lrn(lrn):
    """Python port of _npanxx_from_lrn() in gui/modules/enhanced_cdr/routes.py."""
    if not lrn:
        return None
    if lrn.startswith('+1'):
        return lrn[2:8]
    if lrn.startswith('1') and len(lrn) == 12:
        return lrn[1:7]
    if len(lrn) >= 6:
        return lrn[:6]
    return None


def _call_ids_with_live_flags_and_fetch():
    """Trigger set for _archive_verified_quality_flags(): every call_id that
    currently has a live (non-manual) dsip_lcr_carrier_quality row AND has had
    its STIR/SHAKEN cert fetched at all (any timing). Re-queried fresh every
    run instead of tracking "already checked" state -- once a call_id's flags
    are archived it naturally drops out of this query, so there's no separate
    bookkeeping to go stale. Deliberately NOT restricted to lookup_state='hit'
    (see _archive_verified_quality_flags's docstring for why)."""
    return [r[0] for r in _query(
        "SELECT DISTINCT q.call_id FROM dsip_lcr_carrier_quality q "
        "JOIN dsip_stirshaken_verification v ON v.call_id = q.call_id "
        "WHERE q.reason_code != 'manual' AND v.fetched = 1"
    )]


def _archive_verified_quality_flags(call_ids):
    """A cert fetch only proves the recipient carrier verified this call if the
    fetcher actually WAS the recipient carrier -- confirmed 2026-10-14 that most
    fetches on this box are unrelated third parties (robocall-scoring/analytics
    third-party verification vendors, or a carrier re-fetching its own
    just-signed cert) rather than the destination network itself. Archiving on
    any fetch alone would have cleared real quality flags on exactly the traffic
    most worth scrutinizing (e.g. 382's repeated media_ip_mismatch to T-Mobile
    numbers, "verified" only by a verification vendor or 382 itself, never by T-Mobile).

    So this requires the same confirmation getSSBestFetch()'s star badge
    requires: the fetch IP's ASN/org (dsip_ip_intel, dsip_asn_overrides) must
    share a carrier family (_CARRIER_FAMILY_KEYWORDS) with the flagged row's
    own LRN's NPANXX carrier (dsip_npanxx_carrier). A call_id with no resolvable
    destination carrier, or no fetch matching it, is left alone.

    Checks EVERY fetch ever recorded for the call, not just a prompt one --
    confirmed 2026-10-26 that restricting this to lookup_state='hit' (fetched
    within PROMPT_WINDOW_S) missed calls the Enhanced CDRs star badge already
    shows as destination-carrier-verified, since getSSBestFetch() never checks
    promptness either. That mismatch was specifically why early_disconnect kept
    showing live on calls that already displayed a star: this function only
    used to look for a *prompt* match, while the star only needs *any* match --
    a short early_disconnect call can be long over before a slightly-delayed but
    still-genuine destination-carrier fetch lands.

    'manual' rows are left alone -- those reflect an explicit admin decision,
    not an automated heuristic, and the same convention kamailio.cfg's own
    archiving blocks already follow (reason_code='manual' is never touched)."""
    if not call_ids:
        return
    for chunk in _chunks(sorted(set(call_ids)), CHUNK_SIZE):
        id_list = ", ".join(_q(c) for c in chunk)
        matched = _query(
            "SELECT call_id, reason_code, lrn FROM dsip_lcr_carrier_quality "
            f"WHERE call_id IN ({id_list}) AND reason_code != 'manual'"
        )
        if not matched:
            continue

        npx_by_lrn = {lrn: _npanxx_from_lrn(lrn) for _, _, lrn in matched}
        npx_set = {v for v in npx_by_lrn.values() if v}
        company_by_npx = {}
        if npx_set:
            nph = ", ".join(_q(v) for v in npx_set)
            company_by_npx = dict(_query(
                f"SELECT npanxx, company FROM dsip_npanxx_carrier WHERE npanxx IN ({nph})"
            ))
        dest_families_by_lrn = {
            lrn: _carrier_families(company_by_npx.get(npx)) for lrn, npx in npx_by_lrn.items()
        }

        # Every fetch on every branch of these calls, regardless of timing or
        # lookup_state -- not just the earliest-recorded one, and not just a
        # prompt ('hit') one. Mirrors getSSBestFetch()'s reasoning exactly: the
        # first fetch is a coin flip among branches/verifiers and can be the
        # wrong one even when a later fetch on the same call really is the
        # destination carrier's own lookup, and the star badge itself never
        # checks promptness -- only whether a matching fetch happened at all.
        fetch_rows = _query(
            "SELECT v.call_id, f.fetch_ip FROM dsip_stirshaken_verification v "
            "JOIN dsip_stirshaken_fetches f ON f.token = v.token "
            f"WHERE v.call_id IN ({id_list})"
        )
        ips = {ip for _, ip in fetch_rows}
        ip_org = {}
        if ips:
            iph = ", ".join(_q(ip) for ip in ips)
            for ip, org, isp in _query(
                f"SELECT ip_addr, org, isp FROM dsip_ip_intel WHERE ip_addr IN ({iph})"
            ):
                ip_org[ip] = f"{org or ''} {isp or ''}"
            override_rows = _query("SELECT ip_addr, override FROM dsip_asn_overrides")
            for ip, override in _match_asn_overrides(ips, override_rows).items():
                ip_org[ip] = f"{ip_org.get(ip, '')} {override or ''}"
        fetch_ips_by_call = {}
        for call_id, ip in fetch_rows:
            fetch_ips_by_call.setdefault(call_id, set()).add(ip)

        confirmed_ids = set()
        for call_id, reason_code, lrn in matched:
            dest_families = dest_families_by_lrn.get(lrn)
            if not dest_families:
                continue  # destination carrier unresolvable -- can't confirm, leave the flag live
            if any(_carrier_families(ip_org.get(ip)) & dest_families
                   for ip in fetch_ips_by_call.get(call_id, ())):
                confirmed_ids.add(call_id)
                _log(f"QUALITY FLAG CLEARED (destination carrier verified) "
                     f"call_id={call_id} reason_code={reason_code} lrn={lrn}")

        if not confirmed_ids:
            continue
        cid_list = ", ".join(_q(c) for c in sorted(confirmed_ids))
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
            WHERE call_id IN ({cid_list}) AND reason_code != 'manual';
            DELETE FROM dsip_lcr_carrier_quality
            WHERE call_id IN ({cid_list}) AND reason_code != 'manual';
            COMMIT;
        """)


def _chunks(seq, size):
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def _safe_root_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != STATE_OWNER_UID or st.st_mode & 0o022:
        raise RuntimeError(f"{path} is not a root-owned directory closed to others; refusing to lock there")
    return path


def _lock(mode):
    d = _safe_root_dir(LOCK_DIR)
    fd = os.open(os.path.join(d, LOCK_NAME.format(mode=mode)),
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


# ---------------------------------------------------------------------------
# evaluate / backfill
# ---------------------------------------------------------------------------

def _gateway_carriers():
    """gateway host (as it appears in [STIRSHAKEN_SIGN] gw=) -> dsip_lcr_carriers.id"""
    rows = _query(
        "SELECT SUBSTRING_INDEX(g.address, ':', 1), c.id FROM dr_gateways g "
        "JOIN dsip_lcr_carriers c ON c.gwgroupid = "
        "SUBSTRING_INDEX(SUBSTRING_INDEX(g.description, 'gwgroup:', -1), ',', 1) "
        "WHERE g.description LIKE '%gwgroup:%'"
    )
    return {r[0]: int(r[1]) for r in rows}


def _ocns(dest_tns):
    out = {}
    keys = {}
    for tn in dest_tns:
        if not tn:
            continue
        digits = tn.lstrip("+")
        keys["+" + (digits if len(digits) != 10 else "1" + digits)] = tn
    for chunk in _chunks(sorted(keys), CHUNK_SIZE):
        for tn_key, ocn in _query(
            "SELECT tn, ocn FROM dsip_lcr_lrn_cache WHERE tn IN (" + ", ".join(_q(k) for k in chunk) + ")"
        ):
            out[keys[tn_key]] = ocn or ""
    return out


def _route_watch():
    """(carrier_id, ocn) -> True if a miss on that route is an anomaly."""
    watch = {}
    for cid, ocn, status, override in _query(
        "SELECT carrier_id, ocn, status, override FROM dsip_stirshaken_route_profile"
    ):
        if override == "ignore":
            continue
        if override == "whitelist" or status in ("whitelisted", "degraded"):
            watch[(int(cid), ocn)] = True
    return watch


def _collapsed_buckets(lo, hi, gw_carrier, watch):
    """10-minute signed_at buckets in [lo, hi] where the routes that normally
    get looked up all stopped at once. Only watched routes count (any route
    with a real OCN during backfill, before a watch list exists): quiet
    buckets are otherwise dominated by OCN-0 calls -- unknown/invalid numbers
    sprayed across every carrier on failover -- which never get looked up and
    falsely trip a whole-traffic rate. Computed from fetched/fetch_delay_ms so
    rows not evaluated yet count too."""
    rows = _query(
        "SELECT LEFT(DATE_FORMAT(signed_at, '%Y-%m-%d %H:%i'), 15), call_id, gw, dest_tn, "
        f"fetched = 1 AND fetch_delay_ms <= {PROMPT_WINDOW_S * 1000} "
        "FROM dsip_stirshaken_verification "
        f"WHERE signed_at >= {_q(lo)} AND signed_at <= {_q(hi)}"
    )
    ocn_map = _ocns({r[3] for r in rows})
    tally = {}
    for bucket, call_id, gw, dest_tn, hit in rows:
        carrier_id, ocn = gw_carrier.get(gw), ocn_map.get(dest_tn)
        if carrier_id is None or ocn in (None, "", "0"):
            continue
        if watch and not watch.get((carrier_id, ocn)):
            continue
        t = tally.setdefault(bucket, [0, 0, set()])
        t[0] += 1
        t[1] += hit == "1"
        t[2].add(call_id)
    # Minimum is distinct CALLS, not branches: in a quiet bucket a single call
    # failing over across all six carriers is six branches and can look like
    # a collapse on its own. A real outage hits many separate calls.
    return {b for b, (n, hits, calls) in tally.items()
            if len(calls) >= COLLAPSE_BUCKET_MIN_N and hits / n < COLLAPSE_RATE}


def _self_fetcher_ips():
    """dsip_lcr_carriers.id -> set of that carrier's own fetch IPs."""
    if not SELF_FETCHERS:
        return {}
    names = ", ".join(_q(n) for n in SELF_FETCHERS)
    return {int(cid): SELF_FETCHERS[name]
            for cid, name in _query(f"SELECT id, name FROM dsip_lcr_carriers WHERE name IN ({names})")}


def _tokens_with_other_prompt_fetch(tokens_by_carrier, self_ips):
    """Of the given tokens, those with at least one prompt fetch from an IP that
    is NOT their carrier's own. Plain SELECT -- no locks on the ingest's table."""
    out = set()
    for carrier_id, tokens in tokens_by_carrier.items():
        own = ", ".join(_q(ip) for ip in sorted(self_ips[carrier_id]))
        for chunk in _chunks(sorted(tokens), CHUNK_SIZE):
            for (token,) in _query(
                "SELECT DISTINCT v.token FROM dsip_stirshaken_verification v "
                "JOIN dsip_stirshaken_fetches f ON f.token = v.token "
                f"AND f.fetch_at <= v.signed_at + INTERVAL {PROMPT_WINDOW_S} SECOND "
                f"WHERE v.token IN ({', '.join(_q(t) for t in chunk)}) AND f.fetch_ip NOT IN ({own})"
            ):
                out.add(token)
    return out


def _evaluate(where, flag_anomalies):
    rows = _query(
        "SELECT call_id, token, gw, dest_tn, DATE_FORMAT(signed_at, '%Y-%m-%d %H:%i:%s'), "
        "fetched, fetch_delay_ms FROM dsip_stirshaken_verification "
        f"WHERE lookup_state IS NULL AND {where} ORDER BY signed_at LIMIT {EVAL_BATCH}"
    )
    if not rows:
        return 0, {}

    gw_carrier = _gateway_carriers()
    ocn_map = _ocns({r[3] for r in rows})
    watch = _route_watch() if flag_anomalies else {}
    collapsed = _collapsed_buckets(rows[0][4][:15] + "0:00", rows[-1][4], gw_carrier, watch)

    self_ips = _self_fetcher_ips()
    to_check = {}
    for call_id, token, gw, dest_tn, signed_at, fetched, delay_ms in rows:
        if gw_carrier.get(gw) in self_ips and fetched == "1" and delay_ms is not None \
                and int(delay_ms) <= PROMPT_WINDOW_S * 1000:
            to_check.setdefault(gw_carrier[gw], set()).add(token)
    other = _tokens_with_other_prompt_fetch(to_check, self_ips) if to_check else set()

    counts = {"hit": 0, "miss": 0, "anomaly": 0, "excluded": 0}
    stmts = []
    for call_id, token, gw, dest_tn, signed_at, fetched, delay_ms in rows:
        carrier_id = gw_carrier.get(gw)
        ocn = ocn_map.get(dest_tn)
        hit = fetched == "1" and delay_ms is not None and int(delay_ms) <= PROMPT_WINDOW_S * 1000
        if hit and carrier_id in self_ips and token not in other:
            hit = False   # only the carrier itself looked it up
        if hit:
            state = "hit"
        elif signed_at[:15] in collapsed:
            state = "excluded"
        elif carrier_id is not None and ocn and watch.get((carrier_id, ocn)):
            state = "anomaly"
            _log(f"ANOMALY no cert lookup on whitelisted route: call_id={call_id} token={token} "
                 f"carrier_id={carrier_id} ocn={ocn} gw={gw} dest={dest_tn} signed_at={signed_at}")
        else:
            state = "miss"
        counts[state] += 1
        stmts.append(
            "UPDATE dsip_stirshaken_verification SET "
            f"carrier_id={_q(carrier_id)}, ocn={_q(ocn)}, lookup_state={_q(state)} "
            f"WHERE call_id={_q(call_id)} AND token={_q(token)} AND lookup_state IS NULL;"
        )

    # Short transactions keyed by PK so the ingest's own UPDATEs on this table
    # never wait on us for long (and retried if InnoDB picks us as a deadlock
    # victim -- see _run_updates).
    _run_updates(stmts)

    return len(rows), counts


def _ocn_families(ocns):
    """OCN -> carrier families of its company (dsip_npanxx_carrier; one OCN's
    rows differ only by state suffix, e.g. 'CELLCO ... - NJ' vs '- NY')."""
    ocns = sorted({o for o in ocns if o and o != "0"})
    out = {}
    for chunk in _chunks(ocns, CHUNK_SIZE):
        for ocn, company in _query(
            "SELECT ocn, MAX(company) FROM dsip_npanxx_carrier WHERE ocn IN ("
            + ", ".join(_q(o) for o in chunk) + ") GROUP BY ocn"
        ):
            out[ocn] = _carrier_families(company)
    return out


def _ip_identity(ips):
    """fetch IP -> "org isp override" text, for IPs that have intel or an
    override. IPs absent from the result are not identified yet."""
    out = {}
    ips = sorted(ips)
    for chunk in _chunks(ips, CHUNK_SIZE):
        iph = ", ".join(_q(ip) for ip in chunk)
        for ip, org, isp in _query(
            f"SELECT ip_addr, org, isp FROM dsip_ip_intel WHERE ip_addr IN ({iph})"
        ):
            out[ip] = f"{org or ''} {isp or ''}"
    override_rows = _query("SELECT ip_addr, override FROM dsip_asn_overrides")
    for ip, override in _match_asn_overrides(ips, override_rows).items():
        out[ip] = f"{out.get(ip, '')} {override or ''}"
    return out


def _dest_watch():
    watch = {}
    for cid, ocn, dest_watch, override in _query(
        "SELECT carrier_id, ocn, dest_watch, override FROM dsip_stirshaken_route_profile"
    ):
        if dest_watch == "1" and override != "ignore":
            watch[(int(cid), ocn)] = True
    return watch


def _evaluate_dest(where, flag_missing):
    """Second pass, over rows lookup_state has already settled: did the
    destination carrier itself look the cert up? See the module docstring."""
    rows = _query(
        "SELECT call_id, token, carrier_id, ocn, lookup_state, "
        "DATE_FORMAT(signed_at, '%Y-%m-%d %H:%i:%s'), "
        f"signed_at >= NOW() - INTERVAL {INTEL_WAIT_MIN} MINUTE "
        "FROM dsip_stirshaken_verification "
        f"WHERE dest_state IS NULL AND lookup_state IS NOT NULL AND {where} "
        f"ORDER BY signed_at LIMIT {EVAL_BATCH}"
    )
    if not rows:
        return 0, {}

    fams = _ocn_families({r[3] for r in rows})
    prompt_ips = {}
    hit_tokens = sorted({r[1] for r in rows if r[4] == "hit"})
    for chunk in _chunks(hit_tokens, CHUNK_SIZE):
        for call_id, token, ip in _query(
            "SELECT v.call_id, v.token, f.fetch_ip FROM dsip_stirshaken_verification v "
            "JOIN dsip_stirshaken_fetches f ON f.token = v.token "
            f"AND f.fetch_at <= v.signed_at + INTERVAL {PROMPT_WINDOW_S} SECOND "
            "WHERE v.token IN (" + ", ".join(_q(t) for t in chunk) + ")"
        ):
            prompt_ips.setdefault((call_id, token), set()).add(ip)
    ident = _ip_identity({ip for s in prompt_ips.values() for ip in s})
    watch = _dest_watch() if flag_missing else {}

    counts = {"verified": 0, "unverified": 0, "missing": 0, "na": 0, "waiting": 0}
    stmts = []
    for call_id, token, carrier_id, ocn, lookup_state, signed_at, young in rows:
        dest = fams.get(ocn) if ocn else None
        if lookup_state == "excluded" or carrier_id is None or not dest:
            state = "na"
        else:
            ips = prompt_ips.get((call_id, token), set())
            if any(_carrier_families(ident.get(ip)) & dest for ip in ips):
                state = "verified"
            elif young == "1" and any(ip not in ident for ip in ips):
                counts["waiting"] += 1
                continue  # an unidentified fetcher might be the destination
            elif watch.get((int(carrier_id), ocn)):
                state = "missing"
                _log(f"DEST NOT VERIFIED on dest-whitelisted route: call_id={call_id} token={token} "
                     f"carrier_id={carrier_id} ocn={ocn} dest={','.join(sorted(dest))} "
                     f"lookup={lookup_state} fetchers={','.join(sorted(ips)) or '-'} signed_at={signed_at}")
            else:
                state = "unverified"
        counts[state] += 1
        stmts.append(
            f"UPDATE dsip_stirshaken_verification SET dest_state={_q(state)} "
            f"WHERE call_id={_q(call_id)} AND token={_q(token)} AND dest_state IS NULL;"
        )
    _run_updates(stmts)
    return len(rows), counts


def _ingest_saved_at():
    """Save time of the ingest state, from the FIRST location that has a file
    (newest location first), or None. Older locations are never consulted
    once a newer one exists, and the file must be a regular file owned by
    root and not writable by others: /var/lib/dsiprouter is writable by the
    dsiprouter user on some hosts, who must not be able to fake freshness."""
    for path in INGEST_STATE_FILES:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode) or st.st_uid != STATE_OWNER_UID or st.st_mode & 0o022:
            _log(f"ingest state {path} is not a root-owned regular file; ignoring it")
            return None
        return st.st_mtime
    return None


def evaluate():
    ingest_at = _ingest_saved_at()
    if ingest_at is None:
        _log("ingest state file missing; skipping")
        return
    now = time.time()
    if now - ingest_at > INGEST_STALE_S:
        # Ingest stalled: unevaluated rows simply wait (up to EVAL_LOOKBACK_H).
        _log(f"ingest last saved {int(now - ingest_at)}s ago; skipping")
        return
    cutoff = datetime.fromtimestamp(ingest_at - PROMPT_WINDOW_S - INGEST_SLACK_S)
    n, counts = _evaluate(
        f"signed_at >= NOW() - INTERVAL {EVAL_LOOKBACK_H} HOUR "
        f"AND signed_at <= {_q(cutoff.strftime('%Y-%m-%d %H:%M:%S'))}",
        flag_anomalies=True,
    )
    if counts.get("anomaly") or counts.get("excluded"):
        _log(f"evaluated {n}: {counts}")

    n, counts = _evaluate_dest(
        f"signed_at >= NOW() - INTERVAL {EVAL_LOOKBACK_H} HOUR", flag_missing=True)
    if counts.get("missing"):
        _log(f"dest-evaluated {n}: {counts}")

    # Decoupled from lookup_state entirely -- re-scans every live (non-manual)
    # quality flag whose call has had its cert fetched at all, every run, so a
    # flag that was written before its call's only matching fetch landed (the
    # common case for a short early_disconnect call, which can be over before
    # a slightly-delayed fetch arrives) still gets caught on the very next tick
    # after that fetch shows up, not just once at the hit/miss/anomaly moment.
    _archive_verified_quality_flags(_call_ids_with_live_flags_and_fetch())


def backfill(days):
    total = 0
    while True:
        n, counts = _evaluate(
            f"signed_at >= NOW() - INTERVAL {int(days)} DAY "
            f"AND signed_at <= NOW() - INTERVAL {EVAL_LOOKBACK_H} HOUR",
            flag_anomalies=False,
        )
        if not n:
            break
        total += n
        _log(f"backfill batch {n}: {counts}")
    _log(f"backfill done: {total} rows")
    total = 0
    while True:
        n, counts = _evaluate_dest(
            f"signed_at >= NOW() - INTERVAL {int(days)} DAY "
            f"AND signed_at <= NOW() - INTERVAL {EVAL_LOOKBACK_H} HOUR",
            flag_missing=False,
        )
        if not n:
            break
        total += n
        _log(f"dest backfill batch {n}: {counts}")
    _log(f"dest backfill done: {total} rows")


def reclassify_self(days, dry_run):
    """hit -> miss for branches in the last `days` whose only prompt fetches came
    from their own carrier (SELF_FETCHERS). Becomes 'miss', never 'anomaly' --
    same rule as backfill: no retroactive per-call flags."""
    self_ips = _self_fetcher_ips()
    if not self_ips:
        _log("reclassify-self: no SELF_FETCHERS carriers found")
        return
    ids = ", ".join(str(c) for c in self_ips)
    rows = _query(
        "SELECT call_id, token, carrier_id FROM dsip_stirshaken_verification "
        f"WHERE lookup_state = 'hit' AND carrier_id IN ({ids}) "
        f"AND signed_at >= NOW() - INTERVAL {int(days)} DAY"
    )
    by_carrier = {}
    for call_id, token, carrier_id in rows:
        by_carrier.setdefault(int(carrier_id), set()).add(token)
    other = _tokens_with_other_prompt_fetch(by_carrier, self_ips)
    flip = [(c, t) for c, t, _ in rows if t not in other]
    _log(f"reclassify-self{' (dry run)' if dry_run else ''}: {len(rows)} hits on carriers "
         f"{sorted(self_ips)} in {days}d, {len(flip)} were only the carrier's own fetch -> miss")
    if dry_run or not flip:
        return
    _run_updates([
        "UPDATE dsip_stirshaken_verification SET lookup_state = 'miss' "
        f"WHERE call_id = {_q(c)} AND token = {_q(t)} AND lookup_state = 'hit';"
        for c, t in flip
    ])
    _log(f"reclassify-self: updated {len(flip)} rows")


# ---------------------------------------------------------------------------
# rebuild
# ---------------------------------------------------------------------------

def _binom_tail(n, k, p):
    """P(X >= k) for X ~ Binomial(n, p)."""
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    lp, lq = math.log(p), math.log1p(-p)
    total = 0.0
    for i in range(k, n + 1):
        total += math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
                          + i * lp + (n - i) * lq)
    return min(1.0, total)


def _classify(n, hits, recent_n, recent_hits, prev):
    if n < MIN_BRANCHES:
        return "learning"
    rate = hits / n
    was_listed = prev in ("whitelisted", "degraded")

    base_n, base_hits = n - recent_n, hits - recent_hits
    if base_n >= MIN_BRANCHES:
        base_rate = base_hits / base_n
        if base_rate >= WHITELIST_RATE or (was_listed and base_rate >= WHITELIST_KEEP_RATE):
            misses = recent_n - recent_hits
            q = max(1.0 - base_rate, MISS_RATE_FLOOR)
            if misses >= DEGRADED_MIN_MISSES and _binom_tail(recent_n, misses, q) < DEGRADED_P:
                return "degraded"

    if rate >= WHITELIST_RATE or (was_listed and rate >= WHITELIST_KEEP_RATE):
        return "whitelisted"
    if rate < NEVER_RATE:
        return "never"
    return "inconsistent"


def _classify_dest(n, hits, recent_n, recent_hits, prev_status, prev_watch):
    """-> (dest_status, dest_watch). Unlike _classify(), 'degraded' fires
    against ANY meaningful baseline (>= DEST_DEGRADE_FLOOR): few routes'
    destinations verify >= 97% of calls, but a big route dropping from 87% to
    40% is exactly "the destination stopped seeing our Identity". Per-call
    flags (dest_watch) stay limited to routes whose baseline -- excluding the
    recent window, so a route keeps flagging while it degrades -- is at
    whitelist level."""
    if n < MIN_BRANCHES:
        return "learning", False
    rate = hits / n
    base_n, base_hits = n - recent_n, hits - recent_hits
    base_rate = base_hits / base_n if base_n else 0.0

    watch = base_n >= MIN_BRANCHES and (
        base_rate >= WHITELIST_RATE or (prev_watch and base_rate >= WHITELIST_KEEP_RATE))

    if base_n >= MIN_BRANCHES and base_rate >= DEST_DEGRADE_FLOOR:
        misses = recent_n - recent_hits
        q = max(1.0 - base_rate, MISS_RATE_FLOOR)
        if misses >= DEGRADED_MIN_MISSES and _binom_tail(recent_n, misses, q) < DEGRADED_P:
            return "degraded", watch

    was_listed = prev_status in ("whitelisted", "degraded")
    if rate >= WHITELIST_RATE or (was_listed and rate >= WHITELIST_KEEP_RATE):
        return "whitelisted", watch
    if rate < NEVER_RATE:
        return "never", watch
    return "inconsistent", watch


def _rebuild_dest():
    stats = _query(f"""
        SELECT carrier_id, ocn, COUNT(*),
               SUM(dest_state = 'verified'),
               SUM(signed_at >= NOW() - INTERVAL {RECENT_HOURS} HOUR),
               SUM(dest_state = 'verified' AND signed_at >= NOW() - INTERVAL {RECENT_HOURS} HOUR),
               DATE_FORMAT(MAX(IF(dest_state = 'missing', signed_at, NULL)), '%Y-%m-%d %H:%i:%s')
        FROM dsip_stirshaken_verification
        WHERE signed_at >= NOW() - INTERVAL {PROFILE_DAYS} DAY
          AND dest_state IN ('verified', 'unverified', 'missing')
          AND carrier_id IS NOT NULL AND ocn NOT IN ('', '0')
        GROUP BY carrier_id, ocn
    """)
    prev = {(r[0], r[1]): (r[2], r[3] == "1") for r in _query(
        "SELECT carrier_id, ocn, dest_status, dest_watch FROM dsip_stirshaken_route_profile")}
    fams = _ocn_families({r[1] for r in prev} | {r[1] for r in stats})

    stmts = []
    seen = set()
    for cid, ocn, n, hits, rn, rh, last_missing in stats:
        key = (cid, ocn)
        if key not in prev:
            continue  # rebuild() creates profile rows; picked up next run
        seen.add(key)
        n, hits, rn, rh = int(n), int(hits or 0), int(rn or 0), int(rh or 0)
        old, old_watch = prev[key]
        status, watch = _classify_dest(n, hits, rn, rh, old, old_watch)
        if old != status and not {"learning", "na"} & {old, status}:
            _log(f"ROUTE DEST STATUS carrier_id={cid} ocn={ocn}: {old} -> {status} "
                 f"(14d {hits}/{n}, last {RECENT_HOURS}h {rh}/{rn})")
        stmts.append(
            "UPDATE dsip_stirshaken_route_profile SET "
            f"dest_family={_q(','.join(sorted(fams.get(ocn) or ())) or None)}, "
            f"dest_branches={n}, dest_hits={hits}, dest_recent_branches={rn}, dest_recent_hits={rh}, "
            f"dest_status_since=IF(dest_status = {_q(status)} AND dest_status_since IS NOT NULL, "
            f"dest_status_since, NOW()), "
            f"dest_status={_q(status)}, dest_watch={int(watch)}, "
            f"last_dest_missing_at={_q(last_missing)} "
            f"WHERE carrier_id={_q(cid)} AND ocn={_q(ocn)};"
        )
    # No evaluable destination traffic in the window: 'na' (no family) or
    # back to learning, stats zeroed.
    for key in set(prev) - seen:
        status = "learning" if fams.get(key[1]) else "na"
        stmts.append(
            "UPDATE dsip_stirshaken_route_profile SET "
            f"dest_family={_q(','.join(sorted(fams.get(key[1]) or ())) or None)}, "
            "dest_branches=0, dest_hits=0, dest_recent_branches=0, dest_recent_hits=0, dest_watch=0, "
            f"dest_status_since=IF(dest_status = {_q(status)} AND dest_status_since IS NOT NULL, "
            f"dest_status_since, NOW()), dest_status={_q(status)} "
            f"WHERE carrier_id={_q(key[0])} AND ocn={_q(key[1])};"
        )
    _run_updates(stmts)


def rebuild():
    stats = _query(f"""
        SELECT carrier_id, ocn, COUNT(*),
               SUM(lookup_state = 'hit'),
               SUM(signed_at >= NOW() - INTERVAL {RECENT_HOURS} HOUR),
               SUM(lookup_state = 'hit' AND signed_at >= NOW() - INTERVAL {RECENT_HOURS} HOUR),
               DATE_FORMAT(MAX(IF(lookup_state = 'hit', signed_at, NULL)), '%Y-%m-%d %H:%i:%s'),
               DATE_FORMAT(MAX(IF(lookup_state = 'anomaly', signed_at, NULL)), '%Y-%m-%d %H:%i:%s')
        FROM dsip_stirshaken_verification
        WHERE signed_at >= NOW() - INTERVAL {PROFILE_DAYS} DAY
          AND lookup_state IN ('hit', 'miss', 'anomaly')
          AND carrier_id IS NOT NULL AND ocn NOT IN ('', '0')
        GROUP BY carrier_id, ocn
    """)

    fetchers = {}
    for cid, ocn, ip, n in _query(f"""
        SELECT v.carrier_id, v.ocn, f.fetch_ip, COUNT(DISTINCT v.token) n
        FROM dsip_stirshaken_verification v
        JOIN dsip_stirshaken_fetches f
          ON f.token = v.token AND f.fetch_at <= v.signed_at + INTERVAL {PROMPT_WINDOW_S} SECOND
        WHERE v.signed_at >= NOW() - INTERVAL {PROFILE_DAYS} DAY
          AND v.lookup_state = 'hit' AND v.carrier_id IS NOT NULL AND v.ocn NOT IN ('', '0')
        GROUP BY v.carrier_id, v.ocn, f.fetch_ip
    """, timeout=300):
        fetchers.setdefault((cid, ocn), []).append((int(n), ip))

    prev = {(r[0], r[1]): r[2] for r in _query(
        "SELECT carrier_id, ocn, status FROM dsip_stirshaken_route_profile")}

    stmts = []
    seen = set()
    for cid, ocn, n, hits, rn, rh, last_hit, last_anom in stats:
        key = (cid, ocn)
        seen.add(key)
        n, hits, rn, rh = int(n), int(hits or 0), int(rn or 0), int(rh or 0)
        old = prev.get(key)
        status = _classify(n, hits, rn, rh, old)
        if old is not None and old != status and "learning" not in (old, status):
            _log(f"ROUTE STATUS carrier_id={cid} ocn={ocn}: {old} -> {status} "
                 f"(14d {hits}/{n}, last {RECENT_HOURS}h {rh}/{rn})")
        top = sorted(fetchers.get(key, []), reverse=True)[:TOP_FETCHERS]
        top_s = ",".join(f"{ip}:{c}" for c, ip in top)
        stmts.append(
            "INSERT INTO dsip_stirshaken_route_profile "
            "(carrier_id, ocn, branches, hits, recent_branches, recent_hits, status, status_since, "
            "last_hit_at, last_anomaly_at, top_fetchers) VALUES "
            f"({_q(cid)}, {_q(ocn)}, {n}, {hits}, {rn}, {rh}, {_q(status)}, NOW(), "
            f"{_q(last_hit)}, {_q(last_anom)}, {_q(top_s)}) "
            "ON DUPLICATE KEY UPDATE "
            "status_since = IF(status = VALUES(status), status_since, NOW()), "
            "status = VALUES(status), branches = VALUES(branches), hits = VALUES(hits), "
            "recent_branches = VALUES(recent_branches), recent_hits = VALUES(recent_hits), "
            "last_hit_at = VALUES(last_hit_at), last_anomaly_at = VALUES(last_anomaly_at), "
            "top_fetchers = VALUES(top_fetchers);"
        )
    # Routes with no traffic left in the window go back to learning (stats
    # zeroed) rather than being deleted, so a manual override is kept.
    for key in set(prev) - seen:
        stmts.append(
            "UPDATE dsip_stirshaken_route_profile SET branches=0, hits=0, recent_branches=0, "
            "recent_hits=0, top_fetchers='', "
            "status_since = IF(status = 'learning', status_since, NOW()), status='learning' "
            f"WHERE carrier_id={_q(key[0])} AND ocn={_q(key[1])};"
        )
    _run_updates(stmts)

    _rebuild_dest()


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode not in ("evaluate", "rebuild", "backfill", "reclassify-self"):
        sys.stderr.write("usage: stirshaken_route_monitor.py evaluate|rebuild|backfill [days]"
                         "|reclassify-self [days] [--dry-run]\n")
        sys.exit(2)
    lock_fd = _lock(mode)
    if lock_fd is None:
        return  # previous run of this mode still going
    try:
        if mode == "evaluate":
            evaluate()
        elif mode == "rebuild":
            rebuild()
        elif mode == "reclassify-self":
            days = next((int(a) for a in sys.argv[2:] if a.isdigit()), PROFILE_DAYS)
            reclassify_self(days, "--dry-run" in sys.argv[2:])
        else:
            backfill(int(sys.argv[2]) if len(sys.argv) > 2 else 21)
    except (subprocess.TimeoutExpired, RuntimeError) as ex:
        _log(f"ERROR {ex}")
        sys.exit(1)


if __name__ == "__main__":
    main()
