import sys, json, re, ipaddress, time, threading, csv, io, math, socket
import requests as _http_requests
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from flask import Blueprint, render_template, redirect, url_for, session, request, jsonify, Response
from werkzeug import exceptions as http_exceptions
from sqlalchemy.sql import text
from shared import debugException, debugEndpoint, showError, strFieldsToDict, forkRoleCheck
from database import startSession, DummySession
from modules.api.licensemanager.functions import getLicenseStatus
from modules.enhanced_cdr.query_budget import BudgetedSession, budget_seconds, is_budget_error, budget_message
import settings

enhanced_cdr = Blueprint('enhanced_cdr', __name__)


# GETs that need a write role (see _require_role)
ENHANCED_CDR_WRITE_PREFIXES = (
    '/enhanced-cdrs/api/recording', '/enhanced-cdrs/api/recordings',
    '/enhanced-cdrs/media-labels/suggest', '/enhanced-cdrs/asn-overrides/suggest',
)


@enhanced_cdr.before_request
def _require_role():
    """Reads for any login; label, override, decline-log and FAS changes need a write role.
    The CDR and filter-value queries read with POST. Recordings (presigned
    URLs) and the label suggestions (outbound ip-api and reverse DNS
    lookups) need a write role."""
    return forkRoleCheck(read_endpoints=('enhanced_cdr.getEnhancedCDRS', 'enhanced_cdr.getCdrFilterValues'),
                         write_prefixes=ENHANCED_CDR_WRITE_PREFIXES)

_lrn_carrier_cache = {}   # npanxx (6-digit str) → dict or None (None = lookup failed)

_ip_intel_cache = {}      # bare IP string → dict (asn/org/isp/rdns) or None (lookup failed)

# Carrier "family" keyword groups for matching a destination carrier's LRN/NPANXX
# company name (e.g. "NEW CINGULAR WIRELESS PCS, LLC") against a cert-fetch IP's
# ASN/org string (e.g. "AT&T Enterprises, LLC") -- these two data sources never
# use the same literal company name, so exact-string matching never fires.
_CARRIER_FAMILY_KEYWORDS = {
    # TCG (Teleport Communications Group) has been AT&T's CLEC arm since 1998.
    'ATT':      ['AT&T', 'CINGULAR', 'SBC ', 'NEW CINGULAR', 'TELEPORT COMMUNICATIONS'],
    # MCI was acquired by Verizon in 2006 -- TelcoData still returns the
    # legacy legal entity name "MCIMETRO ACCESS TRANSMISSION SERVICES LLC"
    # for OCNs under that umbrella, and Verizon's own ASN org strings
    # (e.g. AS701/AS702) often still read "MCI Communications Services,
    # Inc. d/b/a Verizon Business" -- so 'MCI' belongs in this family on
    # both the destination-carrier side and the fetch-IP side.
    'VERIZON':  ['VERIZON', 'CELLCO', 'MCI'],
    # Level 3 Communications was acquired by CenturyLink in 2017, rebranded
    # Lumen Technologies in 2020. TelcoData still returns the pre-merger
    # "LEVEL 3 COMMUNICATIONS, LLC" for some OCNs and "CENTURYLINK
    # COMMUNICATIONS, LLC" for others -- same underlying network either way.
    # Qwest was acquired by CenturyLink in 2011 (OCN 9638 "QWEST CORPORATION").
    'LUMEN':    ['LEVEL 3', 'LEVEL3', 'CENTURYLINK', 'LUMEN', 'QWEST'],
    # Aerial Communications and Powertel were folded into VoiceStream, now
    # T-Mobile; their OCNs (6701, 7473, 7474) still carry the old names, and
    # T-Mobile's verifiers fetch 95-100% of calls to them.
    'TMOBILE':  ['T-MOBILE', 'T MOBILE', 'OMNIPOINT', 'METROPCS', 'METRO PCS',
                 'AERIAL COMMUNICATIONS', 'POWERTEL'],
    'SPRINT':   ['SPRINT'],
    'ONVOY':    ['ONVOY', 'INTELIQUENT'],
    # Deliberately NOT bare 'BANDWIDTH ' -- that matched "Zayo Bandwidth"
    # (AS17367, Zayo's wholesale capacity product, nothing to do with the
    # carrier), since "bandwidth" is also just an ordinary networking word.
    # The two keyword forms below are needed for the two different naming
    # conventions this gets compared against: the NPANXX/OCN carrier lookup
    # says "BANDWIDTH.COM CLEC, LLC" (destination side), while real
    # Bandwidth.com IPs (AS12130) show up in IP intel as "Bandwidth Inc." /
    # "Bandwidth Inc" -- no ".com" in sight there despite the company name
    # (fetch-IP side). Neither form matches "Zayo Bandwidth".
    'BANDWIDTH':['BANDWIDTH.COM', 'BANDWIDTH INC', 'BANDWIDTH, INC'],
    'USCELLULAR': ['US CELLULAR', 'UNITED STATES CELLULAR'],
    'COMCAST':  ['COMCAST'],
    # Time Warner Cable (incl. its Road Runner ISP brand, which is how TWC IPs
    # show up in IP intel) merged into Charter/Spectrum in 2016.
    'CHARTER':  ['CHARTER', 'SPECTRUM', 'TIME WARNER', 'TWC ', 'ROAD RUNNER'],
    'GOOGLE':   ['GOOGLE'],
    'BELLCANADA': ['BELL CANADA', 'BELL MOBILITY'],
    'TELUS':    ['TELUS'],
    # Fido is a Rogers brand.
    'ROGERS':   ['ROGERS', 'FIDO'],
}


def _parse_date_filter(raw, default):
    """Parse a 'YYYY-MM-DD' date-range-picker value, falling back to `default`
    for anything that isn't one -- blank (a cleared picker input still sends
    the key, just empty), or any other format the browser might hand back
    (locale-dependent autofill, manual typing, copy-paste). A malformed date
    from an HTML text field is user input, not a program invariant -- it must
    never be allowed to 500 the whole request the way a bare strptime() would.
    """
    if not raw:
        return default
    try:
        return datetime.strptime(raw, "%Y-%m-%d")
    except ValueError:
        return default


def _carrier_families(text_val):
    """Return the set of carrier-family keys whose keywords appear in text_val."""
    if not text_val:
        return set()
    upper = text_val.upper()
    return {fam for fam, keywords in _CARRIER_FAMILY_KEYWORDS.items()
            if any(kw in upper for kw in keywords)}

# Ratedeck in-process cache: {carrier_name: [(dest_code, intra_rate, inter_rate), ...]}
# Entries are sorted by dest_code length descending for longest-prefix matching.
_ratedeck_cache = None
_ratedeck_cache_ts = 0.0
_ratedeck_lock = threading.Lock()
_RATEDECK_TTL = 300.0  # seconds — reload at most once every 5 min

_ocn_rate_cache = None  # carrier -> {ocn: rate}; refreshed alongside _ratedeck_cache

# Billing-terms cache: {carrier_name: [(effective_date, initial_sec, subsequent_sec), ...]}
# sorted oldest-first, so a call's own call_start_time picks the latest row <= its date.
_billing_terms_cache = None
_billing_terms_cache_ts = 0.0
_billing_terms_lock = threading.Lock()
_BILLING_TERMS_TTL = 300.0


def _get_billing_terms(db):
    """Per-carrier billing-increment terms, effective-dated (dsip_carrier_billing_terms).

    Built 2026-10-23: Sinch (and per the carrier, likely 382/IDT) moved from a 6-second
    minimum/6-second increment to a 12-second minimum/6-second increment effective
    2026-11-01. The two cost-calculation sites in this file (_lookup_rate's caller, and
    the npanxx/carrier/lata cost-analysis query) used to hardcode 6/6 for every carrier --
    that constant was deliberately chosen to match IDT's billing (see the comment on the
    cost_helper_sql query below), which is exactly the assumption now going stale. A carrier
    with no row here (or none effective yet as of a given call's date) keeps the 6/6
    default, so this is additive -- nothing changes for carriers we haven't entered terms
    for, or for calls that happened before a carrier's effective_date.
    """
    global _billing_terms_cache, _billing_terms_cache_ts
    now = time.time()
    with _billing_terms_lock:
        if _billing_terms_cache is not None and now - _billing_terms_cache_ts < _BILLING_TERMS_TTL:
            return _billing_terms_cache
        rows = db.execute(text("""
            SELECT lc.name, t.effective_date, t.initial_increment_sec, t.subsequent_increment_sec
            FROM dsip_carrier_billing_terms t
            JOIN dsip_lcr_carriers lc ON lc.id = t.carrier_id
            ORDER BY lc.name, t.effective_date
        """)).all()
        terms = {}
        for name, eff, init, subs in rows:
            terms.setdefault(name, []).append((eff, init, subs))
        _billing_terms_cache = terms
        _billing_terms_cache_ts = now
        return terms


def _billed_seconds(terms, carrier, call_date, duration):
    """Billed seconds for one call, honoring whichever billing terms were in effect for
    `carrier` as of `call_date`. Defaults to the universal 6s-minimum/6s-increment
    behavior when the carrier has no terms on file, or none effective yet.
    `call_date` may be a datetime.date or datetime.datetime (call_start_time comes back
    as the latter from a DATETIME column) -- normalized to a plain date here, since
    Python refuses to compare date and datetime directly against effective_date (a DATE)."""
    if duration <= 0:
        return 0
    if hasattr(call_date, 'date'):
        call_date = call_date.date()
    initial, subsequent = 6, 6
    for eff, init, subs in terms.get(carrier) or ():
        if eff <= call_date:
            initial, subsequent = init, subs
        else:
            break
    if duration <= initial:
        return initial
    return initial + math.ceil((duration - initial) / subsequent) * subsequent


def _get_ratedeck(db):
    """Return the per-carrier ratedeck dict, refreshed at most every _RATEDECK_TTL seconds.

    Structure: {carrier_name: [(dest_code, intra_rate, inter_rate), ...]}
    Each carrier's list is sorted longest dest_code first for longest-prefix matching.

    Also refreshes _ocn_rate_cache (carrier -> {ocn: rate}) on the same TTL/lock so
    the two lookups never drift out of sync -- see _get_ocn_rates().
    """
    global _ratedeck_cache, _ratedeck_cache_ts, _ocn_rate_cache
    now = time.time()
    with _ratedeck_lock:
        if _ratedeck_cache is not None and now - _ratedeck_cache_ts < _RATEDECK_TTL:
            return _ratedeck_cache
        rows = db.execute(text("""
            SELECT lc.name, rd.dest_code, rd.intra_rate, rd.inter_rate
            FROM dsip_lcr_carriers lc
            JOIN dsip_lcr_ratedeck rd ON rd.carrier_id = lc.id AND rd.enabled = 1
            ORDER BY lc.name, LENGTH(rd.dest_code) DESC
        """)).all()
        deck = {}
        for carrier, dest_code, intra, inter in rows:
            if carrier not in deck:
                deck[carrier] = []
            deck[carrier].append((
                dest_code,
                float(intra) if intra is not None else None,
                float(inter) if inter is not None else None,
            ))

        # Carrier-specific OCN override rates -- same source/precedence as
        # getCarrierStats()'s ocn_rate_lookup: checked before NPANXX prefix match.
        ocn_rows = db.execute(text("""
            SELECT lc.name, o.ocn, o.rate
            FROM dsip_lcr_ocn_rates o
            JOIN dsip_lcr_carriers lc ON o.carrier_id = lc.id
            WHERE o.enabled = 1 AND o.match_type = 'ocn'
        """)).all()
        ocn_lookup = {}
        for carrier, ocn, rate in ocn_rows:
            ocn_lookup.setdefault(carrier, {})[ocn] = float(rate)

        _ratedeck_cache = deck
        _ocn_rate_cache = ocn_lookup
        _ratedeck_cache_ts = now
        return deck


def _get_ocn_rates(db):
    """Return the cached carrier -> {ocn: rate} override lookup, refreshed alongside
    the ratedeck (see _get_ratedeck)."""
    _get_ratedeck(db)
    return _ocn_rate_cache or {}


def _lookup_rate(deck, carrier, lrn, src_username, ocn=None, ocn_lookup=None):
    """Longest-prefix rate lookup against the cached ratedeck.

    Mirrors the SQL correlated subquery _RATE_SUBQ:
      - Strip leading '+' from lrn/src_username
      - Compare NPA (chars 2-4 of E.164, i.e. Python [1:4]) for intra/inter selection
      - Walk carrier's prefix list (longest first) until lrn starts with dest_code

    If `ocn` is given and matches a carrier-specific override in `ocn_lookup`, that
    rate wins outright (applies regardless of intra/inter, matching getCarrierStats()
    ._get_rate()'s precedence) before falling back to NPANXX prefix matching.

    Returns float rate-per-minute, or None if no carrier/LRN/prefix match.
    """
    if not carrier or not lrn:
        return None

    if ocn and ocn_lookup:
        override_rate = ocn_lookup.get(carrier, {}).get(ocn)
        if override_rate is not None:
            return override_rate

    carrier_rates = deck.get(carrier)
    if not carrier_rates:
        return None

    lrn_stripped = str(lrn).replace('+', '')
    src_stripped  = str(src_username).replace('+', '') if src_username else ''

    # SQL SUBSTRING(x, 2, 3) = Python x[1:4]
    lrn_npa = lrn_stripped[1:4] if len(lrn_stripped) >= 4 else ''
    src_npa  = src_stripped[1:4] if len(src_stripped)  >= 4 else ''
    is_intra = bool(lrn_npa and src_npa and lrn_npa == src_npa)

    for dest_code, intra_rate, inter_rate in carrier_rates:
        if lrn_stripped.startswith(dest_code):
            return intra_rate if is_intra else inter_rate
    return None


# Set once after the first successful DB session so we don't re-issue CREATE on every request.
_table_ready = False

# Safe column whitelist for ORDER BY (DataTables 0-based column index → SQL column name).
# Matches the column order defined in enhanced_cdrs.js.
_ORDER_COLS = {
    0: 'call_start_time',
    1: 'call_duration',
    2: 'sip_code',
    3: 'call_direction',
    4: 'dst_gwgroupid',
    5: 'dst_gwgroupname',
    6: 'src_username',
    7: 'dst_username',
    8: 'lrn',
    9: 'lrn_company',   # Recipient Carrier (TelcoData company name from DB JOIN)
    # 10: rate_per_min — computed in Python, not SQL-sortable
    # 11: total_cost   — computed in Python, not SQL-sortable
    12: 'src_address',
    13: 'lcr_carrier',  # Provider (outbound carrier used for routing)
    # 14: media_ip — not SQL-sortable
}

# CASE expression: extract 6-digit NPA-NXX from an E.164 LRN stored in t_all.lrn.
# Used to JOIN dsip_npanxx_carrier in the CDR query for inline carrier info.
_NPANXX_EXPR = """CASE
    WHEN t_all.lrn LIKE '+1%%' THEN SUBSTRING(t_all.lrn, 3, 6)
    WHEN t_all.lrn LIKE '1%%' AND LENGTH(t_all.lrn) = 12 THEN SUBSTRING(t_all.lrn, 2, 6)
    WHEN t_all.lrn IS NOT NULL AND LENGTH(t_all.lrn) >= 6 THEN LEFT(t_all.lrn, 6)
    ELSE NULL
END"""


def _media_label_conditions(db, label_text, exact=False, prefix='ml'):
    """
    Build SQL WHERE conditions to filter `media_ip` OR `actual_rtp_ip` (both bare
    IPs/comma-separated on carrier_call_media) by label name -- a label assigned
    to an IP that only ever shows up as the "Actual" RTP source (never as an
    advertised media_ip) would otherwise never match here, the same gap that
    used to affect the free-text search box (see its call site in getEnhancedCDRS).
    Returns (condition_string, params_dict) or (None, {}) if no matching IP/CIDR
    entries exist for the given label.
    exact=True uses = instead of LIKE; prefix disambiguates param names when called
    multiple times.
    """
    if exact:
        rows = db.execute(text(
            "SELECT ip_addr FROM dsip_media_ip_labels WHERE label = :lbl"
        ), {'lbl': label_text}).fetchall()
    else:
        rows = db.execute(text(
            "SELECT ip_addr FROM dsip_media_ip_labels WHERE label LIKE :lbl"
        ), {'lbl': f'%{label_text}%'}).fetchall()

    if not rows:
        return None, {}

    conditions = []
    params = {}
    for i, r in enumerate(rows):
        ip_str = r[0].strip()
        key = f'{prefix}_ip_{i}'
        try:
            if '/' in ip_str:
                net = ipaddress.ip_network(ip_str, strict=False)
                parts = str(net.network_address).split('.')
                if net.prefixlen >= 24:
                    params[key] = '%' + '.'.join(parts[:3]) + '.%'
                elif net.prefixlen >= 16:
                    params[key] = '%' + '.'.join(parts[:2]) + '.%'
                elif net.prefixlen >= 8:
                    params[key] = '%' + parts[0] + '.%'
                else:
                    continue
            else:
                ipaddress.ip_address(ip_str)
                params[key] = f'%{ip_str}%'
            conditions.append(f'(`media_ip` LIKE :{key} OR `actual_rtp_ip` LIKE :{key})')
        except ValueError:
            continue

    if not conditions:
        return None, {}
    return '(' + ' OR '.join(conditions) + ')', params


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

def _asn_override_label_conditions(db, label_text, exact=False, prefix='ssl', column='ss_all_fetch_ips'):
    """
    Build SQL WHERE conditions to filter `ss_all_fetch_ips` (every distinct
    STIR/SHAKEN cert-fetch IP for the call -- see the ssip join in
    getEnhancedCDRS, not just the single one shown on the badge) by its
    manually-assigned ASN override label (dsip_asn_overrides.override) -- the
    same string shown in parentheses next to the STIR/SHAKEN badge in the UI.
    Same shape as _media_label_conditions(); exact=True uses = instead of LIKE.
    `column` defaults to the full-path's joined column name, but can be pointed
    at `dsip_stirshaken_fetches.fetch_ip` instead -- see the fast-path filter
    resolution in getEnhancedCDRS, which queries that table directly rather
    than through the (expensive) ssip join.
    Returns (condition_string, params_dict) or (None, {}) if no override matches.
    """
    if exact:
        rows = db.execute(text(
            "SELECT ip_addr FROM dsip_asn_overrides WHERE override = :lbl"
        ), {'lbl': label_text}).fetchall()
    else:
        rows = db.execute(text(
            "SELECT ip_addr FROM dsip_asn_overrides WHERE override LIKE :lbl"
        ), {'lbl': f'%{label_text}%'}).fetchall()

    if not rows:
        return None, {}

    conditions = []
    params = {}
    for i, r in enumerate(rows):
        ip_str = r[0].strip()
        key = f'{prefix}_ip_{i}'
        try:
            if '/' in ip_str:
                net = ipaddress.ip_network(ip_str, strict=False)
                parts = str(net.network_address).split('.')
                if net.prefixlen >= 24:
                    params[key] = '%' + '.'.join(parts[:3]) + '.%'
                elif net.prefixlen >= 16:
                    params[key] = '%' + '.'.join(parts[:2]) + '.%'
                elif net.prefixlen >= 8:
                    params[key] = '%' + parts[0] + '.%'
                else:
                    continue
            else:
                ipaddress.ip_address(ip_str)
                params[key] = f'%{ip_str}%'
            # A table-qualified column (e.g. "f.fetch_ip", needed when the
            # target table shares its column name with another table in the
            # query -- dsip_stirshaken_fetches.fetch_ip vs
            # dsip_stirshaken_verification.fetch_ip) can't be backtick-quoted
            # as one identifier; only bare column names are.
            col_ref = column if '.' in column else f'`{column}`'
            conditions.append(f'{col_ref} LIKE :{key}')
        except ValueError:
            continue

    if not conditions:
        return None, {}
    return '(' + ' OR '.join(conditions) + ')', params


def _ensure_table(db):
    global _table_ready
    if _table_ready:
        return
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_media_ip_labels (
            id      INT UNSIGNED NOT NULL AUTO_INCREMENT,
            ip_addr VARCHAR(64)  NOT NULL,
            label   VARCHAR(128) NOT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uq_ip_addr (ip_addr)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS carrier_call_media (
            id        INT UNSIGNED  NOT NULL AUTO_INCREMENT,
            call_uuid VARCHAR(255)  NOT NULL COMMENT 'SIP Call-ID',
            media_ip  VARCHAR(1024) DEFAULT NULL,
            created   DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY uq_call_uuid (call_uuid),
            KEY idx_created (created)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """))
    # Per-call media quality from rtpengine's RTCP statistics, written by
    # Kamailio at media teardown (WITH_CALL_QUALITY).
    db.execute(text("""
        ALTER TABLE carrier_call_media
          ADD COLUMN IF NOT EXISTS mos         TINYINT UNSIGNED  DEFAULT NULL COMMENT 'average MOS x10 (43 = 4.3)',
          ADD COLUMN IF NOT EXISTS mos_min     TINYINT UNSIGNED  DEFAULT NULL COMMENT 'lowest MOS x10 during the call',
          ADD COLUMN IF NOT EXISTS jitter_ms   SMALLINT UNSIGNED DEFAULT NULL COMMENT 'average jitter, ms',
          ADD COLUMN IF NOT EXISTS loss_pct    TINYINT UNSIGNED  DEFAULT NULL COMMENT 'average packet loss, percent',
          ADD COLUMN IF NOT EXISTS rtt_us      INT UNSIGNED      DEFAULT NULL COMMENT 'average round-trip time, microseconds',
          ADD COLUMN IF NOT EXISTS mos_samples INT UNSIGNED      DEFAULT NULL COMMENT 'RTCP samples behind the averages'
    """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_npanxx_carrier (
            npanxx      CHAR(6)      NOT NULL COMMENT 'NPA-NXX (first 6 digits of ported-to number)',
            company     VARCHAR(128) NOT NULL DEFAULT '',
            ocn         VARCHAR(16)  NOT NULL DEFAULT '',
            companytype VARCHAR(32)  NOT NULL DEFAULT '',
            state       CHAR(2)      NOT NULL DEFAULT '',
            ratecenter  VARCHAR(64)  NOT NULL DEFAULT '',
            cached_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
                        ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (npanxx)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        COMMENT='Persistent cache of TelcoData.us NPA-NXX carrier lookups'
    """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_carrier_billing_terms (
            id                        INT UNSIGNED NOT NULL AUTO_INCREMENT,
            carrier_id                INT UNSIGNED NOT NULL,
            initial_increment_sec     INT UNSIGNED NOT NULL,
            subsequent_increment_sec  INT UNSIGNED NOT NULL,
            effective_date            DATE         NOT NULL,
            created_at                DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY uq_carrier_effective (carrier_id, effective_date),
            KEY idx_carrier (carrier_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        COMMENT='Per-carrier billing increment terms, effective-dated. A call bills under
                 whichever row has the latest effective_date <= its call_start_time.
                 No row (or none effective yet) for a carrier means the 6s-minimum/6s-increment
                 default applies -- see _billed_seconds() in this file.'
    """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_call_recordings (
            call_id       VARCHAR(255) NOT NULL COMMENT 'cdrs.sip_call_id',
            xml_cdr_uuid  VARCHAR(64)  NOT NULL COMMENT 'pbx FusionPBX v_xml_cdr.xml_cdr_uuid',
            domain_name   VARCHAR(255) DEFAULT NULL,
            record_key    VARCHAR(512) NOT NULL COMMENT 'DO Spaces object key -- never the file itself',
            direction     ENUM('outbound','inbound') NOT NULL,
            matched_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (call_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        COMMENT='Resolved link from a kamailio call_id to its FusionPBX (pbx.example.net)
                 call recording in DigitalOcean Spaces, via fusionpbx_recording_match.py.
                 Only ~30-40% of calls have a row -- recording is opt-in per user/extension
                 on pbx, disclosed to both parties. Audio never touches this box; only the
                 Spaces object key is stored, and presigned GET URLs are generated on demand.'
    """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_asn_overrides (
            id       INT UNSIGNED NOT NULL AUTO_INCREMENT,
            ip_addr  VARCHAR(64)  NOT NULL COMMENT 'bare IP or CIDR (e.g. 7.7.7.0/24)',
            override VARCHAR(128) NOT NULL COMMENT 'manual replacement for the auto-detected ASN/org/ISP shown on the STIR/SHAKEN badge',
            PRIMARY KEY (id),
            UNIQUE KEY uq_ip_addr (ip_addr)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        COMMENT='Manual overrides for dsip_ip_intel, for STIR/SHAKEN cert-fetch IPs whose auto-detected ASN/org is wrong or unhelpful'
    """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_ip_intel (
            ip_addr      VARCHAR(64)  NOT NULL,
            asn          VARCHAR(64)  DEFAULT NULL COMMENT 'e.g. AS7018 AT&T Services, Inc.',
            org          VARCHAR(255) DEFAULT NULL,
            isp          VARCHAR(255) DEFAULT NULL,
            rdns         VARCHAR(255) DEFAULT NULL COMMENT 'PTR hostname',
            looked_up_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (ip_addr)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        COMMENT='Cache of ip-api.com ASN/org/rDNS lookups, used to identify who actually pulled a STIR/SHAKEN cert'
    """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_stirshaken_verification (
            call_id        VARCHAR(255) NOT NULL COMMENT 'SIP Call-ID',
            token          CHAR(10)     NOT NULL COMMENT 'rotated x5u path token for this signed branch',
            gw             VARCHAR(64)  DEFAULT NULL COMMENT 'destination gateway IP for this branch',
            dest_tn        VARCHAR(32)  DEFAULT NULL,
            signed_at      DATETIME     NOT NULL,
            fetched        TINYINT(1)   NOT NULL DEFAULT 0,
            fetch_at       DATETIME(3)  DEFAULT NULL,
            fetch_ip       VARCHAR(64)  DEFAULT NULL,
            fetch_ua       VARCHAR(255) DEFAULT NULL,
            fetch_delay_ms INT UNSIGNED DEFAULT NULL,
            fetch_count    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'total fetches seen for this token (>1 = multiple verifiers/IPs)',
            PRIMARY KEY (call_id, token),
            KEY idx_signed_at (signed_at),
            KEY idx_fetched (fetched)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        COMMENT='Per-branch STIR/SHAKEN x5u sign + cert-fetch correlation (see /opt/dsiprouter/scripts/stirshaken_verification_ingest.py)'
    """))
    # Route-whitelist columns, filled in by
    # /opt/dsiprouter/scripts/stirshaken_route_monitor.py. Checked first rather
    # than issued as a blind ADD COLUMN IF NOT EXISTS so that once they exist,
    # a GUI start never takes an ALTER's metadata lock on this ingest-hot table.
    ss_cols = {r[0] for r in db.execute(text(
        "SELECT COLUMN_NAME FROM information_schema.COLUMNS "
        "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'dsip_stirshaken_verification'"
    )).all()}
    if 'lookup_state' not in ss_cols:
        db.execute(text("""
            ALTER TABLE dsip_stirshaken_verification
              ADD COLUMN IF NOT EXISTS carrier_id INT UNSIGNED DEFAULT NULL COMMENT 'dsip_lcr_carriers.id resolved from gw (stirshaken_route_monitor.py)',
              ADD COLUMN IF NOT EXISTS ocn VARCHAR(16) DEFAULT NULL COMMENT 'destination OCN from dsip_lcr_lrn_cache',
              ADD COLUMN IF NOT EXISTS lookup_state ENUM('hit','miss','anomaly','excluded') DEFAULT NULL COMMENT 'NULL=not evaluated; hit=cert fetched within 60s of signing; anomaly=no prompt fetch on a whitelisted route; excluded=our-side outage window'
        """))
        db.execute(text("""
            ALTER TABLE dsip_stirshaken_verification
              ADD KEY IF NOT EXISTS idx_route_signed (carrier_id, ocn, signed_at),
              ADD KEY IF NOT EXISTS idx_lookup_state_signed (lookup_state, signed_at)
        """))
    if 'dest_state' not in ss_cols:
        db.execute(text("""
            ALTER TABLE dsip_stirshaken_verification
              ADD COLUMN IF NOT EXISTS dest_state ENUM('verified','unverified','missing','na') DEFAULT NULL COMMENT 'NULL=not evaluated; verified=destination-carrier-family fetcher looked up within 60s; missing=not, on a route the destination nearly always verifies; na=no destination family / excluded window'
        """))
        db.execute(text("""
            ALTER TABLE dsip_stirshaken_verification
              ADD KEY IF NOT EXISTS idx_dest_state_signed (dest_state, signed_at)
        """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_stirshaken_route_profile (
            carrier_id      INT UNSIGNED NOT NULL,
            ocn             VARCHAR(16)  NOT NULL,
            branches        INT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'evaluated signed branches, last 14 days',
            hits            INT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'of which the cert was fetched within 60s',
            recent_branches INT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'last 24h',
            recent_hits     INT UNSIGNED NOT NULL DEFAULT 0,
            status          ENUM('learning','whitelisted','degraded','inconsistent','never') NOT NULL DEFAULT 'learning',
            status_since    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
            override        ENUM('whitelist','ignore') DEFAULT NULL COMMENT 'manual: force whitelisted, or never flag',
            last_hit_at     DATETIME     DEFAULT NULL,
            last_anomaly_at DATETIME     DEFAULT NULL,
            top_fetchers    VARCHAR(512) NOT NULL DEFAULT '' COMMENT 'ip:count of prompt fetchers, most frequent first',
            updated_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (carrier_id, ocn),
            KEY idx_status (status)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        COMMENT='STIR/SHAKEN cert-lookup profile per (LCR carrier, destination OCN); rebuilt by /opt/dsiprouter/scripts/stirshaken_route_monitor.py'
    """))
    # Phase-2 destination-verification columns; same check-first rule as above.
    if not db.execute(text(
        "SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() "
        "AND TABLE_NAME = 'dsip_stirshaken_route_profile' AND COLUMN_NAME = 'dest_status'"
    )).first():
        db.execute(text("""
            ALTER TABLE dsip_stirshaken_route_profile
              ADD COLUMN IF NOT EXISTS dest_family VARCHAR(64) DEFAULT NULL COMMENT 'carrier family(ies) of the OCN company, e.g. TMOBILE; NULL = unresolvable',
              ADD COLUMN IF NOT EXISTS dest_branches INT UNSIGNED NOT NULL DEFAULT 0,
              ADD COLUMN IF NOT EXISTS dest_hits INT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'branches the destination carrier itself looked up within 60s, last 14 days',
              ADD COLUMN IF NOT EXISTS dest_recent_branches INT UNSIGNED NOT NULL DEFAULT 0,
              ADD COLUMN IF NOT EXISTS dest_recent_hits INT UNSIGNED NOT NULL DEFAULT 0,
              ADD COLUMN IF NOT EXISTS dest_status ENUM('learning','whitelisted','degraded','inconsistent','never','na') NOT NULL DEFAULT 'na',
              ADD COLUMN IF NOT EXISTS dest_status_since DATETIME DEFAULT NULL,
              ADD COLUMN IF NOT EXISTS dest_watch TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 = per-call dest_state=missing flags apply',
              ADD COLUMN IF NOT EXISTS last_dest_missing_at DATETIME DEFAULT NULL
        """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_stirshaken_fetches (
            id        BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            token     CHAR(10)     NOT NULL,
            fetch_at  DATETIME(3)  NOT NULL,
            fetch_ip  VARCHAR(64)  NOT NULL,
            fetch_ua  VARCHAR(255) DEFAULT NULL,
            PRIMARY KEY (id),
            KEY idx_token_fetch_at (token, fetch_at),
            -- covers the fetch-IP filter list (getCdrFilterValues): DISTINCT
            -- fetch_ip per token without reading the rows
            KEY idx_token_fetch_ip (token, fetch_ip)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        COMMENT='Every individual STIR/SHAKEN cert fetch event; dsip_stirshaken_verification.fetch_count is recomputed from a COUNT() over this table. Surrogate id PK (not a natural key on token+fetch_at+fetch_ip) because the ingest script now tracks a byte offset per log file and never re-reads a line, so it does not need content-based dedup -- two genuinely separate same-IP requests in the same millisecond would otherwise collide.'
    """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_fas_email_contacts (
            id         INT UNSIGNED NOT NULL AUTO_INCREMENT,
            name       VARCHAR(128) NOT NULL COMMENT 'carrier name as used in the email greeting/subject, e.g. Example Carrier',
            email      VARCHAR(512) NOT NULL DEFAULT '' COMMENT 'To: address(es), e.g. Example Carrier <noc@carrier.example>',
            updated_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY uq_name (name)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        COMMENT='Address book for the FAS trouble-report email composer on the Carrier Records page'
    """))
    db.execute(text("""
        CREATE TABLE IF NOT EXISTS dsip_fas_email_templates (
            template_key VARCHAR(64) NOT NULL,
            content      TEXT        NOT NULL,
            updated_at   DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (template_key)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        COMMENT='Saved overrides of _FAS_EMAIL_DEFAULTS (enhanced_cdr/routes.py); a missing row means use the default'
    """))
    db.commit()
    _table_ready = True


# ---------------------------------------------------------------------------
# View route
# ---------------------------------------------------------------------------

@enhanced_cdr.route('/enhanced-cdrs')
def displayEnhancedCDRS():
    """
    Display enhanced Call Detail Records with simplified column view.
    Hides CDR ID, Source Gateway Group, and Call ID columns.
    Auto-selects the first endpoint group on load.
    """
    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if settings.DEBUG:
            debugEndpoint()

        license_status = getLicenseStatus(license_tag='DSIP_CORE')
        if license_status == 0:
            return render_template('license_required.html', msg='DSIP_CORE license is required to use this feature')
        if license_status == 1:
            return render_template('license_required.html', msg='license is not valid, ensure your license is still active')
        if license_status == 2:
            return render_template('license_required.html', msg='license is associated with another machine, re-associate it with this machine first')

        return render_template('enhanced_cdrs.html')

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        return showError(type='server')


# ---------------------------------------------------------------------------
# CDR endpoint with call-UUID deduplication
# ---------------------------------------------------------------------------

def _npanxx_from_lrn(lrn):
    """Python port of _NPANXX_EXPR, used by the fast path's in-Python join."""
    if not lrn:
        return None
    if lrn.startswith('+1'):
        return lrn[2:8]
    if lrn.startswith('1') and len(lrn) == 12:
        return lrn[1:7]
    if len(lrn) >= 6:
        return lrn[:6]
    return None


_IP_RE = re.compile(r'^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)')


def _extract_ip(addr):
    """Python port of enhanced_cdrs.js's extractIP()."""
    if not addr:
        return None
    m = _IP_RE.match(str(addr))
    return m.group(1) if m else None


def _ip_list(data, exclude):
    """Python port of enhanced_cdrs.js's ipList(): split a comma-separated IP
    string, dropping blanks and anything in `exclude`."""
    if not data:
        return []
    return [ip for ip in (p.strip() for p in str(data).split(',')) if ip and ip not in exclude]


# A call whose average MOS is below this is flagged low_mos. 3.6 is the usual
# line between "some users dissatisfied" and "many users dissatisfied" (G.107).
LOW_MOS_X10 = 36


def _call_quality(mos, mos_min, jitter_ms, loss_pct, rtt_us):
    """carrier_call_media's quality columns as the grid shows them"""
    if not mos:
        return {}
    return {
        'mos': round(int(mos) / 10.0, 1),
        'mos_min': round(int(mos_min) / 10.0, 1) if mos_min else None,
        'jitter_ms': int(jitter_ms) if jitter_ms is not None else None,
        'loss_pct': int(loss_pct) if loss_pct is not None else None,
        'rtt_ms': round(int(rtt_us) / 1000.0) if rtt_us is not None else None,
        'low': int(mos) < LOW_MOS_X10,
    }


FAS_FLAGS = ('fas_retried', 'fas_unverified', 'fas_redialed', 'fas_redial_leg',
             'fas_fake_ringback', 'fas_fake_voicemail', 'fas_media_source')


def _fas_flags(rule, action, detail):
    """Quality flags for one FAS guard decision (a dsip_lcr_fas_guard_log row).

    fas_retried        not looked up by the expected verifier (or media from a
                       listed source) before answer: dropped and tried again
    fas_unverified     went through, or was answered, without that lookup
    fas_redialed       an answered leg was ended and the call redialed
    fas_fake_ringback  the answered leg played ringback
    fas_fake_voicemail the answered leg sounded like a generic voicemail
    fas_media_source   early media came from a source a media rule lists
    """
    detail = (detail or '').lower()
    flags = set()
    if rule == 'media':
        flags.add('fas_media_source')
    if detail.startswith('fake ringback'):
        flags.add('fas_fake_ringback')
    elif 'fake voicemail' in detail:
        flags.add('fas_fake_voicemail')
    elif rule == 'verifier' and action in ('answered', 'limit'):
        flags.add('fas_unverified')
    if action == 'retried':
        flags.add('fas_retried')
    if detail.endswith('; redialed'):
        flags.add('fas_redialed')
    return flags


# Final replies that say the dialed number does not exist. Such a call never reaches
# a terminating carrier, so that carrier's verifier never looks it up and the guard's
# "not verified" decisions on the way are about the number, not about the route.
NUMBER_INVALID_CODES = ('404', '410', '484', '604')


def _fas_flags_for_row(flags, sip_code):
    """the FAS flags to show on a call row, given how the call ended"""
    if flags and str(sip_code or '') in NUMBER_INVALID_CODES:
        # nothing after an answer can be among them: the call was never answered
        return {'number_invalid'}
    return set(flags)


def _fas_next_leg(call_id):
    """the B2BUA leg that follows call_id ("<A>-fas1" -> "<A>-fas2"), or None"""
    m = re.match(r'^(.*-fas)(\d+)$', call_id or '')
    return f'{m.group(1)}{int(m.group(2)) + 1}' if m else None


def _fas_flag_map(db, where, params):
    """{call_id: set(flags)} from the FAS guard log; {} where the log does not
    exist. A used-up DB budget is not "no log": it is raised, so the report
    answers 503 instead of silently showing no FAS flags (or no rows)."""
    out = {}
    try:
        rows = db.execute(text(
            f"SELECT call_id, rule, action, detail FROM dsip_lcr_fas_guard_log WHERE {where}"), params).all()
    except Exception as ex:
        if is_budget_error(ex):
            raise
        return out
    for call_id, rule, action, detail in rows:
        flags = _fas_flags(rule, action, detail)
        out.setdefault(call_id, set()).update(flags)
        if 'fas_redialed' in flags and _fas_next_leg(call_id):
            out.setdefault(_fas_next_leg(call_id), set()).add('fas_redial_leg')
    return out


def _has_ip_mismatch(media_ip, actual_ip, src_address, dst_address):
    """Python port of enhanced_cdrs.js's hasIpMismatch(): true if the RTP
    source dsiprouter actually observed isn't among the carrier's
    SDP-advertised media IPs for this call, ignoring the call's own SIP
    signaling addresses. Kept in sync with the client-side check that
    drives the cdr-media-mismatch-cell highlight, and used to derive the
    media_ip_mismatch quality flag straight from carrier_call_media (which
    is keyed one row per call) instead of dsip_lcr_carrier_quality (which
    is keyed per lrn+carrier and can have its call_id overwritten by a
    later call to the same LRN through the same carrier)."""
    exclude = set(filter(None, (_extract_ip(src_address), _extract_ip(dst_address))))
    media_set = set(_ip_list(media_ip, exclude))
    return any(ip not in media_set for ip in _ip_list(actual_ip, exclude))


@enhanced_cdr.route('/enhanced-cdrs/api/cdrs/<int:gwgroupid>', methods=['GET', 'POST'])
def getEnhancedCDRS(gwgroupid):
    """
    Return CDRs for a gateway group, deduplicating by SIP Call-ID so that
    when a completed CDR and a 0-duration ACC record exist for the same call,
    only the completed record (highest call_duration) is returned.

    Every filter and free-text search resolves to a set of call_ids via a
    small, targeted lookup against its own side table (carrier_call_media,
    dsip_npanxx_carrier, dsip_lcr_carrier_quality, dsip_stirshaken_fetches /
    dsip_stirshaken_verification) instead of joining that table across the
    whole gateway group's call history just to filter it back out. Sorting by
    Recipient Carrier is the one case that needs a joined *value* (not just a
    restriction) before LIMIT, so it adds a single cheap dsip_npanxx_carrier
    join for that; every other joined column (media_ip, quality_flags,
    STIR/SHAKEN fields) is still looked up by call_id/npanxx only for the
    ~page_len rows actually returned, after LIMIT.
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    db = DummySession()
    budget = budget_seconds(settings)
    try:
        db = startSession()
        _ensure_table(db)
        # bjoern serves one request at a time: cap this request's DB time so a
        # wide report can't freeze the whole admin site (see query_budget.py)
        db = BudgetedSession(db, budget, text)

        # --- parameter parsing (mirrors getGatewayGroupCDRS) ---
        # Date range: defaults to the last 2 days when the frontend doesn't send one
        # (e.g. an unrefreshed browser tab) so a request never falls back to scanning
        # the entire unbounded call history for the gateway group. See
        # _parse_date_filter -- blank AND malformed values both fall back to
        # this default rather than 500ing (confirmed: a datepicker interaction
        # can hand back something other than the configured 'yyyy-mm-dd').
        # Was 7 days; narrowed to 2 -- the dedup step below materializes the
        # whole date range via a window function before any filter/search can
        # narrow it down, so the default window directly sets the floor on how
        # much a request costs even when nothing else about it is expensive.
        dtfilter = _parse_date_filter(request.values.get('dtfilter'), datetime.now() - timedelta(days=2))
        dtfilter_end_default = datetime.now() + timedelta(days=1)
        dtfilter_end_raw = request.values.get('dtfilter_end')
        if dtfilter_end_raw:
            # end date is inclusive of the whole day
            dtfilter_end = _parse_date_filter(dtfilter_end_raw, None)
            dtfilter_end = dtfilter_end + timedelta(days=1) if dtfilter_end else dtfilter_end_default
        else:
            dtfilter_end = dtfilter_end_default

        nonCompletedCalls = True
        if 'nonCompletedCalls' in request.values:
            nonCompletedCalls = json.loads(request.values['nonCompletedCalls'])

        if 'start' in request.values or 'length' in request.values:
            page_start = int(request.values.get('start', 0))
            page_len   = int(request.values.get('length', 100))
            paging = True
        else:
            page_start = 0
            page_len   = 100
            paging = False

        search_val     = None
        search_regex   = False
        search_exclude = False
        if 'search[value]' in request.values and len(request.values['search[value]']) > 0:
            search_val   = request.values['search[value]']
            search_regex = json.loads(request.values.get('search[regex]', 'false'))
            # "-term": hide rows that match, instead of showing only rows that
            # match -- the inverse of the box's normal behavior. Leading '-' is
            # unambiguous here since a bare '-' has no meaning in a substring
            # search; skip this in regex mode, where '-' can be a meaningful
            # pattern character (e.g. a character class range).
            if not search_regex and search_val.startswith('-') and len(search_val) > 1:
                search_exclude = True
                search_val = search_val[1:]

        draw = int(request.values.get('draw', 1))

        order_col = 'call_start_time'
        order_dir = 'DESC'
        if 'order[0][column]' in request.values:
            col_idx   = int(request.values['order[0][column]'])
            order_col = _ORDER_COLS.get(col_idx, 'call_start_time')
            order_dir = 'DESC' if request.values.get('order[0][dir]', 'desc') == 'desc' else 'ASC'

        gwid = str(gwgroupid)
        sql_params = {'gwgroupid': gwid, 'dtfilter': dtfilter, 'dtfilter_end': dtfilter_end}

        # --- filter param parsing (values only; WHERE-building differs per path below) ---
        filter_ocn_in      = [v for v in request.values.get('filter_ocn_in', '').split('|') if v.strip()]
        filter_ocn         = request.values.get('filter_ocn', '').strip()
        filter_carrier     = request.values.get('filter_carrier', '').strip()
        filter_lrn_in      = [v for v in request.values.get('filter_lrn_company_in', '').split('|') if v.strip()]
        filter_lrn_company = request.values.get('filter_lrn_company', '').strip()
        filter_label_in    = [v for v in request.values.get('filter_media_label_in', '').split('|') if v.strip()]
        filter_media_label = request.values.get('filter_media_label', '').strip()
        filter_qflag_in    = [v for v in request.values.get('filter_quality_flag_in', '').split('|') if v.strip()]
        filter_qflag       = request.values.get('filter_quality_flag', '').strip()
        filter_sip_in      = [v for v in request.values.get('filter_sip_code_in', '').split('|') if v.strip()]
        filter_sip         = request.values.get('filter_sip_code', '').strip()
        filter_ss_ip_in    = [v for v in request.values.get('filter_ss_ip_in', '').split('|') if v.strip()]
        filter_ss_ip       = request.values.get('filter_ss_ip', '').strip()
        filter_ss_label_in = [v for v in request.values.get('filter_ss_label_in', '').split('|') if v.strip()]
        filter_ss_label    = request.values.get('filter_ss_label', '').strip()

        # Every filter that depends on a joined/side table (media label,
        # recipient carrier, quality flag, STIR/SHAKEN IP/label) resolves to a
        # set of call_ids via its own small, targeted lookup below -- the same
        # trick already used for free-text search. Sorting BY the joined
        # Recipient Carrier column is handled below too, via one cheap extra
        # join added only for that case (dsip_npanxx_carrier is a single
        # indexed lookup per NPA-NXX, unlike the quality/STIR-SHAKEN joins,
        # which are still deferred until after LIMIT regardless of sort
        # column). So this always takes the fast path now -- there is no
        # longer a slower "full path" fallback.
        use_fast_path = True

        # Normalized once so both the fast and full paths below use the exact
        # same operator/pattern for `search_val` (LIKE '%...%' unless the
        # DataTables "regex" toggle was used, in which case the raw pattern is
        # used as-is against REGEXP).
        search_op = None
        if search_val is not None:
            search_op = 'REGEXP' if search_regex else 'LIKE'
            if not search_regex:
                search_val = f'%{search_val}%'
            sql_params['search_val'] = search_val

        # --- base per-source SELECTs: two indexed range scans (src=X, dst=X) instead
        # of one `(src=X OR dst=X)` scan. MariaDB doesn't choose index_merge for that
        # OR shape here even with idx_{cdrs,acc}_{src,dst}gwg_{start,time} in place
        # (confirmed via EXPLAIN) -- an explicit UNION ALL of two range scans does.
        # The `src_gwgroupid <> :gwgroupid` guard on the dst-side half keeps a call
        # that's both src AND dst of the same group (e.g. an intra-group test call)
        # from being counted twice; the ROW_NUMBER dedup below would also catch it,
        # this just avoids the wasted duplicate row before that point.
        # Defined before the search-resolution block below so that block's own
        # (non-windowed) lookup union can reuse the exact same column/join shape.
        _CDRS_COLS = """
            t1.cdr_id, t1.call_start_time, t1.duration AS call_duration, t1.calltype AS call_direction,
            t2.id AS src_gwgroupid,
            SUBSTRING_INDEX(SUBSTRING_INDEX(t2.description,'name:',-1),',',1) AS src_gwgroupname,
            t3.id AS dst_gwgroupid,
            SUBSTRING_INDEX(SUBSTRING_INDEX(t3.description,'name:',-1),',',1) AS dst_gwgroupname,
            t1.src_username, t1.dst_username, t1.src_ip AS src_address, t1.dst_domain AS dst_address,
            t1.sip_call_id AS call_id, t1.lrn, t1.lcr_carrier, t1.sip_code, '' AS sip_reason, t1.lcr_ocn
        """
        _CDRS_JOIN = """
            FROM cdrs t1
            LEFT JOIN dr_gw_lists t2 ON (t1.src_gwgroupid = t2.id)
            LEFT JOIN dr_gw_lists t3 ON (t1.dst_gwgroupid = t3.id)
        """
        _ACC_COLS = """
            acc.id AS cdr_id, acc.time AS call_start_time, 0 AS call_duration, acc.calltype AS call_direction,
            acc.src_gwgroupid,
            SUBSTRING_INDEX(SUBSTRING_INDEX(t2.description,'name:',-1),',',1) AS src_gwgroupname,
            acc.dst_gwgroupid,
            SUBSTRING_INDEX(SUBSTRING_INDEX(t3.description,'name:',-1),',',1) AS dst_gwgroupname,
            acc.src_user AS src_username, acc.dst_user AS dst_username,
            acc.src_ip AS src_address, acc.dst_domain AS dst_address,
            acc.callid AS call_id, acc.lrn, acc.lcr_carrier, acc.sip_code, acc.sip_reason, acc.lcr_ocn
        """
        _ACC_JOIN = """
            FROM acc
            LEFT JOIN dr_gw_lists t2 ON (acc.src_gwgroupid = t2.id)
            LEFT JOIN dr_gw_lists t3 ON (acc.dst_gwgroupid = t3.id)
        """

        # Search fast path: a free-text search used to force the ENTIRE
        # gwgroupid+date range through the ROW_NUMBER() dedup below before any
        # filter could narrow it down, then scan the result with an unindexed
        # multi-column OR'd LIKE under SQL_CALC_FOUND_ROWS (which can't
        # short-circuit on LIMIT) -- a 30-day pull searched by number took long
        # enough to 504 nginx's already-raised 120s timeout. Resolve search_val
        # to the exact set of matching call_ids FIRST and feed that set into
        # the union's own WHERE below, so the dedup step only ever materializes
        # the matching calls, not the whole date range -- however many there
        # are, this is cheaper than running dedup over everything first.
        #
        # Two ways to resolve it:
        #  1. Phone-shaped (digits only, optionally a leading '+'), include
        #     mode: cdrs.src_username/dst_username and acc.src_user/dst_user
        #     are indexed (idx_cdrs_src_username, idx_cdrs_dst_username,
        #     idx_acc_src_user, idx_acc_dst_user) -- an equality lookup against
        #     both a bare 11-digit NANP number and its +1-stripped 10-digit
        #     form (src_username isn't stored consistently E.164 across every
        #     source) answers this directly off those indexes.
        #  2. Everything else -- non-digit terms, regex searches, exclude
        #     ("-term") searches, or a digit term the equality lookup above
        #     didn't confidently resolve (empty: could be a genuine zero-match,
        #     or digits that only appear in some OTHER column, e.g. an
        #     all-digit call_id fragment) -- runs the exact same conditions the
        #     old post-dedup filter used (same side tables, same columns), just
        #     against a plain non-windowed UNION of the four per-source
        #     selects instead of the windowed/deduped t_all. Exhaustive, not a
        #     heuristic, so an empty result here is a true zero-match.
        #     Exclude-mode always takes this path -- it needs the complete
        #     match set to be correct (removing a row because it matched is
        #     only right if "matched" checked everywhere a match could hide),
        #     which the narrower username-only equality lookup doesn't
        #     guarantee.
        # Plain (non-windowed) UNION of the same four per-source selects used
        # below for the real union -- built unconditionally, not just for
        # search, since every filter further down also needs to resolve a
        # column/side-table condition to call_ids without paying for the
        # ROW_NUMBER() dedup first. Aliased as t_all wherever used so
        # _NPANXX_EXPR (which hardcodes that alias) keeps working unchanged.
        _search_union_parts = [
            f"(SELECT {_CDRS_COLS} {_CDRS_JOIN} WHERE t1.src_gwgroupid = :gwgroupid "
            f"AND t1.call_start_time >= :dtfilter AND t1.call_start_time < :dtfilter_end)",
            f"(SELECT {_CDRS_COLS} {_CDRS_JOIN} WHERE t1.dst_gwgroupid = :gwgroupid "
            f"AND (t1.src_gwgroupid IS NULL OR t1.src_gwgroupid <> :gwgroupid) "
            f"AND t1.call_start_time >= :dtfilter AND t1.call_start_time < :dtfilter_end)",
        ]
        if nonCompletedCalls:
            _search_union_parts += [
                f"(SELECT {_ACC_COLS} {_ACC_JOIN} WHERE acc.src_gwgroupid = :gwgroupid "
                f"AND acc.time >= :dtfilter AND acc.time < :dtfilter_end)",
                f"(SELECT {_ACC_COLS} {_ACC_JOIN} WHERE acc.dst_gwgroupid = :gwgroupid "
                f"AND (acc.src_gwgroupid IS NULL OR acc.src_gwgroupid <> :gwgroupid) "
                f"AND acc.time >= :dtfilter AND acc.time < :dtfilter_end)",
            ]
        _search_union = ' UNION ALL '.join(_search_union_parts)

        # Every filter/search below resolves to a set of matching call_ids,
        # then contributes one `{CID} [NOT ]IN (...)` condition (or `1=0` for
        # an inclusive filter that matched nothing) via _mk_call_id_cond --
        # `{CID}` is a placeholder, rendered once as `t1.sip_call_id` for the
        # cdrs half of the union and once as `acc.callid` for the acc half.
        # Multiple active filters AND together automatically since each is
        # just another condition in the list. This is what lets *any* filter
        # restrict the union at the source instead of after the ROW_NUMBER()
        # dedup below has already materialized the whole gwgroupid+date
        # range -- previously only true for filters that happened to need a
        # joined value before LIMIT; a search or filter on a busy gateway
        # group over a wide date range used to take 60-120+s (confirmed: a
        # 30-day phone-number search 504'd nginx's already-raised 120s
        # timeout) because none of them got restricted until after dedup.
        _pre_restrict_conditions = []
        _prid_seq = [0]

        def _mk_call_id_cond(call_ids, negate=False):
            if not call_ids:
                return None if negate else '1=0'
            _prid_seq[0] += 1
            n = _prid_seq[0]
            ph = ', '.join(f':prid_{n}_{i}' for i in range(len(call_ids)))
            for i, v in enumerate(call_ids):
                sql_params[f'prid_{n}_{i}'] = v
            return f"{{CID}} {'NOT ' if negate else ''}IN ({ph})"

        # --- free-text search ---
        # Two ways to resolve it:
        #  1. Phone-shaped (digits only, optionally a leading '+'), include
        #     mode: cdrs.src_username/dst_username and acc.src_user/dst_user
        #     are indexed (idx_cdrs_src_username, idx_cdrs_dst_username,
        #     idx_acc_src_user, idx_acc_dst_user) -- an equality lookup against
        #     both a bare 11-digit NANP number and its +1-stripped 10-digit
        #     form (src_username isn't stored consistently E.164 across every
        #     source) answers this directly off those indexes.
        #  2. Everything else -- non-digit terms, regex searches, exclude
        #     ("-term") searches, or a digit term the equality lookup above
        #     didn't confidently resolve (empty: could be a genuine zero-match,
        #     or digits that only appear in some OTHER column, e.g. an
        #     all-digit call_id fragment) -- runs the exact same conditions the
        #     old post-dedup filter used (same side tables, same columns),
        #     against _search_union instead of the windowed/deduped t_all.
        #     Exhaustive, not a heuristic, so an empty result here is a true
        #     zero-match. Exclude-mode always takes this path -- it needs the
        #     complete match set to be correct (removing a row because it
        #     matched is only right if "matched" checked everywhere a match
        #     could hide), which the narrower username-only equality lookup
        #     doesn't guarantee.
        if search_val is not None:
            match_call_ids = None
            if not search_regex and not search_exclude:
                _digits = re.sub(r'[^0-9]', '', search_val.strip('%'))
                if len(_digits) >= 7:
                    _forms = {_digits, '+' + _digits}
                    if len(_digits) == 11 and _digits.startswith('1'):
                        _forms.add(_digits[1:])
                        _forms.add('+' + _digits[1:])
                    _ph = ', '.join(f':pf_{i}' for i in range(len(_forms)))
                    _pf_params = {f'pf_{i}': v for i, v in enumerate(_forms)}
                    _cdr_rows = db.execute(text(
                        f"SELECT sip_call_id FROM cdrs "
                        f"WHERE (src_username IN ({_ph}) OR dst_username IN ({_ph})) "
                        f"AND call_start_time >= :dtfilter AND call_start_time < :dtfilter_end "
                        f"AND (src_gwgroupid = :gwgroupid OR dst_gwgroupid = :gwgroupid)"
                    ), {**_pf_params, **sql_params}).all()
                    _acc_rows = db.execute(text(
                        f"SELECT callid FROM acc "
                        f"WHERE (src_user IN ({_ph}) OR dst_user IN ({_ph})) "
                        f"AND time >= :dtfilter AND time < :dtfilter_end "
                        f"AND (src_gwgroupid = :gwgroupid OR dst_gwgroupid = :gwgroupid)"
                    ), {**_pf_params, **sql_params}).all()
                    match_call_ids = {r[0] for r in _cdr_rows} | {r[0] for r in _acc_rows}

            if not match_call_ids:
                match_call_ids = set()

                ccm_rows = db.execute(text(
                    f"SELECT DISTINCT call_uuid FROM carrier_call_media "
                    f"WHERE media_ip {search_op} :search_val OR actual_rtp_ip {search_op} :search_val"
                ), {'search_val': search_val}).all()
                match_call_ids.update(r[0] for r in ccm_rows)

                npx_rows = db.execute(text(
                    f"SELECT npanxx FROM dsip_npanxx_carrier WHERE company {search_op} :search_val"
                ), {'search_val': search_val}).all()
                if npx_rows:
                    npx_set = {r[0] for r in npx_rows}
                    npx_ph = ', '.join(f':npx_{i}' for i in range(len(npx_set)))
                    npx_params = {f'npx_{i}': v for i, v in enumerate(npx_set)}
                    lrn_rows = db.execute(text(f"""
                        SELECT call_id FROM ({_search_union}) t_all
                        WHERE ({_NPANXX_EXPR}) IN ({npx_ph})
                    """), {**sql_params, **npx_params}).all()
                    match_call_ids.update(r[0] for r in lrn_rows)

                fetch_rows = db.execute(text(f"""
                    SELECT DISTINCT ssv.call_id
                    FROM dsip_stirshaken_fetches f
                    JOIN dsip_stirshaken_verification ssv ON ssv.token = f.token
                    WHERE f.fetch_ip {search_op} :search_val
                      AND ssv.signed_at >= :dtfilter AND ssv.signed_at < :dtfilter_end
                """), sql_params).all()
                match_call_ids.update(r[0] for r in fetch_rows)

                _SEARCH_COLS = ['call_start_time', 'call_duration', 'call_direction',
                                'src_gwgroupname', 'dst_gwgroupname', 'src_username',
                                'dst_username', 'src_address', 'dst_address', 'call_id',
                                'lrn', 'lcr_carrier', 'sip_code', 'sip_reason']
                col_conds = ' OR '.join(f'`{c}` {search_op} :search_val' for c in _SEARCH_COLS)
                col_rows = db.execute(text(
                    f"SELECT call_id FROM ({_search_union}) t_all WHERE {col_conds}"
                ), sql_params).all()
                match_call_ids.update(r[0] for r in col_rows)

            cond = _mk_call_id_cond(match_call_ids, negate=search_exclude)
            if cond:
                _pre_restrict_conditions.append(cond)

        # --- dropdown filters (OCN, Carrier, SIP Code, Media IP Label,
        # Recipient Carrier, Quality Flags, STIR/SHAKEN IP/Label) ---
        # OCN/Carrier/SIP Code are plain columns already present on
        # _search_union -- resolved the same way as the free-text search's
        # column conditions, just scoped to one column. The rest already
        # resolved to a call_id set via their own side-table lookup even in
        # the old post-dedup version; the only change here is where that
        # restriction gets applied.
        if filter_ocn_in or filter_ocn:
            if filter_ocn_in:
                ph = ', '.join(f':ocn_in_{i}' for i in range(len(filter_ocn_in)))
                rows = db.execute(text(
                    f"SELECT call_id FROM ({_search_union}) t_all WHERE lcr_ocn IN ({ph})"
                ), {**sql_params, **{f'ocn_in_{i}': v for i, v in enumerate(filter_ocn_in)}}).all()
            else:
                rows = db.execute(text(
                    f"SELECT call_id FROM ({_search_union}) t_all WHERE lcr_ocn LIKE :focn"
                ), {**sql_params, 'focn': f'%{filter_ocn}%'}).all()
            cond = _mk_call_id_cond({r[0] for r in rows})
            if cond:
                _pre_restrict_conditions.append(cond)

        if filter_carrier:
            rows = db.execute(text(
                f"SELECT call_id FROM ({_search_union}) t_all WHERE lcr_carrier LIKE :fcarrier"
            ), {**sql_params, 'fcarrier': f'%{filter_carrier}%'}).all()
            cond = _mk_call_id_cond({r[0] for r in rows})
            if cond:
                _pre_restrict_conditions.append(cond)

        if filter_sip_in or filter_sip:
            if filter_sip_in:
                ph = ', '.join(f':sip_in_{i}' for i in range(len(filter_sip_in)))
                rows = db.execute(text(
                    f"SELECT call_id FROM ({_search_union}) t_all WHERE sip_code IN ({ph})"
                ), {**sql_params, **{f'sip_in_{i}': v for i, v in enumerate(filter_sip_in)}}).all()
            else:
                rows = db.execute(text(
                    f"SELECT call_id FROM ({_search_union}) t_all WHERE sip_code LIKE :fsip"
                ), {**sql_params, 'fsip': f'%{filter_sip}%'}).all()
            cond = _mk_call_id_cond({r[0] for r in rows})
            if cond:
                _pre_restrict_conditions.append(cond)

        # Media IP Label: resolve the label to its IP/CIDR entries, then to
        # the call_ids whose carrier_call_media.media_ip actually contains
        # one of them -- instead of joining that table across this group's
        # whole call history.
        if filter_label_in or filter_media_label:
            label_or_parts = []
            label_params = {}
            if filter_label_in:
                for j, lbl in enumerate(filter_label_in):
                    lcond, lp = _media_label_conditions(db, lbl, exact=True, prefix=f'mlx{j}')
                    if lcond:
                        label_or_parts.append(lcond)
                        label_params.update(lp)
            else:
                lcond, lp = _media_label_conditions(db, filter_media_label)
                if lcond:
                    label_or_parts.append(lcond)
                    label_params.update(lp)

            if label_or_parts:
                ccm_rows = db.execute(text(
                    f"SELECT DISTINCT call_uuid FROM carrier_call_media WHERE {' OR '.join(label_or_parts)}"
                ), label_params).all()
                cond = _mk_call_id_cond({r[0] for r in ccm_rows})
            else:
                cond = '1=0'
            _pre_restrict_conditions.append(cond)

        # Recipient Carrier: resolve to matching NPA-NXX codes, then to the
        # call_ids whose LRN's derived NPA-NXX is one of them (same
        # _NPANXX_EXPR used to build lrn_company in the sort-by-it case
        # below), instead of joining dsip_npanxx_carrier across the whole
        # call history.
        if filter_lrn_in or filter_lrn_company:
            if filter_lrn_in:
                ph = ', '.join(f':lrnv_{i}' for i in range(len(filter_lrn_in)))
                npx_rows = db.execute(text(
                    f"SELECT npanxx FROM dsip_npanxx_carrier WHERE company IN ({ph})"
                ), {f'lrnv_{i}': v for i, v in enumerate(filter_lrn_in)}).all()
            else:
                npx_rows = db.execute(text(
                    "SELECT npanxx FROM dsip_npanxx_carrier WHERE company LIKE :v"
                ), {'v': f'%{filter_lrn_company}%'}).all()

            if npx_rows:
                npx_set = {r[0] for r in npx_rows}
                ph2 = ', '.join(f':nx_{i}' for i in range(len(npx_set)))
                nx_params = {f'nx_{i}': v for i, v in enumerate(npx_set)}
                lrn_rows = db.execute(text(f"""
                    SELECT call_id FROM ({_search_union}) t_all
                    WHERE ({_NPANXX_EXPR}) IN ({ph2})
                """), {**sql_params, **nx_params}).all()
                cond = _mk_call_id_cond({r[0] for r in lrn_rows})
            else:
                cond = '1=0'
            _pre_restrict_conditions.append(cond)

        # Quality Flags: dsip_lcr_carrier_quality is keyed by (lrn, carrier_id),
        # not by call, so a later call to the same LRN through the same carrier
        # can overwrite an earlier call's row -- including its call_id -- before
        # this filter ever runs (confirmed: a call whose cell clearly showed a
        # media IP mismatch had no row here because a second call to the same
        # LRN/carrier 46s later had already claimed the (lrn, carrier_id) slot).
        # media_ip_mismatch has an independent, per-call source of truth in
        # carrier_call_media (keyed by call_uuid, never collides across calls),
        # so when that flag is requested its matches are resolved from BOTH
        # sources and unioned. Every other reason_code still relies solely on
        # dsip_lcr_carrier_quality -- no independent per-call source exists yet.
        if filter_qflag_in or filter_qflag:
            if filter_qflag_in:
                ph = ', '.join(f':qfv_{i}' for i in range(len(filter_qflag_in)))
                qf_rows = db.execute(text(
                    f"SELECT DISTINCT call_id FROM dsip_lcr_carrier_quality WHERE reason_code IN ({ph}) "
                    f"AND NOT (reason_code IN ('sip_reason_warning', 'bad_identity_info') AND flag_count = 1)"
                ), {f'qfv_{i}': v for i, v in enumerate(filter_qflag_in)}).all()
                wants_mismatch = 'media_ip_mismatch' in filter_qflag_in
                wants_no_lookup = 'no_cert_lookup' in filter_qflag_in
                wants_no_dest = 'dest_not_verified' in filter_qflag_in
            else:
                qf_rows = db.execute(text(
                    "SELECT DISTINCT call_id FROM dsip_lcr_carrier_quality WHERE reason_code LIKE :v "
                    "AND NOT (reason_code IN ('sip_reason_warning', 'bad_identity_info') AND flag_count = 1)"
                ), {'v': f'%{filter_qflag}%'}).all()
                wants_mismatch = filter_qflag.lower() in 'media_ip_mismatch'
                wants_no_lookup = filter_qflag.lower() in 'no_cert_lookup'
                wants_no_dest = filter_qflag.lower() in 'dest_not_verified'

            matched_call_ids = {r[0] for r in qf_rows}

            # no_cert_lookup is never in dsip_lcr_carrier_quality; its only
            # source is dsip_stirshaken_verification.lookup_state.
            if wants_no_lookup:
                nl_rows = db.execute(text(
                    "SELECT DISTINCT call_id FROM dsip_stirshaken_verification "
                    "WHERE lookup_state = 'anomaly' "
                    "AND signed_at >= :dtfilter - INTERVAL 1 HOUR AND signed_at < :dtfilter_end"
                ), {'dtfilter': dtfilter, 'dtfilter_end': dtfilter_end}).all()
                matched_call_ids.update(r[0] for r in nl_rows)

            # dest_not_verified: same story, from dest_state.
            if wants_no_dest:
                nd_rows = db.execute(text(
                    "SELECT DISTINCT call_id FROM dsip_stirshaken_verification "
                    "WHERE dest_state = 'missing' "
                    "AND signed_at >= :dtfilter - INTERVAL 1 HOUR AND signed_at < :dtfilter_end"
                ), {'dtfilter': dtfilter, 'dtfilter_end': dtfilter_end}).all()
                matched_call_ids.update(r[0] for r in nd_rows)

            if wants_mismatch:
                ccm_all_rows = db.execute(text(f"""
                    SELECT t_all.call_id, ccm.media_ip, ccm.actual_rtp_ip, t_all.src_address, t_all.dst_address
                    FROM ({_search_union}) t_all
                    JOIN carrier_call_media ccm ON ccm.call_uuid = t_all.call_id
                    WHERE ccm.actual_rtp_ip IS NOT NULL AND ccm.actual_rtp_ip != ''
                """), sql_params).all()
                matched_call_ids.update(
                    r[0] for r in ccm_all_rows if _has_ip_mismatch(r[1], r[2], r[3], r[4])
                )

            # low_mos: straight from the per-call quality columns.
            if ('low_mos' in filter_qflag_in) if filter_qflag_in else (filter_qflag.lower() in 'low_mos'):
                lm_rows = db.execute(text(
                    "SELECT call_uuid FROM carrier_call_media WHERE mos IS NOT NULL AND mos < :low "
                    "AND created >= :dtfilter - INTERVAL 6 HOUR AND created < :dtfilter_end"
                ), {'low': LOW_MOS_X10, 'dtfilter': dtfilter, 'dtfilter_end': dtfilter_end}).all()
                matched_call_ids.update(r[0] for r in lm_rows)

            # FAS guard flags come from its decision log, one row per decision.
            wanted_fas = ({f for f in filter_qflag_in if f in FAS_FLAGS} if filter_qflag_in
                          else {f for f in FAS_FLAGS if filter_qflag.lower() in f})
            if wanted_fas:
                fas_all = _fas_flag_map(
                    db, 'created_at >= :dtfilter - INTERVAL 1 HOUR AND created_at < :dtfilter_end',
                    {'dtfilter': dtfilter, 'dtfilter_end': dtfilter_end})
                matched_call_ids.update(c for c, flags in fas_all.items() if flags & wanted_fas)

            cond = _mk_call_id_cond(matched_call_ids)
            if cond:
                _pre_restrict_conditions.append(cond)

        # STIR/SHAKEN IP: same per-event fetches table the search box
        # resolves against above, just filtered by the checked/typed IP(s)
        # instead of the free-text search value.
        if filter_ss_ip_in or filter_ss_ip:
            if filter_ss_ip_in:
                ph = ', '.join(f':ssipv_{i}' for i in range(len(filter_ss_ip_in)))
                ssip_params = {f'ssipv_{i}': v for i, v in enumerate(filter_ss_ip_in)}
                ssip_where = f'f.fetch_ip IN ({ph})'
            else:
                ssip_params = {'ssip_v': f'%{filter_ss_ip}%'}
                ssip_where = 'f.fetch_ip LIKE :ssip_v'
            ssip_params['dtfilter']     = dtfilter
            ssip_params['dtfilter_end'] = dtfilter_end
            fetch_rows = db.execute(text(f"""
                SELECT DISTINCT ssv.call_id
                FROM dsip_stirshaken_fetches f
                JOIN dsip_stirshaken_verification ssv ON ssv.token = f.token
                WHERE {ssip_where}
                  AND ssv.signed_at >= :dtfilter AND ssv.signed_at < :dtfilter_end
            """), ssip_params).all()
            cond = _mk_call_id_cond({r[0] for r in fetch_rows})
            if cond:
                _pre_restrict_conditions.append(cond)

        # STIR/SHAKEN Label: resolve the ASN override label to its IP/CIDR
        # entries (against fetch_ip rather than the full path's joined
        # ss_all_fetch_ips column), then to the matching call_ids.
        if filter_ss_label_in or filter_ss_label:
            ss_label_or_parts = []
            ss_label_params = {}
            if filter_ss_label_in:
                for j, lbl in enumerate(filter_ss_label_in):
                    lcond, lp = _asn_override_label_conditions(
                        db, lbl, exact=True, prefix=f'sslx{j}', column='f.fetch_ip'
                    )
                    if lcond:
                        ss_label_or_parts.append(lcond)
                        ss_label_params.update(lp)
            else:
                lcond, lp = _asn_override_label_conditions(db, filter_ss_label, column='f.fetch_ip')
                if lcond:
                    ss_label_or_parts.append(lcond)
                    ss_label_params.update(lp)

            if ss_label_or_parts:
                ss_label_params['dtfilter']     = dtfilter
                ss_label_params['dtfilter_end'] = dtfilter_end
                fetch_rows = db.execute(text(f"""
                    SELECT DISTINCT ssv.call_id
                    FROM dsip_stirshaken_fetches f
                    JOIN dsip_stirshaken_verification ssv ON ssv.token = f.token
                    WHERE ({' OR '.join(ss_label_or_parts)})
                      AND ssv.signed_at >= :dtfilter AND ssv.signed_at < :dtfilter_end
                """), ss_label_params).all()
                cond = _mk_call_id_cond({r[0] for r in fetch_rows})
            else:
                cond = '1=0'
            _pre_restrict_conditions.append(cond)

        _restrict_suffix_cdrs = ''.join(
            ' AND (' + c.format(CID='t1.sip_call_id') + ')' for c in _pre_restrict_conditions
        )
        _restrict_suffix_acc = ''.join(
            ' AND (' + c.format(CID='acc.callid') + ')' for c in _pre_restrict_conditions
        )

        q_cdrs = f"""
            (SELECT {_CDRS_COLS} {_CDRS_JOIN}
             WHERE t1.src_gwgroupid = :gwgroupid AND t1.call_start_time >= :dtfilter AND t1.call_start_time < :dtfilter_end{_restrict_suffix_cdrs})
            UNION ALL
            (SELECT {_CDRS_COLS} {_CDRS_JOIN}
             WHERE t1.dst_gwgroupid = :gwgroupid
               AND (t1.src_gwgroupid IS NULL OR t1.src_gwgroupid <> :gwgroupid)
               AND t1.call_start_time >= :dtfilter AND t1.call_start_time < :dtfilter_end{_restrict_suffix_cdrs})
        """
        if nonCompletedCalls:
            q_acc = f"""
                (SELECT {_ACC_COLS} {_ACC_JOIN}
                 WHERE acc.src_gwgroupid = :gwgroupid AND acc.time >= :dtfilter AND acc.time < :dtfilter_end{_restrict_suffix_acc})
                UNION ALL
                (SELECT {_ACC_COLS} {_ACC_JOIN}
                 WHERE acc.dst_gwgroupid = :gwgroupid
                   AND (acc.src_gwgroupid IS NULL OR acc.src_gwgroupid <> :gwgroupid)
                   AND acc.time >= :dtfilter AND acc.time < :dtfilter_end{_restrict_suffix_acc})
            """
            union = f"{q_cdrs} UNION ALL {q_acc}"
        else:
            union = q_cdrs

        # Deduplicate: for each call_id keep only the row with the highest duration.
        # ROW_NUMBER() OVER (PARTITION BY call_id ORDER BY call_duration DESC) = 1
        # ensures the completed CDR wins over the 0-duration ACC record.
        # Ring guard rows (one acc row per carrier attempt Kamailio abandoned for
        # not ringing, sip_reason 'Ring Guard: ...') are records of their own: each
        # gets its own partition, so it is listed and never stands in for the
        # call's outcome.
        dedup = f"""
            SELECT
                cdr_id, call_start_time, call_duration, call_direction,
                src_gwgroupid, src_gwgroupname, dst_gwgroupid, dst_gwgroupname,
                src_username, dst_username, src_address, dst_address, call_id,
                lrn, lcr_carrier, sip_code, sip_reason, lcr_ocn
            FROM (
                SELECT *,
                    ROW_NUMBER() OVER (
                        PARTITION BY call_id,
                            CASE WHEN sip_reason LIKE 'Ring Guard%%' THEN cdr_id ELSE 0 END
                        ORDER BY call_duration DESC
                    ) AS _rn
                FROM ({union}) t_union
            ) t_ranked
            WHERE _rn = 1
        """

        deck = _get_ratedeck(db)
        ocn_lookup = _get_ocn_rates(db)
        billing_terms = _get_billing_terms(db)

        if use_fast_path:
            # Every filter and the free-text search are now fully resolved
            # up-front (see _pre_restrict_conditions / _mk_call_id_cond
            # above), baked into q_cdrs/q_acc before dedup ever runs --
            # where_parts stays empty here; nothing left to add to it.
            where_parts = []

            if order_col == 'lrn_company':
                # The one sort that needs a joined *value* materialized before
                # LIMIT rather than just a restriction on it -- but
                # dsip_npanxx_carrier is a single indexed lookup per NPA-NXX,
                # so this stays cheap (unlike the quality/STIR-SHAKEN joins,
                # which were the actual cost of the old "full path" and are
                # still deferred to the per-page lookups below regardless of
                # sort column). `t_all.*` (not bare `*`) keeps the column
                # shape identical to the non-sort case, since the row-index
                # unpacking below assumes it.
                base_sql = f"""
                    SELECT SQL_CALC_FOUND_ROWS t_all.* FROM ({dedup}) t_all
                    LEFT JOIN dsip_npanxx_carrier nc ON nc.npanxx = ({_NPANXX_EXPR})
                """
                if where_parts:
                    base_sql += ' WHERE ' + ' AND '.join(where_parts)
                base_sql += f" ORDER BY nc.company {order_dir}"
            else:
                base_sql = f"SELECT SQL_CALC_FOUND_ROWS * FROM ({dedup}) t_all"
                if where_parts:
                    base_sql += ' WHERE ' + ' AND '.join(where_parts)
                base_sql += f" ORDER BY `{order_col}` {order_dir}"
            if paging:
                sql_params['page_len']   = page_len
                sql_params['page_start'] = page_start
                base_sql += " LIMIT :page_len OFFSET :page_start"

            base_rows  = db.execute(text(base_sql), sql_params).all()
            total_rows = db.execute(text('SELECT FOUND_ROWS()')).scalar()

            # base_rows columns: 0 cdr_id 1 call_start_time 2 call_duration 3 call_direction
            # 4 src_gwgroupid 5 src_gwgroupname 6 dst_gwgroupid 7 dst_gwgroupname
            # 8 src_username 9 dst_username 10 src_address 11 dst_address 12 call_id
            # 13 lrn 14 lcr_carrier 15 sip_code 16 sip_reason 17 lcr_ocn
            call_ids = [r[12] for r in base_rows if r[12] is not None]

            ccm_map, npanxx_map, qf_map, ss_map, fas_map, cq_map = {}, {}, {}, {}, {}, {}
            rec_set = set()
            if call_ids:
                ph = ', '.join(f':cid_{i}' for i in range(len(call_ids)))
                cid_params = {f'cid_{i}': v for i, v in enumerate(call_ids)}

                ccm_rows = db.execute(text(
                    f"SELECT call_uuid, media_ip, actual_rtp_ip, mos, mos_min, jitter_ms, loss_pct, rtt_us "
                    f"FROM carrier_call_media WHERE call_uuid IN ({ph})"
                ), cid_params).all()
                ccm_map = {r[0]: (r[1], r[2]) for r in ccm_rows}
                cq_map = {r[0]: _call_quality(*r[3:8]) for r in ccm_rows if r[3]}

                npanxx_set = {v for v in (_npanxx_from_lrn(r[13]) for r in base_rows) if v}
                if npanxx_set:
                    ph2 = ', '.join(f':nx_{i}' for i in range(len(npanxx_set)))
                    nx_params = {f'nx_{i}': v for i, v in enumerate(npanxx_set)}
                    nc_rows = db.execute(text(
                        f"SELECT npanxx, company, companytype FROM dsip_npanxx_carrier "
                        f"WHERE npanxx IN ({ph2})"
                    ), nx_params).all()
                    npanxx_map = {r[0]: (r[1], r[2]) for r in nc_rows}

                # sip_reason_warning/bad_identity_info are purely informational
                # (never block a route) and fire often enough on ordinary
                # carrier-side SIP Reason/Warning headers that a single, non-
                # recurring occurrence is just noise on the badge -- same
                # reasoning as the LCR Call Quality list filter. Once one
                # recurs (flag_count >= 2) for that lrn/carrier it's worth
                # surfacing here too.
                qf_rows = db.execute(text(
                    f"SELECT call_id, GROUP_CONCAT(DISTINCT reason_code ORDER BY id SEPARATOR ',') "
                    f"FROM dsip_lcr_carrier_quality WHERE call_id IN ({ph}) "
                    f"AND NOT (reason_code IN ('sip_reason_warning', 'bad_identity_info') AND flag_count = 1) "
                    f"GROUP BY call_id"
                ), cid_params).all()
                qf_map = {r[0]: r[1] for r in qf_rows}

                ss_rows = db.execute(text(
                    f"SELECT call_id, MAX(fetched), MAX(fetch_delay_ms), SUM(fetch_count), "
                    f"SUBSTRING_INDEX(GROUP_CONCAT(fetch_ip ORDER BY fetch_at DESC SEPARATOR ','), ',', 1), "
                    f"MAX(lookup_state = 'anomaly'), MAX(dest_state = 'missing') "
                    f"FROM dsip_stirshaken_verification WHERE call_id IN ({ph}) GROUP BY call_id"
                ), cid_params).all()
                ss_map = {r[0]: {'fetched': bool(r[1]), 'delay_ms': r[2],
                                  'count': int(r[3] or 0), 'ip': r[4],
                                  'lookup_anomaly': bool(r[5]),
                                  'dest_missing': bool(r[6])} for r in ss_rows}

                rec_rows = db.execute(text(
                    f"SELECT call_id FROM dsip_call_recordings WHERE call_id IN ({ph})"
                ), cid_params).all()
                rec_set = {r[0] for r in rec_rows}

                # FAS guard decisions for these legs. A redial is logged on the
                # leg that was abandoned; the leg that replaced it is one of
                # these rows too, so look the previous leg up as well.
                fas_ids = set(call_ids) | {m.group(1) + str(int(m.group(2)) - 1) for m in
                                           (re.match(r'^(.*-fas)(\d+)$', c or '') for c in call_ids)
                                           if m and int(m.group(2)) > 1}
                fph = ', '.join(f':fas_{i}' for i in range(len(fas_ids)))
                fas_map = _fas_flag_map(db, f'call_id IN ({fph})',
                                        {f'fas_{i}': c for i, c in enumerate(fas_ids)}) if fas_ids else {}

            cdrs = []
            for row in base_rows:
                call_id = row[12]
                media_ip, actual_ip = ccm_map.get(call_id, (None, None))
                npanxx = _npanxx_from_lrn(row[13])
                company, companytype = npanxx_map.get(npanxx, ('', '')) if npanxx else ('', '')
                lrn_looked_up = npanxx in npanxx_map if npanxx else False
                ss = ss_map.get(call_id, {})

                rate = _lookup_rate(deck, row[14], row[13], row[8], ocn=row[17], ocn_lookup=ocn_lookup)
                dur  = int(row[2]) if row[2] is not None else 0
                call_date = row[1]
                billed_min = _billed_seconds(billing_terms, row[14], call_date, dur) / 60.0
                total_cost = round(rate * billed_min, 6) if rate is not None else None

                # dsip_lcr_carrier_quality is keyed by (lrn, carrier_id), so a later
                # call to the same LRN through the same carrier can silently overwrite
                # this call's row (including its call_id) before we ever read it here.
                # carrier_call_media is keyed per call_uuid and never collides across
                # calls, so derive media_ip_mismatch from it directly rather than
                # trusting qf_map alone -- that keeps the badge consistent with the
                # cdr-media-mismatch-cell highlight, which already reads this same data.
                quality_flags = set(filter(None, (qf_map.get(call_id) or '').split(',')))
                if _has_ip_mismatch(media_ip, actual_ip, row[10], row[11]):
                    quality_flags.add('media_ip_mismatch')
                # Some branch of this call went out on a STIR/SHAKEN-whitelisted
                # route (carrier+OCN that normally fetches our cert within 60s)
                # and was not looked up. Lives only in dsip_stirshaken_verification
                # -- see stirshaken_route_monitor.py for why it is not a
                # dsip_lcr_carrier_quality reason_code.
                if ss.get('lookup_anomaly'):
                    quality_flags.add('no_cert_lookup')
                # Narrower: the destination carrier's own verifier (not just
                # anyone) normally looks up every call on this route, and did
                # not for some branch of this call -- see dest_state in
                # stirshaken_route_monitor.py.
                if ss.get('dest_missing'):
                    quality_flags.add('dest_not_verified')
                quality_flags |= _fas_flags_for_row(fas_map.get(call_id, set()), row[15])
                cq = cq_map.get(call_id) or {}
                if cq.get('low'):
                    quality_flags.add('low_mos')

                cdrs.append({
                    'cdr_id':          int(row[0]) if row[0] is not None else None,
                    'call_start_time': row[1],
                    'call_duration':   str(row[2]),
                    'call_direction':  row[3],
                    'src_gwgroupid':   row[4],
                    'src_gwgroupname': row[5],
                    'dst_gwgroupid':   row[6],
                    'dst_gwgroupname': row[7],
                    'src_username':    row[8],
                    'dst_username':    row[9],
                    'src_address':     row[10],
                    'dst_address':     row[11],
                    'call_id':         call_id,
                    'media_ip':        media_ip,
                    'actual_ip':       actual_ip or '',
                    'lrn':             row[13],
                    'lcr_carrier':     row[14],
                    'sip_code':        row[15] or '',
                    'sip_reason':      row[16] or '',
                    'lcr_ocn':         row[17] or '',
                    'rate_per_min':    rate,
                    'total_cost':      total_cost,
                    'lrn_company':     company or '',
                    'lrn_companytype': companytype or '',
                    'lrn_looked_up':   bool(lrn_looked_up),
                    'quality_flags':   ','.join(sorted(quality_flags)),
                    'mos':             cq.get('mos'),
                    'mos_min':         cq.get('mos_min'),
                    'jitter_ms':       cq.get('jitter_ms'),
                    'loss_pct':        cq.get('loss_pct'),
                    'rtt_ms':          cq.get('rtt_ms'),
                    'ss_signed':       call_id in ss_map,
                    'ss_fetched':      ss.get('fetched', False),
                    'ss_fetch_delay_ms': ss.get('delay_ms'),
                    'ss_fetch_count':  ss.get('count', 0),
                    'ss_fetch_ip':     ss.get('ip') or '',
                    'has_recording':   call_id in rec_set,
                })

            return jsonify({
                'draw':          draw,
                'status':        '200',
                'data':          cdrs,
                'total_rows':    total_rows,
                'filtered_rows': total_rows,
            })

    except Exception as ex:
        db.rollback()
        if is_budget_error(ex):
            return jsonify({'error': budget_message(budget)}), 503
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/api/filter-values/<int:gwgroupid>', methods=['GET', 'POST'])
def getCdrFilterValues(gwgroupid):
    """Return distinct OCN, recipient-carrier, and SIP code values for the multi-filter widgets.
    Optional ?search= narrows results to rows matching the DataTable search string."""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401
    db = DummySession()
    budget = budget_seconds(settings)
    try:
        db = startSession()
        _ensure_table(db)
        db = BudgetedSession(db, budget, text)   # see getEnhancedCDRS

        search_val = (request.values.get('search') or '').strip()

        # See _parse_date_filter in getEnhancedCDRS -- blank AND malformed
        # date-picker values both fall back to the default instead of 500ing.
        dtfilter = _parse_date_filter(request.values.get('dtfilter'), datetime.now() - timedelta(days=2))
        dtfilter_end_default = datetime.now() + timedelta(days=1)
        dtfilter_end_raw = request.values.get('dtfilter_end')
        if dtfilter_end_raw:
            dtfilter_end = _parse_date_filter(dtfilter_end_raw, None)
            dtfilter_end = dtfilter_end + timedelta(days=1) if dtfilter_end else dtfilter_end_default
        else:
            dtfilter_end = dtfilter_end_default

        base_where = "(src_gwgroupid = :gwg OR dst_gwgroupid = :gwg) AND time >= :dtfilter AND time < :dtfilter_end"
        params = {'gwg': str(gwgroupid), 'dtfilter': dtfilter, 'dtfilter_end': dtfilter_end}

        search_where = ''
        search_where_a = ''
        if search_val:
            # acc table uses src_user/dst_user/callid — NOT the aliased names
            # media_ip lives in carrier_call_media (requires a join), so omit it here
            search_where = """ AND (
                src_user    LIKE :sv OR dst_user    LIKE :sv
                OR lrn      LIKE :sv OR lcr_carrier LIKE :sv
                OR sip_code LIKE :sv OR sip_reason  LIKE :sv
                OR callid   LIKE :sv
            )"""
            search_where_a = """ AND (
                a.src_user    LIKE :sv OR a.dst_user    LIKE :sv
                OR a.lrn      LIKE :sv OR a.lcr_carrier LIKE :sv
                OR a.sip_code LIKE :sv OR a.sip_reason  LIKE :sv
                OR a.callid   LIKE :sv
            )"""
            params['sv'] = f'%{search_val}%'

        ocn_rows = db.execute(text(f"""
            SELECT DISTINCT lcr_ocn
            FROM acc
            WHERE {base_where}{search_where}
              AND lcr_ocn IS NOT NULL AND lcr_ocn != ''
            ORDER BY lcr_ocn
            LIMIT 300
        """), params).fetchall()

        company_rows = db.execute(text(f"""
            SELECT DISTINCT nc.company
            FROM acc a
            JOIN dsip_npanxx_carrier nc ON nc.npanxx = (CASE
                WHEN a.lrn LIKE '+1%%' THEN SUBSTRING(a.lrn, 3, 6)
                WHEN a.lrn LIKE '1%%' AND LENGTH(a.lrn) = 12 THEN SUBSTRING(a.lrn, 2, 6)
                WHEN a.lrn IS NOT NULL AND LENGTH(a.lrn) >= 6 THEN LEFT(a.lrn, 6)
                ELSE NULL
            END)
            WHERE (a.src_gwgroupid = :gwg OR a.dst_gwgroupid = :gwg)
              AND a.time >= :dtfilter AND a.time < :dtfilter_end{search_where_a}
              AND nc.company IS NOT NULL AND nc.company != ''
            ORDER BY nc.company
            LIMIT 300
        """), params).fetchall()

        sip_rows = db.execute(text(f"""
            SELECT DISTINCT sip_code
            FROM acc
            WHERE {base_where}{search_where}
              AND sip_code IS NOT NULL AND sip_code != ''
            ORDER BY sip_code
            LIMIT 100
        """), params).fetchall()

        # Every distinct fetch IP across every branch of every in-scope call --
        # joining through to dsip_stirshaken_fetches (the per-event child
        # table), not just dsip_stirshaken_verification.fetch_ip, which only
        # ever records the single first-to-respond IP per branch and would
        # silently omit any IP that fetched but didn't win that race.
        #
        # Driven from acc: the date-bounded call ids of this gateway group (two
        # indexed range scans, src and dst, instead of an OR) probe
        # dsip_stirshaken_verification by primary key. Joined the plain way,
        # the optimizer walked all of dsip_stirshaken_verification (every
        # signed call ever) and probed acc for each, whatever the date range:
        # 6.4 s for 2 days and 22.7 s for 14 days on one gateway group, against
        # 0.45 s and 9.2 s this way, same rows (measured 2026-12-05). The
        # CONVERT is needed because acc.callid is utf8mb3 and call_id is
        # utf8mb4; without it MariaDB can't use the primary key for the probe.
        _ss_calls = (
            "SELECT CONVERT(a.callid USING utf8mb4) COLLATE utf8mb4_general_ci AS callid "
            "FROM acc a WHERE a.{side}_gwgroupid = :gwg "
            "AND a.time >= :dtfilter AND a.time < :dtfilter_end" + search_where_a)
        ss_ip_rows = db.execute(text(f"""
            SELECT DISTINCT f.fetch_ip
            FROM ({_ss_calls.format(side='src')} UNION {_ss_calls.format(side='dst')}) c
            STRAIGHT_JOIN dsip_stirshaken_verification ssv ON ssv.call_id = c.callid
            STRAIGHT_JOIN dsip_stirshaken_fetches f ON f.token = ssv.token
            ORDER BY f.fetch_ip
            LIMIT 300
        """), params).fetchall()

        return jsonify({
            'ocn':         [r[0] for r in ocn_rows],
            'lrn_company': [r[0] for r in company_rows],
            'sip_codes':   [str(r[0]) for r in sip_rows],
            'ss_fetch_ips': [r[0] for r in ss_ip_rows],
        })
    except Exception as ex:
        if is_budget_error(ex):
            return jsonify({'error': budget_message(budget)}), 503
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Media IP label API  (session-auth, not Bearer-token API)
# ---------------------------------------------------------------------------

@enhanced_cdr.route('/enhanced-cdrs/media-labels', methods=['GET'])
def getMediaLabels():
    """Return all media IP labels as {ip_addr: label} dict."""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        rows = db.execute(text("SELECT ip_addr, label FROM dsip_media_ip_labels ORDER BY ip_addr")).all()
        labels = {r[0]: r[1] for r in rows}
        return jsonify({'data': labels})
    except Exception as ex:
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/media-labels', methods=['POST'])
def upsertMediaLabel():
    """Create or update a label for a media IP address.
    Body: { ip_addr: '1.2.3.4', label: 'My Carrier' }
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    body = request.get_json(force=True, silent=True) or {}
    ip_addr = (body.get('ip_addr') or '').strip()
    label   = (body.get('label')   or '').strip()

    if not ip_addr or not label:
        return jsonify({'error': 'ip_addr and label are required'}), 400

    try:
        ipaddress.ip_network(ip_addr, strict=False)
    except ValueError:
        return jsonify({'error': 'Invalid IP address or CIDR notation (e.g. 1.2.3.4 or 10.0.0.0/24)'}), 400

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        db.execute(
            text("""
                INSERT INTO dsip_media_ip_labels (ip_addr, label)
                VALUES (:ip, :lbl)
                ON DUPLICATE KEY UPDATE label = VALUES(label)
            """),
            {'ip': ip_addr, 'lbl': label}
        )
        db.commit()
        return jsonify({'status': 'ok'})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/lrn-carrier', methods=['GET'])
def getLrnCarrier():
    """Batch NPA-NXX → carrier lookup via TelcoData.us.
    Query param: npanxx  (comma-separated 6-digit strings, e.g. "206601,212555")
    Response: { data: { "206601": { company, ocn, companytype, state, ratecenter }, ... } }

    Cache hierarchy:
      L1: _lrn_carrier_cache (process memory, cleared on restart)
      L2: dsip_npanxx_carrier DB table (persistent, shared across workers/restarts)
      L3: TelcoData.us API (external HTTP, result written to L1 + L2)
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    raw = (request.args.get('npanxx') or '').strip()
    if not raw:
        return jsonify({'data': {}})

    valid = [x.strip() for x in raw.split(',') if len(x.strip()) == 6 and x.strip().isdigit()]
    if not valid:
        return jsonify({'data': {}})

    results = {}
    db_misses = []  # codes not in L1 cache

    # --- L1: process-memory cache ---
    for npanxx in valid:
        if npanxx in _lrn_carrier_cache:
            if _lrn_carrier_cache[npanxx]:
                results[npanxx] = _lrn_carrier_cache[npanxx]
        else:
            db_misses.append(npanxx)

    if not db_misses:
        return jsonify({'data': results})

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)

        # --- L2: DB persistent cache ---
        placeholders = ', '.join([f':n{i}' for i in range(len(db_misses))])
        db_params = {f'n{i}': db_misses[i] for i in range(len(db_misses))}
        db_rows = db.execute(
            text(f"SELECT npanxx, company, ocn, companytype, state, ratecenter "
                 f"FROM dsip_npanxx_carrier WHERE npanxx IN ({placeholders})"),
            db_params
        ).all()

        db_found = set()
        for r in db_rows:
            info = {'company': r[1], 'ocn': r[2], 'companytype': r[3],
                    'state': r[4], 'ratecenter': r[5]}
            _lrn_carrier_cache[r[0]] = info   # warm L1
            results[r[0]] = info
            db_found.add(r[0])

        # No L3 here on purpose. This route runs on bjoern -- a single-threaded
        # WSGI server (confirmed via systemd Tasks=1) that executes one request
        # at a time on its one and only thread; a ThreadPoolExecutor here only
        # parallelizes *this* request's own misses, it does not let bjoern pick
        # up any other user's request while this one waits on TelcoData.us. An
        # inline external-HTTP fallback here is exactly what caused the
        # 2026-10-26 GUI-wide hang and contributed to the 2026-10-27 disk-fill
        # incident (same stuck-request pattern, run undetected for 24h+). A
        # cache miss (not in L1/L2) is just omitted from the response -- the
        # frontend leaves that cell blank until npanxx_ip_intel_backfill.py
        # (cron, every 5 min, runs entirely outside this process) fills
        # dsip_npanxx_carrier and the next page draw picks it up.

    except Exception as ex:
        db.rollback()
        debugException(ex)
    finally:
        db.close()

    return jsonify({'data': results})


@enhanced_cdr.route('/enhanced-cdrs/ip-intel', methods=['GET'])
def getIpIntel():
    """Batch IP → ASN/org/ISP/rDNS lookup via ip-api.com.
    Used to identify who actually pulled a STIR/SHAKEN cert -- the recipient
    carrier's own network vs. a third-party verification vendor or cloud host.
    Query param: ips  (comma-separated bare IPv4 addresses)
    Response: { data: { "1.2.3.4": { asn, org, isp, rdns }, ... } }

    Cache hierarchy (mirrors getLrnCarrier):
      L1: _ip_intel_cache (process memory, cleared on restart)
      L2: dsip_ip_intel DB table (persistent, shared across workers/restarts)
      L3: ip-api.com (external HTTP, result written to L1 + L2)
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    raw = (request.args.get('ips') or '').strip()
    if not raw:
        return jsonify({'data': {}})

    valid = []
    for ip in raw.split(','):
        ip = ip.strip()
        try:
            ipaddress.ip_address(ip)
            valid.append(ip)
        except ValueError:
            continue
    if not valid:
        return jsonify({'data': {}})

    results = {}
    db_misses = []  # IPs not in L1 cache

    # --- L1: process-memory cache ---
    for ip in valid:
        if ip in _ip_intel_cache:
            if _ip_intel_cache[ip]:
                results[ip] = _ip_intel_cache[ip]
        else:
            db_misses.append(ip)

    if not db_misses:
        return jsonify({'data': results})

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)

        # --- L2: DB persistent cache ---
        placeholders = ', '.join([f':i{i}' for i in range(len(db_misses))])
        db_params = {f'i{i}': db_misses[i] for i in range(len(db_misses))}
        db_rows = db.execute(
            text(f"SELECT ip_addr, asn, org, isp, rdns "
                 f"FROM dsip_ip_intel WHERE ip_addr IN ({placeholders})"),
            db_params
        ).all()

        db_found = set()
        for r in db_rows:
            info = {'asn': r[1] or '', 'org': r[2] or '', 'isp': r[3] or '', 'rdns': r[4] or ''}
            _ip_intel_cache[r[0]] = info   # warm L1
            results[r[0]] = info
            db_found.add(r[0])

        # No L3 here on purpose -- same reasoning as getLrnCarrier() above: this
        # route runs on bjoern's single request-serving thread, and an inline
        # external-HTTP fallback here is one of the two confirmed causes of the
        # 2026-10-26/27 incidents. A cache miss is just omitted from the
        # response; npanxx_ip_intel_backfill.py (cron, every 5 min, outside
        # this process) fills dsip_ip_intel and the next page draw picks it up.

    except Exception as ex:
        db.rollback()
        debugException(ex)
    finally:
        db.close()

    return jsonify({'data': results})


_FAS_LEG_RE = re.compile(r'-fas\d+$')


def _ss_attempts(branch_rows, fetch_rows, outcome_rows):
    """Group one call's signed STIR/SHAKEN branches into call attempts, each
    with its carrier, how it ended and who fetched its cert (delay measured
    from that attempt's own signing, not the first attempt's).

    branch_rows:  (token, gw, dest_tn, signed_at, call_id, carrier_name)
    fetch_rows:   (token, fetch_at, fetch_ip, fetch_ua)
    outcome_rows: (callid, time, sip_code, sip_reason, lcr_carrier) from acc
                  INVITE rows (answers) and missed_calls (failures)
    """
    by_token = {}
    for f in fetch_rows:
        by_token.setdefault(f[0], []).append(f)
    ordered = sorted(branch_rows, key=lambda r: (r[3], r[4]))
    # Each outcome row belongs to the latest attempt on the same leg (Call-ID)
    # signed at or before it, for the same carrier when both name one.
    leg_outcome = {}
    for o in sorted(outcome_rows, key=lambda r: r[1]):
        owner = None
        for i, b in enumerate(ordered):
            if b[4] == o[0] and b[3] <= o[1] and (not b[5] or not o[4] or b[5] == o[4]):
                owner = i
        if owner is not None and owner not in leg_outcome:
            leg_outcome[owner] = o
    attempts = []
    for i, b in enumerate(ordered):
        token, gw, dest_tn, signed_at, leg_cid, carrier = b[:6]
        later = i + 1 < len(ordered)
        outcome = leg_outcome.get(i)
        if outcome is not None:
            code = str(outcome[2] or '')
            state = 'answered' if code.startswith('2') else 'failed'
            reason = (code + ' ' + (outcome[3] or '')).strip()
        else:
            state = 'failed' if later else 'unknown'
            reason = ''
        # Answered, then hung up by the FAS guard and dialed again.
        if state == 'answered' and later:
            state = 'redialed'
        lookups = []
        for f in by_token.get(token, []):
            lookups.append({
                'fetch_ip': f[2], 'fetch_ua': f[3] or '',
                'fetch_at': f[1].isoformat(),
                'delay_sec': round((f[1] - signed_at).total_seconds(), 3),
            })
        attempts.append({
            'n': i + 1, 'token': token, 'call_id': leg_cid, 'carrier': carrier or '',
            'gw': gw, 'dest_tn': dest_tn, 'signed_at': signed_at.isoformat(),
            'outcome': state, 'reason': reason, 'lookups': lookups,
        })
    return attempts


@enhanced_cdr.route('/enhanced-cdrs/api/ss-detail/<path:call_id>', methods=['GET'])
def getSSDetail(call_id):
    """Per-call STIR/SHAKEN detail for the hover waterfall: every signed branch
    (one row per gateway/retry) and every individual cert-fetch event across
    all of them, with elapsed-seconds-since-the-earliest-signing precomputed
    so the client can lay both out on one shared timeline without redoing
    date-math in JS.
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)

        # A call the FAS guard B2BUA redialed signs one branch per B-leg, each
        # under its own "<call_id>-fasN" Call-ID; gather the whole call from
        # whichever leg's row was hovered.
        base_cid = _FAS_LEG_RE.sub('', call_id)
        like_base = base_cid.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        cid_params = {'cid': base_cid, 'cid_like': like_base + '-fas%'}
        cid_where = "(v.call_id = :cid OR v.call_id LIKE :cid_like)"

        branch_rows = db.execute(text(
            "SELECT v.token, v.gw, v.dest_tn, v.signed_at, v.call_id, "
            "COALESCE(c.name, '') "
            "FROM dsip_stirshaken_verification v "
            "LEFT JOIN dsip_lcr_carriers c ON c.id = v.carrier_id "
            f"WHERE {cid_where} ORDER BY v.signed_at, v.call_id"
        ), cid_params).all()

        if not branch_rows:
            return jsonify({'branches': [], 'fetches': [], 'attempts': []})

        tokens = [r[0] for r in branch_rows]
        origin = min(r[3] for r in branch_rows)  # t=0 for the whole waterfall

        ph = ', '.join(f':t{i}' for i in range(len(tokens)))
        params = {f't{i}': tokens[i] for i in range(len(tokens))}
        fetch_rows = db.execute(text(
            f"SELECT token, fetch_at, fetch_ip, fetch_ua FROM dsip_stirshaken_fetches "
            f"WHERE token IN ({ph}) ORDER BY fetch_at"
        ), params).all()

        # Final answers per leg (acc INVITE rows) and failures (missed_calls),
        # used to say how each attempt ended.
        acc_where = "(callid = :cid OR callid LIKE :cid_like)"
        outcome_rows = db.execute(text(
            f"SELECT callid, time, sip_code, sip_reason, lcr_carrier FROM acc "
            f"WHERE {acc_where} AND method = 'INVITE' "
            f"UNION ALL "
            f"SELECT callid, time, sip_code, sip_reason, lcr_carrier FROM missed_calls "
            f"WHERE {acc_where} AND method = 'INVITE'"
        ), cid_params).all()

        branches = [{
            'token': r[0], 'gw': r[1], 'dest_tn': r[2],
            'signed_at': r[3].isoformat(),
            'elapsed_sec': (r[3] - origin).total_seconds(),
            'call_id': r[4], 'carrier': r[5],
        } for r in branch_rows]

        fetches = [{
            'token': r[0], 'fetch_at': r[1].isoformat(), 'fetch_ip': r[2], 'fetch_ua': r[3] or '',
            'elapsed_sec': (r[1] - origin).total_seconds(),
        } for r in fetch_rows]

        attempts = _ss_attempts(branch_rows, fetch_rows, outcome_rows)

        return jsonify({'branches': branches, 'fetches': fetches, 'attempts': attempts})
    except Exception as ex:
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/api/ss-best-fetch', methods=['GET'])
def getSSBestFetch():
    """Batch: for each call_id, if one of its STIR/SHAKEN cert-fetch events can
    be identified as the *destination carrier's own* lookup (its IP's ASN/org
    shares a carrier family -- see _CARRIER_FAMILY_KEYWORDS -- with the call's
    LRN/NPANXX carrier), return that fetch's ip/ua/at so the UI can show it
    instead of the earliest-recorded fetch.

    This only ever affects what the Enhanced CDRs STIR/SHAKEN column *displays*
    -- dsip_stirshaken_verification.fetch_ip/fetch_at/fetch_ua (the values the
    ongoing carrier investigation's stats are built from) are never touched.
    A call absent from the response just means no match was found (or its IP
    intel isn't cached yet); the client keeps showing the earliest fetch.

    Query param: call_ids (comma-separated, max 200 per request)
    Response: { data: { "<call_id>": {fetch_ip, fetch_ua, fetch_at, carrier_family}, ... } }
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    raw = (request.args.get('call_ids') or '').strip()
    if not raw:
        return jsonify({'data': {}})
    call_ids = [c.strip() for c in raw.split(',') if c.strip()][:200]
    if not call_ids:
        return jsonify({'data': {}})

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)

        ph = ', '.join(f':c{i}' for i in range(len(call_ids)))
        params = {f'c{i}': call_ids[i] for i in range(len(call_ids))}

        # Every signed branch of each call -- NOT just the "winning" one the
        # main list query picks for its compact single-IP badge. That tie-break
        # (latest first-fetch) is a coin flip when two branches fetch within
        # the same second (common for serial-forked calls), and can pick the
        # branch that happened not to be the one the destination carrier
        # itself looked up on. Since the whole point here is finding the
        # carrier's own lookup wherever it happened, every branch is a
        # candidate.
        branch_rows = db.execute(text(f"""
            SELECT call_id, token
            FROM dsip_stirshaken_verification
            WHERE call_id IN ({ph}) AND fetched = 1
        """), params).all()
        tokens_by_call = {}
        for call_id, token in branch_rows:
            tokens_by_call.setdefault(call_id, []).append(token)
        if not tokens_by_call:
            return jsonify({'data': {}})

        # Destination carrier per call, via the same LRN->NPANXX path the
        # "Recipient Carrier" column already uses (LRN, not the dialed digits,
        # since LRN reflects number portability).
        #
        # LRN source: prefer cdrs.lrn (the same deduped, authoritative value
        # the main grid's "Recipient Carrier" column reads) over MAX(lrn) FROM
        # acc. A call can have multiple acc rows with DIFFERENT lrn values --
        # e.g. a legitimate INVITE/BYE pair plus a stray duplicate/retried BYE
        # carrying a garbage placeholder LRN -- and MAX() is a plain string
        # max, not "most correct" or "most recent": '+18005550100' sorts
        # above '+12065550105' purely because '8' > '2', so a bogus acc row
        # can silently outrank the real one and point the NPANXX lookup at a
        # toll-free-shaped prefix that matches no carrier at all. Confirmed on
        # call <call-id>: acc had exactly this
        # (two rows lrn=+12065550105, one stray BYE 408 row lrn=+18005550100)
        # which silently zeroed out an otherwise-correct Verizon match. acc is
        # still consulted as a fallback for calls with no cdrs row yet (still
        # in progress, or never completed).
        lrn_by_call = {}
        for callid, lrn in db.execute(text(
            f"SELECT callid, MAX(lrn) AS lrn FROM acc WHERE callid IN ({ph}) GROUP BY callid"
        ), params).all():
            if lrn:
                lrn_by_call[callid] = lrn
        for callid, lrn in db.execute(text(
            f"SELECT sip_call_id, lrn FROM cdrs WHERE sip_call_id IN ({ph})"
        ), params).all():
            if lrn:
                lrn_by_call[callid] = lrn  # cdrs wins when both exist

        carrier_by_call = {}
        if lrn_by_call:
            npx_by_call = {callid: _npanxx_from_lrn(lrn) for callid, lrn in lrn_by_call.items()}
            npx_by_call = {callid: npx for callid, npx in npx_by_call.items() if npx}
            npx_set = set(npx_by_call.values())
            if npx_set:
                npxh = ', '.join(f':n{i}' for i in range(len(npx_set)))
                npxparams = {f'n{i}': v for i, v in enumerate(npx_set)}
                company_by_npx = {r[0]: r[1] for r in db.execute(text(
                    f"SELECT npanxx, company FROM dsip_npanxx_carrier WHERE npanxx IN ({npxh})"
                ), npxparams).all()}
                for callid, npx in npx_by_call.items():
                    company = company_by_npx.get(npx)
                    if company:
                        carrier_by_call[callid] = company
        if not carrier_by_call:
            return jsonify({'data': {}})

        tokens = list({t for toks in tokens_by_call.values() for t in toks})
        tph = ', '.join(f':t{i}' for i in range(len(tokens)))
        tparams = {f't{i}': tokens[i] for i in range(len(tokens))}
        fetch_rows = db.execute(text(
            f"SELECT token, fetch_at, fetch_ip, fetch_ua FROM dsip_stirshaken_fetches "
            f"WHERE token IN ({tph}) ORDER BY fetch_at"
        ), tparams).all()
        fetches_by_token = {}
        for r in fetch_rows:
            fetches_by_token.setdefault(r[0], []).append(
                {'fetch_at': r[1], 'fetch_ip': r[2], 'fetch_ua': r[3] or ''})

        ips = {f['fetch_ip'] for fetches in fetches_by_token.values() for f in fetches}
        ip_org = {}
        if ips:
            iph = ', '.join(f':i{i}' for i in range(len(ips)))
            iparams = {f'i{i}': ip for i, ip in enumerate(ips)}
            for ip, org, isp in db.execute(text(
                f"SELECT ip_addr, org, isp FROM dsip_ip_intel WHERE ip_addr IN ({iph})"
            ), iparams).all():
                ip_org[ip] = f"{org or ''} {isp or ''}"
            # A manual ASN Override (see the STIR/SHAKEN ASN Overrides modal)
            # is a human saying "I know who this IP actually is" -- stronger
            # signal than the automatic ASN/org lookup, and the only way to
            # ever match a carrier's verification service that's hosted on
            # generic cloud infra (AWS/GCP/etc IPs carry no carrier-identifying
            # ASN/org/rDNS at all, no matter how good the automatic lookup is).
            # Folded into the same string so _carrier_families() picks up
            # either signal without needing its own matching pass.
            override_rows = db.execute(text(
                "SELECT ip_addr, override FROM dsip_asn_overrides"
            )).all()
            for ip, override in _match_asn_overrides(ips, override_rows).items():
                ip_org[ip] = f"{ip_org.get(ip, '')} {override or ''}"

        results = {}
        for call_id, tokens_for_call in tokens_by_call.items():
            dest_company = carrier_by_call.get(call_id)
            dest_families = _carrier_families(dest_company)
            if not dest_families:
                continue
            candidates = []
            for token in tokens_for_call:
                for f in fetches_by_token.get(token, []):
                    fetch_families = _carrier_families(ip_org.get(f['fetch_ip']))
                    if fetch_families & dest_families:
                        candidates.append(f)
            if not candidates:
                continue
            # Prefer a fetch with a real User-Agent (more likely a genuine
            # carrier IMS client than a bare probe) over a blank one; earliest
            # among equals.
            candidates.sort(key=lambda f: (f['fetch_ua'] == '', f['fetch_at']))
            best = candidates[0]
            results[call_id] = {
                'fetch_ip': best['fetch_ip'],
                'fetch_ua': best['fetch_ua'],
                'fetch_at': best['fetch_at'].isoformat(),
                'carrier_family': sorted(_carrier_families(dest_company) &
                                          _carrier_families(ip_org.get(best['fetch_ip'])))[0],
            }

        return jsonify({'data': results})
    except Exception as ex:
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


def _suggest_label_for_ip(ip_host):
    """Query ip-api.com for a human-readable org/ISP/ASN name for a bare IP.
    Shared by the Media IP Label and STIR/SHAKEN ASN Override 'suggest' endpoints.
    """
    try:
        ipaddress.ip_address(ip_host)
        resp = _http_requests.get(
            'http://ip-api.com/json/' + ip_host,
            params={'fields': 'status,as,org,isp'},
            timeout=5
        )
        data = resp.json()
        if data.get('status') == 'success':
            suggestion = (data.get('org') or data.get('isp') or '').strip()
            if not suggestion and data.get('as'):
                suggestion = re.sub(r'^AS\d+\s*', '', data['as']).strip()
            return suggestion
    except Exception:
        pass
    return ''


def _reverse_dns(ip_host):
    """Best-effort PTR/reverse-DNS lookup for an IP -- often more specific
    than the ASN/org name above (carrier hostnames frequently encode the
    media node or gateway role, e.g. 'sbc3.somecarrier.net'). Bounded with an
    explicit thread timeout since socket.gethostbyaddr() has no timeout param
    of its own and goes through the OS resolver, which can hang well past any
    Python-level socket timeout on a slow/unresponsive nameserver. Shared by
    the Media IP Label and STIR/SHAKEN ASN Override 'suggest' endpoints, same
    as _suggest_label_for_ip().
    """
    try:
        ipaddress.ip_address(ip_host)
    except ValueError:
        return ''
    executor = ThreadPoolExecutor(max_workers=1)
    try:
        future = executor.submit(socket.gethostbyaddr, ip_host)
        hostname, _aliases, _addrs = future.result(timeout=3)
        return hostname
    except Exception:
        return ''
    finally:
        # wait=False: don't let a still-hung lookup thread delay the response
        # past our own timeout above -- it just finishes on its own later.
        executor.shutdown(wait=False)


@enhanced_cdr.route('/enhanced-cdrs/media-labels/suggest', methods=['GET'])
def suggestMediaLabel():
    """Return a label suggestion for an IP address based on ASN/org lookup,
    plus its reverse-DNS hostname if one resolves.
    Query param: ip  (bare IP or CIDR — only the host portion is looked up)
    Response: { suggestion: 'Carrier Name', rdns: 'host.example.net' }
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    ip = (request.args.get('ip') or '').strip()
    ip_host = ip.split('/')[0].strip()
    return jsonify({'suggestion': _suggest_label_for_ip(ip_host), 'rdns': _reverse_dns(ip_host)})


@enhanced_cdr.route('/enhanced-cdrs/media-labels/<path:ip_addr>', methods=['DELETE'])
def deleteMediaLabel(ip_addr):
    """Delete the label for a given media IP address."""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    ip_addr = ip_addr.strip()
    if not ip_addr:
        return jsonify({'error': 'ip_addr is required'}), 400

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        db.execute(
            text("DELETE FROM dsip_media_ip_labels WHERE ip_addr = :ip"),
            {'ip': ip_addr}
        )
        db.commit()
        return jsonify({'status': 'ok'})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


# ---------------------------------------------------------------------------
# STIR/SHAKEN ASN Override API  (session-auth, not Bearer-token API)
# Manual replacements for dsip_ip_intel, for cert-fetch IPs whose auto-detected
# ASN/org/ISP (from ip-api.com) is wrong, blank, or just unhelpful. Mirrors the
# Media IP Label API above.
# ---------------------------------------------------------------------------

@enhanced_cdr.route('/enhanced-cdrs/asn-overrides', methods=['GET'])
def getAsnOverrides():
    """Return all ASN overrides as {ip_addr: override} dict."""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        rows = db.execute(text("SELECT ip_addr, override FROM dsip_asn_overrides ORDER BY ip_addr")).all()
        overrides = {r[0]: r[1] for r in rows}
        return jsonify({'data': overrides})
    except Exception as ex:
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/asn-overrides', methods=['POST'])
def upsertAsnOverride():
    """Create or update an ASN override for an IP address.
    Body: { ip_addr: '1.2.3.4', override: 'AT&T (internal verifier)' }
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    body = request.get_json(force=True, silent=True) or {}
    ip_addr  = (body.get('ip_addr')  or '').strip()
    override = (body.get('override') or '').strip()

    if not ip_addr or not override:
        return jsonify({'error': 'ip_addr and override are required'}), 400

    try:
        ipaddress.ip_network(ip_addr, strict=False)
    except ValueError:
        return jsonify({'error': 'Invalid IP address or CIDR notation (e.g. 1.2.3.4 or 10.0.0.0/24)'}), 400

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        db.execute(
            text("""
                INSERT INTO dsip_asn_overrides (ip_addr, override)
                VALUES (:ip, :ov)
                ON DUPLICATE KEY UPDATE override = VALUES(override)
            """),
            {'ip': ip_addr, 'ov': override}
        )
        db.commit()
        return jsonify({'status': 'ok'})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/asn-overrides/suggest', methods=['GET'])
def suggestAsnOverride():
    """Return an override suggestion for an IP address based on ASN/org lookup,
    plus its reverse-DNS hostname if one resolves.
    Query param: ip  (bare IP or CIDR — only the host portion is looked up)
    Response: { suggestion: 'AT&T Services, Inc.', rdns: 'host.example.net' }
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    ip = (request.args.get('ip') or '').strip()
    ip_host = ip.split('/')[0].strip()
    return jsonify({'suggestion': _suggest_label_for_ip(ip_host), 'rdns': _reverse_dns(ip_host)})


@enhanced_cdr.route('/enhanced-cdrs/asn-overrides/<path:ip_addr>', methods=['DELETE'])
def deleteAsnOverride(ip_addr):
    """Delete the ASN override for a given IP address."""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    ip_addr = ip_addr.strip()
    if not ip_addr:
        return jsonify({'error': 'ip_addr is required'}), 400

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        db.execute(
            text("DELETE FROM dsip_asn_overrides WHERE ip_addr = :ip"),
            {'ip': ip_addr}
        )
        db.commit()
        return jsonify({'status': 'ok'})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Carrier Traffic Statistics
# ---------------------------------------------------------------------------

@enhanced_cdr.route('/carrier-stats')
def displayCarrierStats():
    """Render the carrier aggregate traffic statistics page."""
    if not session.get('logged_in'):
        return redirect(url_for('index'))
    if settings.DEBUG:
        debugEndpoint()
    return render_template('carrier_stats.html')


@enhanced_cdr.route('/decline-log')
def displayDeclineLog():
    """Render the 6xx decline log page."""
    if not session.get('logged_in'):
        return redirect(url_for('index'))
    if settings.DEBUG:
        debugEndpoint()
    return render_template('decline_log.html')


_DECLINE_ORDER_COLS = {
    0: 'created_at',
    1: 'endpoint_group',
    2: 'carrier',
    3: 'lrn_company',
    4: 'src_username',
    5: 'dst_username',
    6: 'lrn',
    7: 'sip_code',
    8: 'sip_reason',
    9: 'reason_header',
    10: 'handled',
}

# Column order for the "Group by Caller" view -- a separate, smaller column
# set (one row per src_username) rather than the flat per-event grid above.
_DECLINE_GROUP_ORDER_COLS = {
    0: 'last_seen',
    1: 'src_username',
    2: 'decline_count',
    3: 'distinct_dst',
    4: 'distinct_carriers',
    5: 'handled_count',
    6: 'first_seen',
}


@enhanced_cdr.route('/decline-log/api/list', methods=['GET'])
def listDeclineLogs():
    """DataTables server-side source for dsip_decline_log."""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    draw       = int(request.args.get('draw', 1))
    page_start = int(request.args.get('start', 0))
    page_len   = int(request.args.get('length', 25))

    search_val = None
    if request.args.get('search[value]', '').strip():
        search_val = request.args['search[value]'].strip()

    group_by = request.args.get('group', '')

    # optional handled filter
    handled_filter = request.args.get('handled', '')

    db = DummySession()
    try:
        db = startSession()

        where_parts = ['1=1']
        params = {}

        if search_val is not None:
            params['sv'] = f'%{search_val}%'
            where_parts.append(
                '(dl.call_id LIKE :sv OR dl.src_username LIKE :sv OR dl.dst_username LIKE :sv'
                ' OR dl.lrn LIKE :sv OR dl.carrier LIKE :sv OR dl.sip_code LIKE :sv'
                ' OR dl.sip_reason LIKE :sv OR dl.reason_header LIKE :sv OR dl.notes LIKE :sv)'
            )

        if handled_filter in ('0', '1'):
            params['hf'] = int(handled_filter)
            where_parts.append('dl.handled = :hf')

        where = ' AND '.join(where_parts)

        if group_by == 'caller':
            order_col = 'last_seen'
            order_dir = 'DESC'
            if 'order[0][column]' in request.args:
                col_idx   = int(request.args['order[0][column]'])
                order_col = _DECLINE_GROUP_ORDER_COLS.get(col_idx, 'last_seen')
                order_dir = 'DESC' if request.args.get('order[0][dir]', 'desc') == 'desc' else 'ASC'

            # recordsTotal/Filtered count distinct callers passing the same WHERE
            # (the WHERE still applies per decline row before the GROUP BY -- e.g.
            # the Handled filter narrows each caller's aggregate to just their
            # unhandled declines, same semantics as the flat view, just rolled up).
            count_row = db.execute(
                text(f'SELECT COUNT(DISTINCT dl.src_username) FROM dsip_decline_log dl WHERE {where}'),
                params
            ).scalar()

            params['pg_len']   = page_len
            params['pg_start'] = page_start
            rows = db.execute(
                text(
                    f'SELECT dl.src_username,'
                    f' COUNT(*) AS decline_count,'
                    f' MIN(dl.created_at) AS first_seen,'
                    f' MAX(dl.created_at) AS last_seen,'
                    f' COUNT(DISTINCT dl.dst_username) AS distinct_dst,'
                    f' COUNT(DISTINCT COALESCE(a.lcr_carrier, dl.carrier)) AS distinct_carriers,'
                    f' SUM(dl.handled) AS handled_count,'
                    f' GROUP_CONCAT(DISTINCT dl.sip_code ORDER BY dl.sip_code SEPARATOR \', \') AS sip_codes,'
                    f' SUBSTRING_INDEX(GROUP_CONCAT(dl.sip_reason ORDER BY dl.created_at DESC SEPARATOR \'\x01\'), \'\x01\', 1) AS latest_reason'
                    f' FROM dsip_decline_log dl'
                    f' LEFT JOIN (SELECT callid, MAX(lcr_carrier) AS lcr_carrier'
                    f'            FROM acc WHERE sip_code LIKE \'6%\' GROUP BY callid) a ON a.callid = dl.call_id'
                    f' WHERE {where}'
                    f' GROUP BY dl.src_username'
                    f' ORDER BY `{order_col}` {order_dir}'
                    f' LIMIT :pg_len OFFSET :pg_start'
                ),
                params
            ).all()

            data = []
            for r in rows:
                data.append({
                    'src_username':     r[0] or '',
                    'decline_count':    r[1],
                    'first_seen':       str(r[2]) if r[2] else '',
                    'last_seen':        str(r[3]) if r[3] else '',
                    'distinct_dst':     r[4],
                    'distinct_carriers':r[5],
                    'handled_count':    int(r[6] or 0),
                    'sip_codes':        r[7] or '',
                    'latest_reason':    r[8] or '',
                })

            return jsonify({
                'draw':            draw,
                'recordsTotal':    count_row,
                'recordsFiltered': count_row,
                'data':            data,
            })

        order_col = 'created_at'
        order_dir = 'DESC'
        if 'order[0][column]' in request.args:
            col_idx   = int(request.args['order[0][column]'])
            order_col = _DECLINE_ORDER_COLS.get(col_idx, 'created_at')
            order_dir = 'DESC' if request.args.get('order[0][dir]', 'desc') == 'desc' else 'ASC'

        count_row = db.execute(
            text(f'SELECT COUNT(*) FROM dsip_decline_log dl WHERE {where}'), params
        ).scalar()

        params['pg_len']   = page_len
        params['pg_start'] = page_start
        rows = db.execute(
            text(
                f'SELECT dl.id, dl.created_at, dl.src_username, dl.dst_username, dl.lrn,'
                f' dl.sip_code, dl.sip_reason, dl.reason_header, dl.handled, dl.notes, dl.call_id,'
                f' COALESCE(a.lcr_carrier, dl.carrier) AS carrier,'
                f' CASE WHEN gl.description LIKE \'name:%\''
                f'      THEN SUBSTRING_INDEX(SUBSTRING_INDEX(gl.description, \'name:\', -1), \',\', 1)'
                f'      ELSE gl.description END AS endpoint_group,'
                f' nc.company AS lrn_company'
                f' FROM dsip_decline_log dl'
                f' LEFT JOIN (SELECT callid, MAX(src_gwgroupid) AS src_gwgroupid, MAX(lcr_carrier) AS lcr_carrier'
                f'            FROM acc WHERE sip_code LIKE \'6%\' GROUP BY callid) a ON a.callid = dl.call_id'
                f' LEFT JOIN dr_gw_lists gl ON gl.id = a.src_gwgroupid'
                f' LEFT JOIN dsip_npanxx_carrier nc ON nc.npanxx = CASE'
                f'      WHEN dl.lrn LIKE \'+1%\' THEN SUBSTRING(dl.lrn, 3, 6)'
                f'      WHEN dl.lrn LIKE \'1%\' AND LENGTH(dl.lrn) = 12 THEN SUBSTRING(dl.lrn, 2, 6)'
                f'      WHEN dl.lrn IS NOT NULL AND LENGTH(dl.lrn) >= 6 THEN LEFT(dl.lrn, 6)'
                f'      ELSE NULL END'
                f' WHERE {where}'
                f' ORDER BY `{order_col}` {order_dir}'
                f' LIMIT :pg_len OFFSET :pg_start'
            ),
            params
        ).all()

        data = []
        for r in rows:
            data.append({
                'id':             r[0],
                'created_at':     str(r[1]),
                'src_username':   r[2] or '',
                'dst_username':   r[3] or '',
                'lrn':            r[4] or '',
                'sip_code':       r[5] or '',
                'sip_reason':     r[6] or '',
                'reason_header':  r[7] or '',
                'handled':        bool(r[8]),
                'notes':          r[9] or '',
                'call_id':        r[10] or '',
                'carrier':           r[11] or '',
                'endpoint_group':   r[12] or '',
                'recipient_carrier': r[13] or '',
            })

        return jsonify({
            'draw':            draw,
            'recordsTotal':    count_row,
            'recordsFiltered': count_row,
            'data':            data,
        })

    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/decline-log/api/<int:entry_id>', methods=['PUT'])
def updateDeclineLog(entry_id):
    """Update handled flag and/or notes for a decline log entry."""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    body   = request.get_json(force=True, silent=True) or {}
    params = {'id': entry_id}
    sets   = []

    if 'handled' in body:
        params['handled'] = 1 if body['handled'] else 0
        sets.append('handled = :handled')
    if 'notes' in body:
        params['notes'] = str(body['notes'])[:2000]
        sets.append('notes = :notes')

    if not sets:
        return jsonify({'error': 'Nothing to update'}), 400

    db = DummySession()
    try:
        db = startSession()
        db.execute(
            text(f'UPDATE dsip_decline_log SET {", ".join(sets)} WHERE id = :id'),
            params
        )
        db.commit()
        return jsonify({'status': 'ok'})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/decline-log/api/export.csv', methods=['GET'])
def exportDeclineLogCsv():
    """Stream all decline log rows matching the current filters as a CSV download."""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    search_val     = (request.args.get('search', '') or '').strip() or None
    handled_filter = request.args.get('handled', '')

    where_parts = ['1=1']
    params = {}

    if search_val is not None:
        params['sv'] = f'%{search_val}%'
        where_parts.append(
            '(dl.call_id LIKE :sv OR dl.src_username LIKE :sv OR dl.dst_username LIKE :sv'
            ' OR dl.lrn LIKE :sv OR dl.carrier LIKE :sv OR dl.sip_code LIKE :sv'
            ' OR dl.sip_reason LIKE :sv OR dl.reason_header LIKE :sv OR dl.notes LIKE :sv)'
        )

    if handled_filter in ('0', '1'):
        params['hf'] = int(handled_filter)
        where_parts.append('dl.handled = :hf')

    where = ' AND '.join(where_parts)

    db = DummySession()
    try:
        db = startSession()
        rows = db.execute(
            text(
                f'SELECT dl.created_at, dl.src_username, dl.dst_username, dl.lrn,'
                f' dl.sip_code, dl.sip_reason, dl.reason_header, dl.handled, dl.notes, dl.call_id,'
                f' COALESCE(a.lcr_carrier, dl.carrier) AS carrier,'
                f' CASE WHEN gl.description LIKE \'name:%\''
                f'      THEN SUBSTRING_INDEX(SUBSTRING_INDEX(gl.description, \'name:\', -1), \',\', 1)'
                f'      ELSE gl.description END AS endpoint_group,'
                f' nc.company AS lrn_company'
                f' FROM dsip_decline_log dl'
                f' LEFT JOIN (SELECT callid, MAX(src_gwgroupid) AS src_gwgroupid, MAX(lcr_carrier) AS lcr_carrier'
                f'            FROM acc WHERE sip_code LIKE \'6%\' GROUP BY callid) a ON a.callid = dl.call_id'
                f' LEFT JOIN dr_gw_lists gl ON gl.id = a.src_gwgroupid'
                f' LEFT JOIN dsip_npanxx_carrier nc ON nc.npanxx = CASE'
                f'      WHEN dl.lrn LIKE \'+1%\' THEN SUBSTRING(dl.lrn, 3, 6)'
                f'      WHEN dl.lrn LIKE \'1%\' AND LENGTH(dl.lrn) = 12 THEN SUBSTRING(dl.lrn, 2, 6)'
                f'      WHEN dl.lrn IS NOT NULL AND LENGTH(dl.lrn) >= 6 THEN LEFT(dl.lrn, 6)'
                f'      ELSE NULL END'
                f' WHERE {where}'
                f' ORDER BY dl.created_at DESC'
            ),
            params
        ).all()

        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(['Date/Time', 'Endpoint', 'Carrier', 'Recipient Carrier',
                    'Caller', 'Called', 'LRN', 'Code', 'Reason', 'Reason Header',
                    'Handled', 'Notes', 'Call-ID'])
        for r in rows:
            w.writerow([
                str(r[0]),   # created_at
                r[11] or '', # endpoint_group
                r[10] or '', # carrier
                r[12] or '', # lrn_company
                r[1] or '',  # src_username
                r[2] or '',  # dst_username
                r[3] or '',  # lrn
                r[4] or '',  # sip_code
                r[5] or '',  # sip_reason
                r[6] or '',  # reason_header
                'Yes' if r[7] else 'No',  # handled
                r[8] or '',  # notes
                r[9] or '',  # call_id
            ])

        filename = f'decline_log_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.csv'
        return Response(
            buf.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': f'attachment; filename="{filename}"'}
        )

    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


def _spaces_client():
    """Shared boto3 S3-compatible client for DigitalOcean Spaces. Returns None
    if the two Spaces credential settings haven't been filled in yet -- callers
    treat that as 'recording storage not configured', not an error."""
    if not settings.DO_SPACES_ACCESS_KEY or not settings.DO_SPACES_SECRET_KEY:
        return None
    import boto3
    import botocore.config
    return boto3.client(
        's3',
        endpoint_url=settings.DO_SPACES_ENDPOINT,
        region_name=settings.DO_SPACES_REGION,
        aws_access_key_id=settings.DO_SPACES_ACCESS_KEY,
        aws_secret_access_key=settings.DO_SPACES_SECRET_KEY,
        config=botocore.config.Config(signature_version='s3v4'),
    )


def _presigned_recording_url(s3, record_key, expires_in):
    return s3.generate_presigned_url(
        'get_object',
        Params={'Bucket': settings.DO_SPACES_BUCKET, 'Key': record_key},
        ExpiresIn=expires_in,
    )


@enhanced_cdr.route('/enhanced-cdrs/api/recording/<path:call_id>', methods=['GET'])
def getCallRecording(call_id):
    """Redirect to a short-lived presigned URL for a call's FusionPBX recording
    in DigitalOcean Spaces, if dsip_call_recordings has a resolved match
    (fusionpbx_recording_match.py). The Spaces secret key never reaches the
    browser and no long-lived link is ever stored -- a fresh presigned URL is
    generated on every click. This is the interactive click-through used from
    Enhanced CDRs and the FAS report's own on-screen table -- for a link that
    has to keep working after it leaves this session (the FAS trouble-report
    email, sent to a carrier with no dsiprouter login), see
    /enhanced-cdrs/api/recordings/batch instead.

    404 covers two very different situations the caller can't distinguish
    (and doesn't need to): no FusionPBX CDR ever matched this call, or one did
    but recording wasn't enabled for that user/extension. Either way there's
    nothing to play.
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    db = DummySession()
    try:
        db = startSession()
        row = db.execute(
            text("SELECT record_key FROM dsip_call_recordings WHERE call_id = :cid"),
            {'cid': call_id}
        ).fetchone()
        if not row:
            return jsonify({'error': 'No recording found for this call'}), 404

        s3 = _spaces_client()
        if s3 is None:
            return jsonify({'error': 'Recording storage not configured'}), 503
        url = _presigned_recording_url(s3, row[0], expires_in=600)
        return redirect(url)
    except Exception as ex:
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/api/recordings/batch', methods=['POST'])
def getCallRecordingsBatch():
    """Resolve presigned recording URLs for a batch of call_ids at once, for
    the FAS trouble-report email composer (fas_email.js). Unlike the single-call
    redirect above, these URLs are embedded directly in email HTML sent to a
    carrier -- the recipient has no dsiprouter session, so the link itself
    must carry everything needed to play the file. That means a much longer
    expiry (7 days: long enough for a carrier to actually review a trouble
    ticket) and, deliberately, no redirect indirection through this box at all
    once the email is sent -- the presigned URL IS the whole credential, same
    as sharing any other S3 presigned link.

    Body: { call_ids: [...] }  (capped at 500, matching fas_email.js's own
    MAX_CALLS so a legitimate request is never truncated)
    Response: { data: { call_id: url, ... } }  -- call_ids with no recording
    are simply absent, not an error.
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    body = request.get_json(force=True, silent=True) or {}
    call_ids = [str(c) for c in (body.get('call_ids') or [])][:500]
    if not call_ids:
        return jsonify({'data': {}})

    db = DummySession()
    try:
        db = startSession()
        ph = ', '.join(f':c{i}' for i in range(len(call_ids)))
        params = {f'c{i}': call_ids[i] for i in range(len(call_ids))}
        rows = db.execute(text(
            f"SELECT call_id, record_key FROM dsip_call_recordings WHERE call_id IN ({ph})"
        ), params).all()
        if not rows:
            return jsonify({'data': {}})

        s3 = _spaces_client()
        if s3 is None:
            return jsonify({'error': 'Recording storage not configured'}), 503

        data = {
            call_id: _presigned_recording_url(s3, record_key, expires_in=7 * 86400)
            for call_id, record_key in rows
        }
        return jsonify({'data': data})
    except Exception as ex:
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/fas-report')
def displayFasReport():
    """Render the False Answer Supervision analysis page."""
    if not session.get('logged_in'):
        return redirect(url_for('index'))
    if settings.DEBUG:
        debugEndpoint()
    return render_template('fas_report.html')


# ---------------------------------------------------------------------------
# FAS trouble-report email composer (Carrier Records page, static/js/fas_email.js)
# ---------------------------------------------------------------------------

# Default text for each part of the email. A saved row in
# dsip_fas_email_templates overrides the matching key; deleting the row
# reverts to the default here. Placeholders are filled client-side -- see
# FAS_PLACEHOLDERS in fas_email.js for the full list. {also} expands to
# "also " for every section after the first, so section text reads naturally
# in whatever order the sections end up in.
_FAS_EMAIL_DEFAULTS = {
    'subject': 'Trouble calling {top_destination}{and_other_destinations} via {carrier} - FAS',
    'intro': (
        'Hi {carrier},\n\n'
        'We are seeing FAS on certain routes you are in the path for and are investigating this fraud.'
    ),
    'section_media_ip_mismatch': (
        'Specifically, we are {also}seeing false rings then being connected to silence, with a media IP '
        'mismatch where the media IP we get in the SIP SDP does not accept our call media, but rather '
        '{actual_source} connects to us to deliver the FAS.'
    ),
    # Media IP mismatch vendors after the first: one lead-in line, then just a
    # short header per vendor instead of re-explaining the mismatch each time.
    'section_media_ip_mismatch_more_intro': 'Same mismatch, with the media coming from other networks:',
    'section_media_ip_mismatch_more': '{actual_org} ({actual_where}):',
    'section_known_fas': (
        'Known FAS media from {vendors}, reviewed by hand: fake voicemail boxes, or ringing then silence:'
    ),
    'section_one_way_audio': (
        'One-way audio: answered and billed, but no audio ever comes back from the media IP in the SDP:'
    ),
    'section_manual': 'Reviewed by hand: fake voicemail boxes, or ringing then silence:',
    'section_other': 'Other calls:',
    'pitch': (
        'This is suppressing the outbound call revenue {carrier} should make, I imagine there is more '
        'missed revenue from your other clients as well.'
        ''
    ),
    'signature': '-- \nThanks,\n<sender name>\n<sender phone>',
    # Media IP labels (dsip_media_ip_labels.label, one per line) whose calls go
    # in the "known FAS" section instead of a per-vendor media IP mismatch one.
    'known_fas_labels': 'Vendor A?\nVendor B',
}


@enhanced_cdr.route('/enhanced-cdrs/fas-email/templates', methods=['GET'])
def getFasEmailTemplates():
    """Return { data: {key: text}, defaults: {key: text}, customized: [keys] }."""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        saved = {r[0]: r[1] for r in db.execute(text(
            "SELECT template_key, content FROM dsip_fas_email_templates"
        )).all() if r[0] in _FAS_EMAIL_DEFAULTS}
        data = dict(_FAS_EMAIL_DEFAULTS)
        data.update(saved)
        return jsonify({'data': data, 'defaults': _FAS_EMAIL_DEFAULTS, 'customized': sorted(saved)})
    except Exception as ex:
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/fas-email/templates', methods=['PUT'])
def saveFasEmailTemplates():
    """Save template overrides. Body: { key: text, ... }.
    A value identical to the default deletes the override instead of storing a copy,
    so later changes to _FAS_EMAIL_DEFAULTS still reach untouched templates.
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    body = request.get_json(force=True, silent=True) or {}
    unknown = [k for k in body if k not in _FAS_EMAIL_DEFAULTS]
    if unknown:
        return jsonify({'error': 'Unknown template key(s): ' + ', '.join(unknown)}), 400

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        for key, content in body.items():
            content = str(content or '').replace('\r\n', '\n')
            if content == _FAS_EMAIL_DEFAULTS[key]:
                db.execute(text("DELETE FROM dsip_fas_email_templates WHERE template_key = :k"), {'k': key})
            else:
                db.execute(text("""
                    INSERT INTO dsip_fas_email_templates (template_key, content) VALUES (:k, :c)
                    ON DUPLICATE KEY UPDATE content = VALUES(content)
                """), {'k': key, 'c': content})
        db.commit()
        return jsonify({'status': 'ok'})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/fas-email/contacts', methods=['GET'])
def getFasEmailContacts():
    """Return { data: [{name, email}, ...] } ordered by most recently used/edited."""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        rows = db.execute(text(
            "SELECT name, email FROM dsip_fas_email_contacts ORDER BY updated_at DESC, name"
        )).all()
        return jsonify({'data': [{'name': r[0], 'email': r[1]} for r in rows]})
    except Exception as ex:
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/fas-email/contacts', methods=['POST'])
def upsertFasEmailContact():
    """Create or update a contact. Body: { name: 'Example Carrier', email: 'Example Carrier <noc@...>' }"""
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    body = request.get_json(force=True, silent=True) or {}
    name  = (body.get('name')  or '').strip()
    email = (body.get('email') or '').strip()
    if not name:
        return jsonify({'error': 'name is required'}), 400
    if len(name) > 128 or len(email) > 512:
        return jsonify({'error': 'name or email too long'}), 400

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        # updated_at is bumped explicitly so an unchanged re-save still moves
        # this contact to the top of the most-recently-used list.
        db.execute(text("""
            INSERT INTO dsip_fas_email_contacts (name, email) VALUES (:n, :e)
            ON DUPLICATE KEY UPDATE email = VALUES(email), updated_at = CURRENT_TIMESTAMP
        """), {'n': name, 'e': email})
        db.commit()
        return jsonify({'status': 'ok'})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/fas-email/contacts/<path:name>', methods=['DELETE'])
def deleteFasEmailContact(name):
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)
        db.execute(text("DELETE FROM dsip_fas_email_contacts WHERE name = :n"), {'n': name})
        db.commit()
        return jsonify({'status': 'ok'})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/enhanced-cdrs/api/fas-analysis', methods=['GET'])
def getFasAnalysis():
    """
    Identify ANI/DNIS pairs with multiple SIP-200 calls within a time window —
    the primary indicator of false answer supervision.  Results are grouped by
    media IP label so each terminating vendor's contribution is visible.
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    days           = min(max(int(request.args.get('days', 30)), 1), 90)
    min_retries    = min(max(int(request.args.get('min_retries', 2)), 2), 20)
    max_span_hours = min(max(int(request.args.get('max_span_hours', 24)), 1), 168)
    result_limit   = min(int(request.args.get('limit', 1000)), 5000)
    gwgroupid      = request.args.get('gwgroupid', '').strip()

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)

        lbl_rows  = db.execute(text("SELECT ip_addr, label FROM dsip_media_ip_labels")).fetchall()
        label_map = {r[0]: r[1] for r in lbl_rows}

        gwg_acc = 'AND (a.src_gwgroupid = :gwg OR a.dst_gwgroupid = :gwg)' if gwgroupid else ''
        gwg_cdr = 'AND (c.src_gwgroupid = :gwg OR c.dst_gwgroupid = :gwg)' if gwgroupid else ''

        params = {
            'days':        days,
            'min_retries': min_retries,
            'max_span_sec': max_span_hours * 3600,
            'result_limit': result_limit,
        }
        if gwgroupid:
            params['gwg'] = gwgroupid

        sql = text(f"""
            SELECT
                src, dst,
                COUNT(*)                                                              AS attempt_count,
                MIN(call_time)                                                        AS first_attempt,
                MAX(call_time)                                                        AS last_attempt,
                TIMESTAMPDIFF(SECOND, MIN(call_time), MAX(call_time))                AS span_sec,
                ROUND(AVG(call_duration), 1)                                         AS avg_duration,
                MIN(call_duration)                                                    AS min_duration,
                GROUP_CONCAT(media_ip     ORDER BY call_time SEPARATOR '\x02')       AS media_ips_seq,
                GROUP_CONCAT(lcr_carrier  ORDER BY call_time SEPARATOR '\x02')       AS carriers_seq,
                GROUP_CONCAT(CAST(call_time     AS CHAR) ORDER BY call_time SEPARATOR '\x02') AS times_seq,
                GROUP_CONCAT(CAST(call_duration AS CHAR) ORDER BY call_time SEPARATOR '\x02') AS durations_seq,
                GROUP_CONCAT(call_id      ORDER BY call_time SEPARATOR '\x02')       AS call_ids_seq
            FROM (
                SELECT call_id, src, dst, call_time, call_duration, media_ip, lcr_carrier
                FROM (
                    SELECT *,
                        ROW_NUMBER() OVER (PARTITION BY call_id ORDER BY call_duration DESC) AS _rn
                    FROM (
                        SELECT
                            a.callid                                                         AS call_id,
                            a.src_user                                                       AS src,
                            a.dst_user                                                       AS dst,
                            a.time                                                           AS call_time,
                            0                                                                AS call_duration,
                            COALESCE(SUBSTRING_INDEX(ccm.media_ip, ',', 1), '')             AS media_ip,
                            COALESCE(a.lcr_carrier, '')                                      AS lcr_carrier
                        FROM acc a
                        LEFT JOIN carrier_call_media ccm ON a.callid = ccm.call_uuid
                        WHERE a.sip_code = '200'
                          AND a.time >= DATE_SUB(NOW(), INTERVAL :days DAY)
                          {gwg_acc}
                        UNION ALL
                        SELECT
                            c.sip_call_id                                                    AS call_id,
                            c.src_username                                                   AS src,
                            c.dst_username                                                   AS dst,
                            c.call_start_time                                                AS call_time,
                            COALESCE(c.duration, 0)                                          AS call_duration,
                            COALESCE(SUBSTRING_INDEX(ccm.media_ip, ',', 1), '')             AS media_ip,
                            COALESCE(c.lcr_carrier, '')                                      AS lcr_carrier
                        FROM cdrs c
                        LEFT JOIN carrier_call_media ccm ON c.sip_call_id = ccm.call_uuid
                        WHERE c.sip_code = '200'
                          AND c.call_start_time >= DATE_SUB(NOW(), INTERVAL :days DAY)
                          {gwg_cdr}
                    ) t_union
                ) t_ranked
                WHERE _rn = 1
            ) t_deduped
            GROUP BY src, dst
            HAVING COUNT(*) >= :min_retries
              AND TIMESTAMPDIFF(SECOND, MIN(call_time), MAX(call_time)) <= :max_span_sec
            ORDER BY attempt_count DESC, span_sec ASC
            LIMIT :result_limit
        """)

        rows = db.execute(sql, params).fetchall()

        def _label_for_ip(ip):
            if not ip:
                return None
            ip = ip.strip()
            if ip in label_map:
                return label_map[ip]
            try:
                ip_obj = ipaddress.ip_address(ip)
            except ValueError:
                return None
            best, best_pfx = None, -1
            for cidr, lbl in label_map.items():
                if '/' not in cidr:
                    continue
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                    if ip_obj in net and net.prefixlen > best_pfx:
                        best, best_pfx = lbl, net.prefixlen
                except ValueError:
                    continue
            return best

        def _min_interval_sec(times_str):
            if not times_str:
                return None
            try:
                parts = [t.strip() for t in times_str.split('\x02') if t.strip()]
                times = sorted(datetime.strptime(t, '%Y-%m-%d %H:%M:%S') for t in parts)
                if len(times) < 2:
                    return None
                gaps = [(times[i+1] - times[i]).total_seconds() for i in range(len(times)-1)]
                return int(min(gaps))
            except Exception:
                return None

        by_label = {}

        for row in rows:
            src            = row[0] or ''
            dst            = row[1] or ''
            attempt_count  = int(row[2])
            first_attempt  = str(row[3])
            last_attempt   = str(row[4])
            span_sec       = int(row[5]) if row[5] is not None else 0
            avg_duration   = float(row[6]) if row[6] is not None else 0.0
            min_duration   = int(row[7])   if row[7] is not None else 0
            media_ips_seq  = row[8] or ''
            carriers_seq   = row[9] or ''
            times_seq      = row[10] or ''
            durations_seq  = row[11] or ''
            call_ids_seq   = row[12] or ''
            call_ids = [c.strip() for c in call_ids_seq.split('\x02') if c.strip()]

            # Resolve media IPs → labels
            raw_ips  = [ip.strip() for ip in media_ips_seq.split('\x02') if ip.strip()]
            seen_ips = {}
            ordered_ips = []
            for ip in raw_ips:
                if ip not in seen_ips:
                    seen_ips[ip] = True
                    ordered_ips.append(ip)

            label_votes = {}
            for ip in raw_ips:
                lbl = _label_for_ip(ip) or '(unlabeled)'
                label_votes[lbl] = label_votes.get(lbl, 0) + 1
            primary_label = max(label_votes, key=label_votes.get) if label_votes else '(unlabeled)'

            # Distinct carriers
            carriers = list(dict.fromkeys(
                c.strip() for c in carriers_seq.split('\x02') if c.strip()
            ))

            min_interval = _min_interval_sec(times_seq)

            durations = []
            for d in durations_seq.split('\x02'):
                d = d.strip()
                if d.isdigit():
                    durations.append(int(d))

            # Severity: high retry count + short answered duration + rapid re-dial = high score
            severity = attempt_count * 10
            if avg_duration < 10:
                severity += 40
            elif avg_duration < 30:
                severity += 20
            elif avg_duration < 60:
                severity += 5
            if min_interval is not None:
                if min_interval < 60:
                    severity += 30
                elif min_interval < 300:
                    severity += 15

            entry = {
                'src':             src,
                'dst':             dst,
                'attempt_count':   attempt_count,
                'first_attempt':   first_attempt,
                'last_attempt':    last_attempt,
                'span_sec':        span_sec,
                'avg_duration':    avg_duration,
                'min_duration':    min_duration,
                'media_ips':       ordered_ips,
                'carriers':        carriers,
                'min_interval_sec': min_interval,
                'durations':       durations,
                'severity':        severity,
                'call_ids':        call_ids,
            }

            if primary_label not in by_label:
                by_label[primary_label] = {
                    'label':           primary_label,
                    'total_pairs':     0,
                    'total_attempts':  0,
                    'pairs':           [],
                }
            by_label[primary_label]['total_pairs']    += 1
            by_label[primary_label]['total_attempts'] += attempt_count
            by_label[primary_label]['pairs'].append(entry)

        for lbl_data in by_label.values():
            lbl_data['pairs'].sort(key=lambda x: x['severity'], reverse=True)

        sorted_labels = sorted(by_label.values(), key=lambda x: x['total_attempts'], reverse=True)

        # Batch-resolve which of these call_ids have a matched FusionPBX
        # recording (fusionpbx_recording_match.py), same pattern as Enhanced
        # CDRs' has_recording field -- one query for the whole report rather
        # than one per pair. recorded_call_ids is the subset of each pair's
        # own call_ids that has a link; the frontend doesn't need to guess
        # which one to point at.
        all_call_ids = [cid for lbl in sorted_labels for p in lbl['pairs'] for cid in p['call_ids']]
        recorded_set = set()
        if all_call_ids:
            ph = ', '.join(f':r{i}' for i in range(len(all_call_ids)))
            params_r = {f'r{i}': v for i, v in enumerate(all_call_ids)}
            recorded_set = {r[0] for r in db.execute(
                text(f"SELECT call_id FROM dsip_call_recordings WHERE call_id IN ({ph})"), params_r
            ).all()}
        for lbl in sorted_labels:
            for p in lbl['pairs']:
                p['recorded_call_ids'] = [cid for cid in p['call_ids'] if cid in recorded_set]

        return jsonify({
            'status':                 '200',
            'days':                   days,
            'min_retries':            min_retries,
            'max_span_hours':         max_span_hours,
            'total_flagged_pairs':    sum(l['total_pairs']    for l in sorted_labels),
            'total_flagged_attempts': sum(l['total_attempts'] for l in sorted_labels),
            'by_label':               sorted_labels,
        })

    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


@enhanced_cdr.route('/carrier-stats/api/stats', methods=['GET'])
def getCarrierStats():
    """
    Return three aggregation views over the cdrs table:

    by_npanxx  — (LRN NPANXX, carrier, media_ip)  → call counts, ASR, ACD
    by_carrier — (carrier)                          → aggregate totals
    by_lata    — (lata, carrier)                   → totals per LATA group

    Query parameters (all optional):
        carrier    filter to a single carrier name  (lcr_carrier)
        media_ip   filter to a media server IP
        lata       filter to a specific LATA
        date_from  ISO date  YYYY-MM-DD  (inclusive lower bound on call_start_time)
        date_to    ISO date  YYYY-MM-DD  (inclusive upper bound)
    """
    if not session.get('logged_in'):
        return jsonify({'error': 'Unauthorized'}), 401

    # --- parameter parsing ---
    carrier   = (request.args.get('carrier')   or '').strip()
    media_ip  = (request.args.get('media_ip')  or '').strip()
    lata      = (request.args.get('lata')      or '').strip()
    date_from = (request.args.get('date_from') or '').strip()
    date_to   = (request.args.get('date_to')   or '').strip()

    params = {}
    where_clauses = ['1=1']

    if carrier:
        where_clauses.append('c.lcr_carrier = :carrier')
        params['carrier'] = carrier
    if media_ip:
        # carrier_call_media holds the real media IPs (cdrs.media_ip is always empty).
        # Use an EXISTS subquery so the filter applies correctly to npanxx/carrier/lata queries.
        # Matches on actual_rtp_ip (RTPEngine-observed real media source) to stay
        # consistent with the "By Media Server" tab, which groups by actual_rtp_ip only.
        where_clauses.append(
            'EXISTS (SELECT 1 FROM carrier_call_media _ccm'
            ' WHERE _ccm.call_uuid = c.sip_call_id'
            ' AND _ccm.actual_rtp_ip = :media_ip)'
        )
        params['media_ip'] = media_ip
    if lata:
        where_clauses.append('c.lata = :lata')
        params['lata'] = lata
    if date_from:
        try:
            dt_from = datetime.strptime(date_from, '%Y-%m-%d')
            where_clauses.append('c.call_start_time >= :date_from')
            params['date_from'] = dt_from
        except ValueError:
            pass
    if date_to:
        try:
            # inclusive upper bound: add one day
            dt_to = datetime.strptime(date_to, '%Y-%m-%d') + timedelta(days=1)
            where_clauses.append('c.call_start_time < :date_to')
            params['date_to'] = dt_to
        except ValueError:
            pass

    where = ' AND '.join(where_clauses)

    db = DummySession()
    try:
        db = startSession()
        _ensure_table(db)

        # avg_pdd expression: average PDD in seconds for calls where PDD was captured (pdd > 0).
        # pdd=0 means either the call failed before ringing or was made before PDD tracking.
        _avg_pdd = "AVG(NULLIF(c.pdd, 0))"

        # ── 1. By LRN NPANXX × carrier (media server split off to its own tab) ──
        # NPANXX = first 6 digits of the LRN (strip leading +1 country code if present).
        # E.164 LRN "+12065550199" → NPA "425" + NXX "499" → NPANXX "425499".
        # 11-char "12065550199" → same result.  Blank LRN → NULL npanxx.
        npanxx_sql = text(f"""
            SELECT
                CASE
                    WHEN c.lrn LIKE '+1%'  THEN SUBSTRING(c.lrn, 3, 6)
                    WHEN c.lrn LIKE '1%'   THEN SUBSTRING(c.lrn, 2, 6)
                    WHEN LENGTH(c.lrn) >= 6 THEN LEFT(c.lrn, 6)
                    ELSE NULL
                END                                              AS npanxx,
                NULLIF(c.lcr_carrier, '')                        AS carrier,
                COUNT(*)                                         AS total_calls,
                SUM(CASE WHEN c.duration > 0 THEN 1 ELSE 0 END) AS answered,
                COALESCE(SUM(c.duration), 0)                     AS total_duration,
                {_avg_pdd}                                       AS avg_pdd
            FROM cdrs c
            WHERE {where}
            GROUP BY npanxx, carrier
            ORDER BY npanxx, carrier
        """)
        npanxx_rows = db.execute(npanxx_sql, params).fetchall()

        # ── 2. Aggregate per carrier ────────────────────────────────────────
        carrier_sql = text(f"""
            SELECT
                COALESCE(NULLIF(c.lcr_carrier, ''), '(untracked)')  AS carrier,
                COUNT(*)                                              AS total_calls,
                SUM(CASE WHEN c.duration > 0 THEN 1 ELSE 0 END)     AS answered,
                COALESCE(SUM(c.duration), 0)                         AS total_duration,
                {_avg_pdd}                                           AS avg_pdd
            FROM cdrs c
            WHERE {where}
            GROUP BY carrier
            ORDER BY total_calls DESC
        """)
        carrier_rows = db.execute(carrier_sql, params).fetchall()

        # ── 3. By media server ─────────────────────────────────────────────
        # Group strictly by actual_rtp_ip (the RTPEngine-observed real media
        # source), never the SDP-advertised media_ip. media_ip is populated by
        # scanning every SDP body seen across the whole dialog and can include an
        # IP from an earlier carrier that was tried and failed over away from
        # before the call connected, or an IP the carrier advertised but never
        # actually sent RTP from -- neither is "the media server that carried
        # this call". Calls with no observed RTP (actual_rtp_ip never captured)
        # are excluded from this tab entirely rather than guessed at.
        #
        # One row per (media_ip, carrier), not one row per media_ip with carriers
        # GROUP_CONCAT'd together -- a media IP legitimately shared by more than one
        # carrier used to blend all their calls into a single Attempts/ASR/ACD figure,
        # hiding which carrier's traffic through that IP was actually good or bad.
        media_sql = text(f"""
            SELECT
                ccm.actual_rtp_ip                                       AS media_ip,
                COALESCE(NULLIF(c.lcr_carrier,''), '(untracked)')      AS carrier,
                COUNT(*)                                                AS total_calls,
                SUM(CASE WHEN c.duration > 0 THEN 1 ELSE 0 END)       AS answered,
                COALESCE(SUM(c.duration), 0)                           AS total_duration,
                {_avg_pdd}                                             AS avg_pdd
            FROM cdrs c
            JOIN carrier_call_media ccm ON c.sip_call_id = ccm.call_uuid
            WHERE {where} AND ccm.actual_rtp_ip IS NOT NULL AND ccm.actual_rtp_ip != ''
            GROUP BY ccm.actual_rtp_ip, carrier
            ORDER BY total_calls DESC
        """)
        media_rows = db.execute(media_sql, params).fetchall()

        # ── 4. Per LATA group per carrier ───────────────────────────────────
        lata_sql = text(f"""
            SELECT
                NULLIF(c.lata, '')                                    AS lata,
                COALESCE(NULLIF(c.lcr_carrier, ''), '(untracked)')   AS carrier,
                COUNT(*)                                               AS total_calls,
                SUM(CASE WHEN c.duration > 0 THEN 1 ELSE 0 END)      AS answered,
                COALESCE(SUM(c.duration), 0)                          AS total_duration,
                {_avg_pdd}                                            AS avg_pdd
            FROM cdrs c
            WHERE {where}
            GROUP BY lata, carrier
            ORDER BY lata, carrier
        """)
        lata_rows = db.execute(lata_sql, params).fetchall()

        # ── Cost computation via Python rate-lookup (avoids slow correlated subquery) ──
        # Pre-fetch NPANXX rates: carrier → {dest_code: rate}, O(8) prefix-length dict lookups.
        # Pre-fetch OCN override rates: carrier → {ocn: rate}, checked before NPANXX prefix match.
        ratedeck_rows = db.execute(text(
            "SELECT lc.name, rd.dest_code, rd.inter_rate "
            "FROM dsip_lcr_ratedeck rd "
            "JOIN dsip_lcr_carriers lc ON rd.carrier_id = lc.id "
            "WHERE rd.enabled = 1"
        )).all()
        rate_lookup = {}  # carrier → {dest_code: rate}
        for rr in ratedeck_rows:
            rate_lookup.setdefault(rr[0], {})[rr[1]] = float(rr[2])

        ocn_rows = db.execute(text(
            "SELECT lc.name, o.ocn, o.rate "
            "FROM dsip_lcr_ocn_rates o "
            "JOIN dsip_lcr_carriers lc ON o.carrier_id = lc.id "
            "WHERE o.enabled = 1 AND o.match_type = 'ocn'"
        )).all()
        ocn_rate_lookup = {}  # carrier → {ocn: rate}
        for rr in ocn_rows:
            ocn_rate_lookup.setdefault(rr[0], {})[rr[1]] = float(rr[2])

        def _get_rate(carrier, lrn_digits, ocn=None):
            if not carrier or not lrn_digits:
                return 0.0
            if ocn:
                ocn_rate = ocn_rate_lookup.get(carrier, {}).get(ocn)
                if ocn_rate is not None:
                    return ocn_rate
            carrier_rates = rate_lookup.get(carrier, {})
            for length in range(min(len(lrn_digits), 8), 0, -1):
                rate = carrier_rates.get(lrn_digits[:length])
                if rate is not None:
                    return rate
            return 0.0

        # Single helper query dedups by sip_call_id first (MAX duration + MIN call_start_time,
        # to discard phantom re-INVITE CDR rows) grouped by (npanxx, carrier, ocn, lata) so
        # OCN override rates apply correctly per call group. Results feed npanxx_cost,
        # carrier_cost, and lata_cost dicts.
        #
        # Billing-increment rounding (was: CEIL(duration/6)*6, hardcoded to match IDT's then-
        # universal 6s-minimum/6s-increment terms) now happens in Python via _billed_seconds(),
        # per-call, using call_date -- IDT (among others) moved to a 12s-minimum/6s-increment
        # scheme effective 2026-11-01, so the old single hardcoded constant went stale for the
        # very carrier it was named after. This can no longer be a single SUM(CEIL(...)) in SQL
        # since the increment now depends on carrier + call date, not a fixed constant -- so
        # this query returns one row per call (still deduped) instead of pre-aggregating minutes,
        # and the aggregation into npanxx_cost/carrier_cost/lata_cost happens in the loop below.
        # The old query used CEIL(duration/60) before that — per-minute ceiling — which inflated
        # costs by up to 10x on short calls and double-counted phantom rows.
        cost_helper_sql = text(f"""
            SELECT
                c.sip_call_id,
                MAX(c.duration)                                              AS max_duration,
                MIN(c.call_start_time)                                       AS call_date,
                CASE
                    WHEN c.lrn LIKE '+1%'  THEN SUBSTRING(c.lrn, 3, 6)
                    WHEN c.lrn LIKE '1%'   THEN SUBSTRING(c.lrn, 2, 6)
                    WHEN LENGTH(c.lrn) >= 6 THEN LEFT(c.lrn, 6)
                    ELSE NULL
                END                                                          AS npanxx,
                COALESCE(NULLIF(c.lcr_carrier, ''), '(untracked)')          AS carrier,
                NULLIF(c.lcr_ocn, '')                                        AS ocn,
                NULLIF(c.lata, '')                                           AS lata
            FROM cdrs c
            WHERE {where}
            GROUP BY c.sip_call_id, npanxx, carrier, ocn, lata
            HAVING max_duration > 0
        """)
        cost_helper_rows = db.execute(cost_helper_sql, params).fetchall()
        billing_terms = _get_billing_terms(db)

        npanxx_cost = {}   # (npanxx, carrier) → total_cost
        carrier_cost = {}  # carrier → total_cost
        lata_cost = {}     # (lata, carrier) → total_cost
        for r in cost_helper_rows:
            max_duration = int(r[1])
            call_date    = r[2]
            npanxx       = r[3]
            carrier      = r[4]
            ocn          = r[5]
            lata         = r[6]
            billed_sec = _billed_seconds(billing_terms, carrier, call_date, max_duration)
            mins_rnd = billed_sec / 60.0
            lrn_repr = ('1' + npanxx) if npanxx else ''
            rate = _get_rate(carrier, lrn_repr, ocn)
            cost = round(rate * mins_rnd, 6)
            npanxx_cost[(npanxx, carrier)]   = npanxx_cost.get((npanxx, carrier), 0.0) + cost
            carrier_cost[carrier]             = carrier_cost.get(carrier, 0.0) + cost
            lata_cost[(lata, carrier)]        = lata_cost.get((lata, carrier), 0.0) + cost

        def row_to_dict_npanxx(r):
            npanxx  = r[0]
            carrier = r[1]
            return {
                'npanxx':         npanxx,
                'carrier':        carrier,
                'total_calls':    int(r[2]),
                'answered':       int(r[3]),
                'total_duration': float(r[4]),
                'avg_pdd':        float(r[5]) if r[5] is not None else None,
                'total_cost':     round(npanxx_cost.get((npanxx, carrier), 0.0), 6),
            }

        def row_to_dict_media(r):
            return {
                'media_ip':       r[0],
                'carrier':        r[1],
                'total_calls':    int(r[2]),
                'answered':       int(r[3]),
                'total_duration': float(r[4]),
                'avg_pdd':        float(r[5]) if r[5] is not None else None,
            }

        def row_to_dict_carrier(r):
            carrier = r[0]
            return {
                'carrier':        carrier,
                'total_calls':    int(r[1]),
                'answered':       int(r[2]),
                'total_duration': float(r[3]),
                'avg_pdd':        float(r[4]) if r[4] is not None else None,
                'total_cost':     round(carrier_cost.get(carrier, 0.0), 6),
            }

        def row_to_dict_lata(r):
            lata    = r[0]
            carrier = r[1]
            return {
                'lata':           lata,
                'carrier':        carrier,
                'total_calls':    int(r[2]),
                'answered':       int(r[3]),
                'total_duration': float(r[4]),
                'avg_pdd':        float(r[5]) if r[5] is not None else None,
                'total_cost':     round(lata_cost.get((lata, carrier), 0.0), 6),  # from cost_helper
            }

        return jsonify({
            'status':     '200',
            'by_npanxx':  [row_to_dict_npanxx(r)  for r in npanxx_rows],
            'by_carrier': [row_to_dict_carrier(r) for r in carrier_rows],
            'by_media':   [row_to_dict_media(r)   for r in media_rows],
            'by_lata':    [row_to_dict_lata(r)    for r in lata_rows],
        })

    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()
