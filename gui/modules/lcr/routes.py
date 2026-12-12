import ipaddress
import sys, csv, io, json, re, time, uuid, threading, requests
from datetime import datetime
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from flask import Blueprint, render_template, request, session, jsonify, redirect, url_for, Response, stream_with_context
from werkzeug import exceptions as http_exceptions
from sqlalchemy.sql import text
from sqlalchemy import exc as sql_exceptions
from shared import debugException, debugEndpoint, showError, forkRoleCheck, sessionHasRole, ADMIN_ROLES
from database import startSession, DummySession, GatewayGroups, createSessionObjects
from modules.api.kamailio.functions import sendJsonRpcCmd
import settings

# ── in-process import job tracker ────────────────────────────────────────────
# { job_id: {'status': 'running'|'done'|'error', 'inserted': N, 'errors': [], 'message': ''} }
_import_jobs = {}
_jobs_lock   = threading.Lock()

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

lcr = Blueprint('lcr', __name__)


@lcr.before_request
def _require_login():
    """Reject every LCR request (page and API) when the user is not logged in."""
    if not session.get('logged_in'):
        # API calls expect JSON; page requests get a redirect to the login page.
        if request.path.startswith('/lcr/') and request.path != '/lcr':
            return jsonify({'success': False, 'error': 'Authentication required'}), 401
        return redirect(url_for('index'))
    # routing, rate decks, LCR settings and the sync to Kamailio: writers only
    return forkRoleCheck()

# ── table DDL ────────────────────────────────────────────────────────────────

_DDL = [
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_carriers (
        id          INT UNSIGNED    NOT NULL AUTO_INCREMENT,
        name        VARCHAR(128)    NOT NULL,
        gwgroupid   INT UNSIGNED    NOT NULL,
        priority    INT             NOT NULL DEFAULT 0,
        enabled     TINYINT(1)      NOT NULL DEFAULT 1,
        PRIMARY KEY (id),
        UNIQUE KEY uq_lcr_carrier_name (name)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_ratedeck (
        id          INT UNSIGNED    NOT NULL AUTO_INCREMENT,
        carrier_id  INT UNSIGNED    NOT NULL,
        dest_code   VARCHAR(15)      NOT NULL,
        inter_rate  DECIMAL(10,6)   NOT NULL DEFAULT 0.000000,
        intra_rate  DECIMAL(10,6)   NOT NULL DEFAULT 0.000000,
        enabled     TINYINT(1)      NOT NULL DEFAULT 1,
        PRIMARY KEY (id),
        UNIQUE KEY uq_lcr_rd (carrier_id, dest_code),
        KEY idx_lcr_rd_destcode (dest_code)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_overrides (
        id               INT UNSIGNED                    NOT NULL AUTO_INCREMENT,
        override_type    ENUM('lrn','ocn','number','ani') NOT NULL,
        override_value   VARCHAR(64)                     NOT NULL,
        carrier_id       INT UNSIGNED                    NOT NULL,
        priority         INT                             NOT NULL DEFAULT 0,
        description      VARCHAR(128)                    NOT NULL DEFAULT '',
        enabled          TINYINT(1)                      NOT NULL DEFAULT 1,
        stop_on_failure  TINYINT(1)                      NOT NULL DEFAULT 0,
        reply_code       SMALLINT UNSIGNED               NULL DEFAULT NULL,
        PRIMARY KEY (id),
        KEY idx_lcr_ovr_type_val (override_type, override_value)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_carrier_exclusions (
        id          INT UNSIGNED    NOT NULL AUTO_INCREMENT,
        carrier_id  INT UNSIGNED    NOT NULL,
        ocn         VARCHAR(16)     NOT NULL,
        description VARCHAR(128)    NOT NULL DEFAULT '',
        enabled     TINYINT(1)      NOT NULL DEFAULT 1,
        PRIMARY KEY (id),
        UNIQUE KEY uq_excl_carrier_ocn (carrier_id, ocn)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_carrier_quality (
        id           INT UNSIGNED    NOT NULL AUTO_INCREMENT,
        lrn          VARCHAR(20)     NOT NULL,
        phone_number VARCHAR(20)     NOT NULL DEFAULT '',
        carrier_id   INT UNSIGNED    NOT NULL,
        reason_code ENUM('slow_183','multiple_183','slow_answer','high_pdd','short_call',
                         'early_disconnect','no_early_media','excessive_reinvite',
                         'asr_degradation','pdd_regression','combined','manual') NOT NULL,
        description VARCHAR(512)    NOT NULL DEFAULT '',
        call_id     VARCHAR(255)    NOT NULL DEFAULT '',
        flag_count  INT UNSIGNED    NOT NULL DEFAULT 1,
        created_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        enabled     TINYINT(1)      NOT NULL DEFAULT 1,
        PRIMARY KEY (id),
        UNIQUE KEY uq_quality_lrn_carrier (lrn, carrier_id),
        KEY idx_lcr_quality_check (lrn, enabled)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_carrier_quality_archive (
        id           INT UNSIGNED    NOT NULL AUTO_INCREMENT,
        original_id  INT UNSIGNED    NOT NULL,
        lrn          VARCHAR(20)     NOT NULL,
        phone_number VARCHAR(20)     NOT NULL DEFAULT '',
        carrier_id   INT UNSIGNED    NOT NULL,
        reason_code  ENUM('slow_183','multiple_183','slow_answer','high_pdd','short_call',
                          'early_disconnect','no_early_media','excessive_reinvite',
                          'asr_degradation','pdd_regression','combined','manual',
                          'ring_then_503','ring_then_timeout','media_ip_mismatch','ringback_ip_mismatch',
                          'one_way_audio','bad_identity_info','sip_reason_warning','media_truncated',
                          'bad_termination_path') NOT NULL,
        description  VARCHAR(512)    NOT NULL DEFAULT '',
        call_id      VARCHAR(255)    NOT NULL DEFAULT '',
        flag_count   INT UNSIGNED    NOT NULL DEFAULT 1,
        created_at   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
        enabled      TINYINT(1)      NOT NULL DEFAULT 0,
        media_ip      VARCHAR(128)   DEFAULT NULL,
        advertised_ip VARCHAR(255)   DEFAULT NULL,
        actual_ip     VARCHAR(255)   DEFAULT NULL,
        archived_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (id),
        KEY idx_arch_lrn_carrier (lrn, carrier_id),
        KEY idx_arch_archived_at (archived_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_lrn_cache (
        tn         VARCHAR(20) NOT NULL,
        lrn        VARCHAR(20) NOT NULL,
        ocn        VARCHAR(16) NOT NULL DEFAULT '',
        lata       VARCHAR(16) NOT NULL DEFAULT '',
        cached_at  DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        PRIMARY KEY (tn)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_settings (
        setting_key     VARCHAR(64) NOT NULL,
        setting_value   TEXT,
        PRIMARY KEY (setting_key)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_rateinfo (
        pattern     VARCHAR(64)     NOT NULL,
        rate_info   VARCHAR(256)    NOT NULL DEFAULT '',
        PRIMARY KEY (pattern)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_ratedeck_pending (
        id              INT UNSIGNED    NOT NULL AUTO_INCREMENT,
        batch_id        CHAR(36)        NOT NULL,
        carrier_id      INT UNSIGNED    NOT NULL,
        dest_code       VARCHAR(15)      NOT NULL,
        inter_rate      DECIMAL(10,6)   NOT NULL DEFAULT 0.000000,
        intra_rate      DECIMAL(10,6)   NOT NULL DEFAULT 0.000000,
        effective_date  DATETIME        NOT NULL,
        replace_all     TINYINT(1)      NOT NULL DEFAULT 0,
        imported_at     DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (id),
        UNIQUE KEY uq_pend_rd (batch_id, carrier_id, dest_code),
        KEY idx_pend_carrier_eff (carrier_id, effective_date),
        KEY idx_pend_eff_date (effective_date)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_lcr_ratedeck_archive (
        id              INT UNSIGNED    NOT NULL AUTO_INCREMENT,
        original_id     INT UNSIGNED    NOT NULL,
        carrier_id      INT UNSIGNED    NOT NULL,
        dest_code       VARCHAR(15)      NOT NULL,
        inter_rate      DECIMAL(10,6)   NOT NULL DEFAULT 0.000000,
        intra_rate      DECIMAL(10,6)   NOT NULL DEFAULT 0.000000,
        active_from     DATETIME,
        active_to       DATETIME        NOT NULL,
        archive_batch   CHAR(36)        NOT NULL,
        archived_at     DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (id),
        KEY idx_arch_carrier_dest (carrier_id, dest_code),
        KEY idx_arch_time_range (carrier_id, dest_code, active_from, active_to),
        KEY idx_arch_batch (archive_batch)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
]

_tables_ready = False


def _ensure_tables(db):
    global _tables_ready
    if _tables_ready:
        return
    for ddl in _DDL:
        db.execute(text(ddl))
    # Idempotent migration: add unique key and drop description on existing tables
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_ratedeck "
            "ADD UNIQUE KEY uq_lcr_rd (carrier_id, dest_code)"
        ))
    except Exception:
        db.rollback()
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_ratedeck DROP COLUMN description"
        ))
    except Exception:
        db.rollback()
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_overrides "
            "ADD COLUMN stop_on_failure TINYINT(1) NOT NULL DEFAULT 0"
        ))
    except Exception:
        db.rollback()
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_overrides "
            "ADD COLUMN reply_code SMALLINT UNSIGNED NULL DEFAULT NULL"
        ))
    except Exception:
        db.rollback()
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_overrides "
            "MODIFY override_type ENUM('lrn','ocn','number','ani') NOT NULL"
        ))
    except Exception:
        db.rollback()
    # Idempotent migration: add phone_number column (the originally dialed number, distinct from LRN)
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_carrier_quality "
            "ADD COLUMN phone_number VARCHAR(20) NOT NULL DEFAULT '' AFTER lrn"
        ))
    except Exception:
        db.rollback()
    # Idempotent migration: extend reason_code ENUM with new flag types
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_carrier_quality MODIFY COLUMN reason_code "
            "ENUM('slow_183','multiple_183','slow_answer','high_pdd','short_call',"
            "'early_disconnect','no_early_media','excessive_reinvite',"
            "'asr_degradation','pdd_regression','combined','manual',"
            "'ring_then_503','ring_then_timeout','media_ip_mismatch','ringback_ip_mismatch','one_way_audio',"
            "'bad_identity_info','sip_reason_warning','media_truncated','bad_termination_path') NOT NULL"
        ))
    except Exception:
        db.rollback()
    # Idempotent migration: advertised/actual IP captured for media_ip_mismatch and
    # ringback_ip_mismatch (SDP-advertised vs RTPEngine-observed source address).
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_carrier_quality "
            "ADD COLUMN advertised_ip VARCHAR(255) DEFAULT NULL AFTER media_ip"
        ))
    except Exception:
        db.rollback()
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_carrier_quality "
            "ADD COLUMN actual_ip VARCHAR(255) DEFAULT NULL AFTER advertised_ip"
        ))
    except Exception:
        db.rollback()
    # Idempotent migration: archive table must accept the same reason_code values as
    # the live table, or archiving a flagged row (archiveStaleQualityFlags) truncates it.
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_carrier_quality_archive MODIFY COLUMN reason_code "
            "ENUM('slow_183','multiple_183','slow_answer','high_pdd','short_call',"
            "'early_disconnect','no_early_media','excessive_reinvite',"
            "'asr_degradation','pdd_regression','combined','manual',"
            "'ring_then_503','ring_then_timeout','media_ip_mismatch','ringback_ip_mismatch','one_way_audio',"
            "'bad_identity_info','sip_reason_warning','media_truncated','bad_termination_path') NOT NULL"
        ))
    except Exception:
        db.rollback()
    # Idempotent migration: archive table must carry the same media-IP columns as the
    # live table, or archiving a media_ip_mismatch / one_way_audio row discards the
    # very addresses the flag was raised about.
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_carrier_quality_archive "
            "ADD COLUMN IF NOT EXISTS media_ip VARCHAR(128) DEFAULT NULL, "
            "ADD COLUMN IF NOT EXISTS advertised_ip VARCHAR(255) DEFAULT NULL, "
            "ADD COLUMN IF NOT EXISTS actual_ip VARCHAR(255) DEFAULT NULL"
        ))
    except Exception:
        db.rollback()
    # Idempotent migration: backfill call_id from description for historical rows
    # where the UUID was embedded in the description text but not stored separately.
    try:
        db.execute(text(
            "UPDATE dsip_lcr_carrier_quality "
            "SET call_id = REGEXP_SUBSTR(description, "
            "  '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}') "
            "WHERE (call_id = '' OR call_id IS NULL) "
            "  AND description REGEXP "
            "  '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'"
        ))
    except Exception:
        db.rollback()
    # Idempotent migration: track when each ratedeck row became active (needed for history)
    try:
        db.execute(text(
            "ALTER TABLE dsip_lcr_ratedeck "
            "ADD COLUMN created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP"
        ))
    except Exception:
        db.rollback()
    # Idempotent migration: widen dest_code to accommodate international dial codes (>7 digits)
    try:
        db.execute(text("ALTER TABLE dsip_lcr_ratedeck MODIFY COLUMN dest_code VARCHAR(15) NOT NULL"))
        db.execute(text("ALTER TABLE dsip_lcr_ratedeck_pending MODIFY COLUMN dest_code VARCHAR(15) NOT NULL"))
        db.execute(text("ALTER TABLE dsip_lcr_ratedeck_archive MODIFY COLUMN dest_code VARCHAR(15) NOT NULL"))
    except Exception:
        db.rollback()
    db.commit()
    _tables_ready = True


# ── helpers ──────────────────────────────────────────────────────────────────

def _get_settings(db):
    rows = db.execute(text("SELECT setting_key, setting_value FROM dsip_lcr_settings")).fetchall()
    return {r[0]: r[1] for r in rows}


def _https_url(url):
    """The LRN API key rides in the query string, so only send it over TLS.
    http:// is upgraded (BulkVS serves the same API on https); anything
    else is refused."""
    url = (url or '').strip()
    if url.lower().startswith('http://'):
        url = 'https://' + url[7:]
    if not url.lower().startswith('https://'):
        raise ValueError('LRN API URL must be https://')
    return url


class LrnApiError(Exception):
    """An LRN API failure whose message never holds the request URL.

    requests exceptions print the full URL, and the API key is in its query
    string, so they are replaced here (raise ... from None also drops them
    from logged tracebacks)."""


def _lrn_lookup(number, ani, api_url, api_key):
    url = _https_url(api_url).rstrip('/')
    params = {'id': api_key, 'did': number, 'ani': ani, 'format': 'json'}
    try:
        resp = requests.get(url, params=params, timeout=10, allow_redirects=False)
        resp.raise_for_status()
    except requests.HTTPError as ex:
        code = ex.response.status_code if ex.response is not None else 'error'
        raise LrnApiError(f'LRN API returned HTTP {code}') from None
    except requests.RequestException as ex:
        raise LrnApiError(f'LRN API request failed ({type(ex).__name__})') from None
    try:
        return resp.json()
    except ValueError:
        raise LrnApiError('LRN API returned invalid JSON') from None


def _parse_gwgroups(gwgroups):
    result = []
    for g in gwgroups:
        desc = g.description or ''
        name = desc
        for part in desc.split(','):
            if part.startswith('name:'):
                name = part[5:]
                break
        result.append({'id': g.id, 'name': name})
    return result


def _ensure_carrier_dr_rule(db, gwgroupid, carrier_name):
    """
    Guarantee an immediate drouting rule exists at groupid=60000+gwgroupid.

    LCR overrides (dsip_lcr_overrides) pin a number/lrn/ocn/ani straight to a
    carrier via that groupid (see the override-matching block in kamailio.cfg),
    independent of the rate-deck sync job - which only ever creates dr_rules
    rows for carriers that win an NPA/NXX rate comparison, at unrelated
    sequentially-assigned groupids (50001, 50002, ...). Without this, a brand
    new carrier or override 503s with "No rules defined for number" until it
    happens to win a rate comparison in a future sync.

    IMPORTANT: this range must never overlap sync_to_kamailio()'s own
    "groupid range 50001-59999" (see its DELETE FROM dr_rules WHERE groupid
    >= 50000 AND < 60000, and its sequential _dr_group_seq starting at
    50001). It originally did overlap -- this used 50000+gwgroupid too, so
    every sync silently deleted and reassigned these rows to whatever
    sequential winner-group landed on the same number, breaking the override
    for one carrier and misrouting it into another's gateway. Confirmed live:
    Sinch's slot (50014) was overwritten with BulkVS's gwlist, Endstream's
    (50015) with Sinch's, IDT's (50030) with BulkVS's, and Ahoi's (50222) was
    deleted outright. 60000+ is far outside sync's documented range and safe.

    Idempotent: creates or repoints the single dr_rules row pointing at this
    carrier's own gwgroup (dr_gw_lists.id == gwgroupid). Does not touch
    failover chains - overrides route directly to the named carrier only.
    """
    if not db.execute(text(
        "SELECT id FROM dr_gw_lists WHERE id=:id"
    ), {'id': gwgroupid}).fetchone():
        # gwgroupid doesn't reference a real gateway group yet; nothing to route to
        return

    groupid = str(60000 + gwgroupid)
    gwlist  = '#' + str(gwgroupid)
    desc    = 'name:LCR Override Base - ' + carrier_name

    existing = db.execute(text(
        "SELECT ruleid FROM dr_rules WHERE groupid=:gid"
    ), {'gid': groupid}).fetchone()
    if existing:
        db.execute(text(
            "UPDATE dr_rules SET gwlist=:gwlist, description=:desc WHERE ruleid=:rid"
        ), {'gwlist': gwlist, 'desc': desc, 'rid': existing[0]})
    else:
        db.execute(text(
            "INSERT INTO dr_rules "
            "  (groupid, prefix, timerec, priority, routeid, gwlist, description) "
            "VALUES (:gid, '', '', 0, '', :gwlist, :desc)"
        ), {'gid': groupid, 'gwlist': gwlist, 'desc': desc})


def _reload_drouting():
    """Reload Kamailio's drouting module so an immediate dr_rules change takes effect
    without waiting on the next full LCR sync. Best-effort: failures are reported to
    the caller but never roll back or block the request."""
    try:
        sendJsonRpcCmd('127.0.0.1', 'drouting.reload')
        return True, 'drouting reloaded.'
    except Exception as ex:
        return False, str(ex)


# ── main page ────────────────────────────────────────────────────────────────

@lcr.route('/lcr')
def lcr_page():
    try:
        if settings.DEBUG:
            debugEndpoint()

        db = DummySession()
        try:
            db = startSession()
            _ensure_tables(db)
            gwgroup_list = _parse_gwgroups(db.query(GatewayGroups).all())
        finally:
            db.close()

        return render_template('lcr.html', gwgroups=gwgroup_list, version=settings.VERSION)

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        return showError(type='server')


# ── LCR Carriers ─────────────────────────────────────────────────────────────

@lcr.route('/lcr/carriers', methods=['GET'])
def get_lcr_carriers():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        rows = db.execute(text(
            "SELECT c.id, c.name, c.gwgroupid, c.priority, c.enabled, "
            "COALESCE(g.description,'') AS gwgroup_desc "
            "FROM dsip_lcr_carriers c "
            "LEFT JOIN dr_gw_lists g ON g.id = c.gwgroupid "
            "ORDER BY c.priority DESC, c.name"
        )).fetchall()
        result = []
        for r in rows:
            desc = r[5] or ''
            gname = desc
            for part in desc.split(','):
                if part.startswith('name:'):
                    gname = part[5:]
                    break
            result.append({
                'id': r[0], 'name': r[1], 'gwgroupid': r[2],
                'priority': r[3], 'enabled': r[4], 'gwgroup_name': gname
            })
        return jsonify({'success': True, 'data': result})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/carriers', methods=['POST'])
def add_lcr_carrier():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        data = request.get_json(force=True)
        name      = data['name'].strip()
        gwgroupid = int(data['gwgroupid'])
        db.execute(text(
            "INSERT INTO dsip_lcr_carriers (name, gwgroupid, priority, enabled) "
            "VALUES (:name, :gwgroupid, :priority, :enabled)"
        ), {
            'name':      name,
            'gwgroupid': gwgroupid,
            'priority':  int(data.get('priority', 0)),
            'enabled':   1 if data.get('enabled', True) else 0,
        })
        _ensure_carrier_dr_rule(db, gwgroupid, name)
        db.commit()
        reload_ok, reload_msg = _reload_drouting()
        return jsonify({'success': True, 'drouting_reloaded': reload_ok, 'reload_message': reload_msg})
    except sql_exceptions.IntegrityError:
        db.rollback()
        return jsonify({'success': False, 'error': 'Carrier name already exists'}), 400
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/carriers/<int:carrier_id>', methods=['PUT'])
def update_lcr_carrier(carrier_id):
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        name      = data['name'].strip()
        gwgroupid = int(data['gwgroupid'])
        db.execute(text(
            "UPDATE dsip_lcr_carriers "
            "SET name=:name, gwgroupid=:gwgroupid, priority=:priority, enabled=:enabled "
            "WHERE id=:id"
        ), {
            'name':      name,
            'gwgroupid': gwgroupid,
            'priority':  int(data.get('priority', 0)),
            'enabled':   1 if data.get('enabled', True) else 0,
            'id':        carrier_id,
        })
        _ensure_carrier_dr_rule(db, gwgroupid, name)
        db.commit()
        reload_ok, reload_msg = _reload_drouting()
        return jsonify({'success': True, 'drouting_reloaded': reload_ok, 'reload_message': reload_msg})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/carriers/<int:carrier_id>', methods=['DELETE'])
def delete_lcr_carrier(carrier_id):
    db = DummySession()
    try:
        db = startSession()
        db.execute(text("DELETE FROM dsip_lcr_ratedeck WHERE carrier_id=:id"), {'id': carrier_id})
        db.execute(text("DELETE FROM dsip_lcr_ratedeck_pending WHERE carrier_id=:id"), {'id': carrier_id})
        db.execute(text("DELETE FROM dsip_lcr_overrides WHERE carrier_id=:id"), {'id': carrier_id})
        db.execute(text("DELETE FROM dsip_lcr_carriers WHERE id=:id"), {'id': carrier_id})
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── Rate Deck ────────────────────────────────────────────────────────────────

# Whitelisted ORDER BY columns for server-side DataTables (index -> SQL expression)
_RD_SORT_COLS = {
    0: 'r.id',
    1: 'c.name',
    2: 'r.dest_code',
    3: 'r.inter_rate',
    4: 'r.intra_rate',
    5: 'r.enabled',
}


@lcr.route('/lcr/ratedeck/dt', methods=['GET'])
def ratedeck_datatable():
    """Server-side DataTables endpoint for the rate deck table."""
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)

        draw       = int(request.args.get('draw', 1))
        start      = max(0, int(request.args.get('start', 0)))
        length     = min(500, max(1, int(request.args.get('length', 25))))
        search     = request.args.get('search[value]', '').strip()
        order_col  = int(request.args.get('order[0][column]', 2))
        order_dir  = 'ASC' if request.args.get('order[0][dir]', 'asc') == 'asc' else 'DESC'
        carrier_id = request.args.get('carrier_id', '').strip()

        sort_expr = _RD_SORT_COLS.get(order_col, 'r.dest_code')

        base = (
            "FROM dsip_lcr_ratedeck r "
            "JOIN dsip_lcr_carriers c ON c.id = r.carrier_id"
        )
        where_parts = []
        params = {}

        if carrier_id:
            where_parts.append("r.carrier_id = :cid")
            params['cid'] = int(carrier_id)
        if search:
            where_parts.append("(r.dest_code LIKE :srch OR c.name LIKE :srch)")
            params['srch'] = f'%{search}%'

        where = (' WHERE ' + ' AND '.join(where_parts)) if where_parts else ''

        # Total without search filter (just carrier filter)
        total_params = {'cid': int(carrier_id)} if carrier_id else {}
        total_where  = ' WHERE r.carrier_id = :cid' if carrier_id else ''
        total = db.execute(text(f"SELECT COUNT(*) {base}{total_where}"), total_params).scalar()

        # Filtered count
        filtered = db.execute(text(f"SELECT COUNT(*) {base}{where}"), params).scalar()

        # Page rows
        params['lim'] = length
        params['off'] = start
        rows = db.execute(text(
            f"SELECT r.id, r.carrier_id, c.name, r.dest_code, "
            f"r.inter_rate, r.intra_rate, r.enabled "
            f"{base}{where} "
            f"ORDER BY {sort_expr} {order_dir} "
            f"LIMIT :lim OFFSET :off"
        ), params).fetchall()

        data = [
            {
                'id':           r[0],
                'carrier_id':   r[1],
                'carrier_name': r[2],
                'dest_code':    r[3],
                'inter_rate':   float(r[4]),
                'intra_rate':   float(r[5]),
                'enabled':      r[6],
            }
            for r in rows
        ]

        return jsonify({
            'draw':            draw,
            'recordsTotal':    total,
            'recordsFiltered': filtered,
            'data':            data,
        })
    except Exception as ex:
        debugException(ex)
        return jsonify({
            'draw': 1, 'recordsTotal': 0,
            'recordsFiltered': 0, 'data': [],
            'error': str(ex)
        }), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck', methods=['GET'])
def get_ratedeck():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        carrier_id = request.args.get('carrier_id')
        sql = (
            "SELECT r.id, r.carrier_id, c.name AS carrier_name, "
            "r.dest_code, r.inter_rate, r.intra_rate, r.enabled "
            "FROM dsip_lcr_ratedeck r "
            "JOIN dsip_lcr_carriers c ON c.id = r.carrier_id"
        )
        params = {}
        if carrier_id:
            sql += " WHERE r.carrier_id = :cid"
            params['cid'] = int(carrier_id)
        sql += " ORDER BY r.carrier_id, r.dest_code"
        rows = db.execute(text(sql), params).fetchall()
        result = [
            {
                'id': r[0], 'carrier_id': r[1], 'carrier_name': r[2],
                'dest_code': r[3],
                'inter_rate': float(r[4]), 'intra_rate': float(r[5]),
                'enabled': r[6]
            }
            for r in rows
        ]
        return jsonify({'success': True, 'data': result})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck/export', methods=['GET'])
def export_ratedeck():
    """Download rate deck as CSV. Optionally filter by carrier_id."""
    db = DummySession()
    try:
        db = startSession()
        carrier_id = request.args.get('carrier_id')
        sql = (
            "SELECT c.name, r.dest_code, r.inter_rate, r.intra_rate, r.enabled "
            "FROM dsip_lcr_ratedeck r "
            "JOIN dsip_lcr_carriers c ON c.id = r.carrier_id"
        )
        params = {}
        if carrier_id:
            sql += " WHERE r.carrier_id = :cid"
            params['cid'] = int(carrier_id)
        sql += " ORDER BY c.name, r.dest_code"
        rows = db.execute(text(sql), params).fetchall()

        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(['Carrier', 'DestCode', 'InterstateRate', 'IntrastateRate', 'Enabled'])
        for r in rows:
            w.writerow([r[0], r[1], r[2], r[3], r[4]])

        fname = 'ratedeck_all.csv'
        if carrier_id and rows:
            fname = f'ratedeck_{rows[0][0].replace(" ", "_")}.csv'

        return Response(
            buf.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': f'attachment; filename="{fname}"'}
        )
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck', methods=['POST'])
def add_ratedeck_entry():
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        dest_code = str(data['dest_code']).strip()
        if not (1 <= len(dest_code) <= 7) or not dest_code.isdigit():
            return jsonify({'success': False, 'error': 'dest_code must be 1-7 digits'}), 400
        db.execute(text(
            "INSERT INTO dsip_lcr_ratedeck (carrier_id, dest_code, inter_rate, intra_rate, enabled) "
            "VALUES (:cid, :dc, :ir, :inr, :en) "
            "ON DUPLICATE KEY UPDATE inter_rate=VALUES(inter_rate), intra_rate=VALUES(intra_rate), enabled=VALUES(enabled)"
        ), {
            'cid': int(data['carrier_id']),
            'dc':  dest_code,
            'ir':  float(data.get('inter_rate', 0)),
            'inr': float(data.get('intra_rate', 0)),
            'en':  1 if data.get('enabled', True) else 0,
        })
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck/<int:entry_id>', methods=['PUT'])
def update_ratedeck_entry(entry_id):
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        dest_code = str(data['dest_code']).strip()
        if not (1 <= len(dest_code) <= 7) or not dest_code.isdigit():
            return jsonify({'success': False, 'error': 'dest_code must be 1-7 digits'}), 400
        db.execute(text(
            "UPDATE dsip_lcr_ratedeck "
            "SET carrier_id=:cid, dest_code=:dc, inter_rate=:ir, intra_rate=:inr, enabled=:en "
            "WHERE id=:id"
        ), {
            'cid': int(data['carrier_id']),
            'dc':  dest_code,
            'ir':  float(data.get('inter_rate', 0)),
            'inr': float(data.get('intra_rate', 0)),
            'en':  1 if data.get('enabled', True) else 0,
            'id':  entry_id,
        })
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck/<int:entry_id>', methods=['DELETE'])
def delete_ratedeck_entry(entry_id):
    db = DummySession()
    try:
        db = startSession()
        db.execute(text("DELETE FROM dsip_lcr_ratedeck WHERE id=:id"), {'id': entry_id})
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck/carrier/<int:carrier_id>', methods=['DELETE'])
def clear_carrier_ratedeck(carrier_id):
    db = DummySession()
    try:
        db = startSession()
        result = db.execute(text("DELETE FROM dsip_lcr_ratedeck WHERE carrier_id=:id"), {'id': carrier_id})
        db.commit()
        return jsonify({'success': True, 'deleted': result.rowcount})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck/import', methods=['POST'])
def import_ratedeck():
    """
    Kick off a background import job and return a job_id immediately.
    The client polls /lcr/ratedeck/import/<job_id> for status.

    Query/form params:
      carrier_id      (required)
      replace=1       (optional - wipes/replaces existing entries; for pending imports,
                       all existing routes for the carrier are replaced on activation)
      effective_date  (optional ISO-8601 datetime - if in the future, the import is staged
                       in dsip_lcr_ratedeck_pending and activated automatically by the
                       activation cron job when the date arrives)
    """
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)

        carrier_id = request.args.get('carrier_id') or request.form.get('carrier_id')
        if not carrier_id:
            return jsonify({'success': False, 'error': 'carrier_id required'}), 400
        carrier_id = int(carrier_id)

        exists = db.execute(
            text("SELECT id FROM dsip_lcr_carriers WHERE id=:id"), {'id': carrier_id}
        ).fetchone()
        if not exists:
            return jsonify({'success': False, 'error': 'Carrier not found'}), 404

        f = request.files.get('file')
        if not f:
            return jsonify({'success': False, 'error': 'No file uploaded'}), 400

        replace      = (request.args.get('replace', '0') == '1'
                        or request.form.get('replace') == '1')
        filename     = (f.filename or '').lower()
        raw_bytes    = f.stream.read()   # read before thread starts

        eff_str = (request.args.get('effective_date') or
                   request.form.get('effective_date', '')).strip()
        now = datetime.utcnow()
        if eff_str:
            try:
                eff_dt = datetime.fromisoformat(eff_str.replace('Z', '+00:00'))
                # Normalise to naive UTC
                if eff_dt.tzinfo is not None:
                    import calendar
                    eff_dt = datetime(*eff_dt.utctimetuple()[:6])
            except (ValueError, TypeError):
                return jsonify({'success': False,
                                'error': 'Invalid effective_date (use ISO 8601, e.g. 2026-08-01 or 2026-08-01T00:00:00)'}), 400
        else:
            eff_dt = now

        is_pending = eff_dt > now

        job_id   = str(uuid.uuid4())
        batch_id = str(uuid.uuid4()) if is_pending else None
        with _jobs_lock:
            _import_jobs[job_id] = {
                'status': 'running', 'inserted': 0, 'errors': [],
                'message': 'Starting...',
                'pending': is_pending,
                'effective_date': eff_dt.isoformat() if is_pending else None,
                'batch_id': batch_id,
            }

        if is_pending:
            t = threading.Thread(
                target=_run_pending_import_job,
                args=(job_id, batch_id, carrier_id, raw_bytes, filename, eff_dt, replace),
                daemon=True
            )
        else:
            t = threading.Thread(
                target=_run_import_job,
                args=(job_id, carrier_id, raw_bytes, filename, replace),
                daemon=True
            )
        t.start()

        return jsonify({'success': True, 'job_id': job_id,
                        'pending': is_pending,
                        'effective_date': eff_dt.isoformat() if is_pending else None,
                        'batch_id': batch_id})

    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck/import/<job_id>', methods=['GET'])
def import_job_status(job_id):
    with _jobs_lock:
        job = _import_jobs.get(job_id)
    if job is None:
        return jsonify({'success': False, 'error': 'Unknown job'}), 404
    return jsonify({'success': True, **job})


def _run_import_job(job_id, carrier_id, raw_bytes, filename, replace):
    """Runs in a background thread; writes progress to _import_jobs[job_id]."""
    def progress(msg, inserted=None):
        with _jobs_lock:
            _import_jobs[job_id]['message'] = msg
            if inserted is not None:
                _import_jobs[job_id]['inserted'] = inserted

    def finish(inserted, errors):
        with _jobs_lock:
            _import_jobs[job_id].update({
                'status': 'done', 'inserted': inserted,
                'errors': errors, 'message': f'Done - {inserted} rows imported'
            })

    def fail(err):
        with _jobs_lock:
            _import_jobs[job_id].update({'status': 'error', 'message': str(err)})

    # Each background thread needs its own DB session
    engine, loader = createSessionObjects()
    db = loader()
    try:
        if replace:
            progress('Clearing existing entries...')
            db.execute(text("DELETE FROM dsip_lcr_ratedeck WHERE carrier_id=:id"), {'id': carrier_id})
            db.commit()

        if filename.endswith('.xlsx') or filename.endswith('.xls'):
            if _sniff_xlsx_layout(raw_bytes) == 'code_dest':
                inserted, errors = _xlsx_job_code_dest(db, raw_bytes, carrier_id, progress)
            else:
                inserted, errors = _xlsx_job(db, raw_bytes, carrier_id, progress)
        else:
            inserted, errors = _csv_job(db, raw_bytes, carrier_id, progress)

        finish(inserted, errors)
    except Exception as ex:
        try: db.rollback()
        except Exception: pass
        fail(str(ex))
    finally:
        try: db.close()
        except Exception: pass


def _run_pending_import_job(job_id, batch_id, carrier_id, raw_bytes, filename, effective_date, replace_all):
    """Background thread: parse file and store rows in dsip_lcr_ratedeck_pending."""
    def progress(msg, inserted=None):
        with _jobs_lock:
            _import_jobs[job_id]['message'] = msg
            if inserted is not None:
                _import_jobs[job_id]['inserted'] = inserted

    def finish(inserted, errors):
        with _jobs_lock:
            _import_jobs[job_id].update({
                'status': 'done', 'inserted': inserted, 'errors': errors,
                'message': f'Staged {inserted} rows for activation on {effective_date.date()}'
            })

    def fail(err):
        with _jobs_lock:
            _import_jobs[job_id].update({'status': 'error', 'message': str(err)})

    engine, loader = createSessionObjects()
    db = loader()
    try:
        if filename.endswith('.xlsx') or filename.endswith('.xls'):
            if _sniff_xlsx_layout(raw_bytes) == 'code_dest':
                inserted, errors = _xlsx_pending_job_code_dest(db, raw_bytes, carrier_id, batch_id,
                                                                effective_date, replace_all, progress)
            else:
                inserted, errors = _xlsx_pending_job(db, raw_bytes, carrier_id, batch_id,
                                                      effective_date, replace_all, progress)
        else:
            inserted, errors = _csv_pending_job(db, raw_bytes, carrier_id, batch_id,
                                                 effective_date, replace_all, progress)
        finish(inserted, errors)
    except Exception as ex:
        try: db.rollback()
        except Exception: pass
        fail(str(ex))
    finally:
        try: db.close()
        except Exception: pass


def _flush_batch(db, batch):
    if not batch:
        return 0
    db.execute(text(
        "INSERT INTO dsip_lcr_ratedeck (carrier_id, dest_code, inter_rate, intra_rate, enabled, created_at) "
        "VALUES (:cid, :dc, :ir, :inr, 1, NOW()) "
        "ON DUPLICATE KEY UPDATE inter_rate=VALUES(inter_rate), intra_rate=VALUES(intra_rate), enabled=1"
    ), batch)
    return len(batch)


def _flush_pending_batch(db, batch, effective_date, replace_all):
    """Insert rows into the pending staging table."""
    if not batch:
        return 0
    db.execute(text(
        "INSERT INTO dsip_lcr_ratedeck_pending "
        "  (batch_id, carrier_id, dest_code, inter_rate, intra_rate, effective_date, replace_all) "
        "VALUES (:bid, :cid, :dc, :ir, :inr, :eff, :repl) "
        "ON DUPLICATE KEY UPDATE inter_rate=VALUES(inter_rate), intra_rate=VALUES(intra_rate)"
    ), batch)
    return len(batch)


def _xlsx_job(db, raw_bytes, carrier_id, progress):
    """Parse Accelerate/Sinch XLSX: NPA + NXX -> '1'+NPA+NXX, RATE_INTER/RATE_INTRA."""
    import openpyxl
    progress('Parsing XLSX file...')
    wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
    ws = wb.active

    rows_iter = ws.iter_rows(values_only=True)
    header = next(rows_iter, None)
    if header is None:
        wb.close()
        raise ValueError('Empty spreadsheet')

    norm = {str(h).strip().upper() if h is not None else '': i for i, h in enumerate(header)}

    def idx(aliases):
        for a in aliases:
            if a in norm: return norm[a]
        return None

    npa_idx   = idx(['NPA'])
    nxx_idx   = idx(['NXX'])
    inter_idx = idx(['RATE_INTER', 'INTER_RATE', 'INTERSTATE', 'RATE_INTERSTATE',
                     'INTER_CANADA', 'RATE_INTER_CANADA'])
    intra_idx = idx(['RATE_INTRA', 'INTRA_RATE', 'INTRASTATE', 'RATE_INTRASTATE',
                     'INTRA_CANADA', 'RATE_INTRA_CANADA'])

    if None in (npa_idx, nxx_idx, inter_idx, intra_idx):
        wb.close()
        raise ValueError(f'XLSX must have NPA, NXX, and rate columns. Found: {list(header)}')

    inserted = 0
    errors   = []
    batch    = []

    for row_num, row in enumerate(rows_iter, start=2):
        npa = row[npa_idx]
        nxx = row[nxx_idx]
        if npa is None or nxx is None:
            continue
        try:
            dc  = '1' + str(int(npa)).zfill(3) + str(int(nxx)).zfill(3)
            ir  = float(row[inter_idx] or 0)
            inr = float(row[intra_idx] or 0)
            batch.append({'cid': carrier_id, 'dc': dc, 'ir': ir, 'inr': inr})
        except Exception as e:
            errors.append(f'Row {row_num}: {e}')
            continue

        if len(batch) >= 1000:
            inserted += _flush_batch(db, batch)
            db.commit()
            batch = []
            progress(f'Imported {inserted} rows...', inserted)

    if batch:
        inserted += _flush_batch(db, batch)
        db.commit()

    wb.close()
    return inserted, errors


def _sniff_xlsx_layout(raw_bytes):
    """Peek at the first 20 rows of an XLSX to pick a parser.

    Returns 'npa_nxx' (Accelerate/Sinch: NPA, NXX, RATE_INTER/RATE_INTRA columns,
    header on row 1) or 'code_dest' (CODE, DESTINATION, INTER, INTRA columns,
    preceded by a free-text preamble - e.g. 382 Communications domestic
    terminations decks). Defaults to 'npa_nxx' to preserve existing behavior
    when neither header shape is found.
    """
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
    ws = wb.active
    try:
        for row in ws.iter_rows(min_row=1, max_row=20, values_only=True):
            cells = {str(c).strip().upper() for c in row if c is not None}
            if {'NPA', 'NXX'} <= cells:
                return 'npa_nxx'
            if {'CODE', 'DESTINATION', 'INTER', 'INTRA'} <= cells:
                return 'code_dest'
        return 'npa_nxx'
    finally:
        wb.close()


def _iter_code_dest_xlsx_rows(raw_bytes, errors):
    """
    Shared row parser for CODE/DESTINATION/INTER/INTRA XLSX ratedecks (e.g. 382
    Communications domestic terminations). These ship with a free-text preamble
    before the real header and CODE has no leading country-code digit:
      - 6-digit CODE (NPA+NXX)                    -> dest_code '1'+CODE (7 digits)
      - 3-digit CODE with DESTINATION == 'Tollfree' -> dest_code '1'+CODE (4 digits)
    The preamble's "defaulted to $X" note (the rate for any NPANXX not listed)
    is extracted and yielded first as dest_code '1' - the 1-digit country-code
    entry our longest-prefix-match rate lookup already treats as the catch-all,
    so no special-casing is needed downstream.

    Yields (dest_code, inter_rate, intra_rate) tuples; appends human-readable
    messages to `errors` for rows it can't place. Raises ValueError if no
    CODE/DESTINATION/INTER/INTRA header is found in the first 30 rows.
    """
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
    ws = wb.active
    rows_iter = ws.iter_rows(values_only=True)

    default_rate = None
    header_idx = None
    row_num = 0
    for row in rows_iter:
        row_num += 1
        cells = {str(c).strip().upper() if c is not None else '' for c in row}
        if {'CODE', 'DESTINATION', 'INTER', 'INTRA'} <= cells:
            header_idx = {str(c).strip().upper(): i for i, c in enumerate(row) if c is not None}
            break
        if default_rate is None and row and row[0]:
            m = re.search(r'defaulted to \$([0-9]*\.?[0-9]+)', str(row[0]), re.IGNORECASE)
            if m:
                default_rate = float(m.group(1))
        if row_num > 30:
            wb.close()
            raise ValueError('CODE/DESTINATION/INTER/INTRA header not found in first 30 rows')

    if header_idx is None:
        wb.close()
        raise ValueError('CODE/DESTINATION/INTER/INTRA header not found')

    code_i, dest_i = header_idx['CODE'], header_idx['DESTINATION']
    inter_i, intra_i = header_idx['INTER'], header_idx['INTRA']

    if default_rate is not None:
        yield ('1', default_rate, default_rate)

    for row in rows_iter:
        row_num += 1
        code = row[code_i] if code_i < len(row) else None
        if code is None:
            continue
        code = str(code).strip()
        dest = str(row[dest_i] or '').strip() if dest_i < len(row) else ''
        if not code.isdigit():
            errors.append(f'Row {row_num}: non-numeric CODE "{code}"')
            continue
        try:
            ir  = float(row[inter_i]) if inter_i < len(row) and row[inter_i] is not None else 0.0
            inr = float(row[intra_i]) if intra_i < len(row) and row[intra_i] is not None else 0.0
        except (TypeError, ValueError):
            errors.append(f'Row {row_num}: invalid rate values')
            continue
        if len(code) == 6:
            yield ('1' + code, ir, inr)
        elif len(code) == 3 and dest.upper() == 'TOLLFREE':
            yield ('1' + code, ir, inr)
        else:
            errors.append(f'Row {row_num}: unrecognized CODE "{code}" (len={len(code)}, dest="{dest}")')

    wb.close()


def _xlsx_job_code_dest(db, raw_bytes, carrier_id, progress):
    """Parse a CODE/DESTINATION/INTER/INTRA XLSX (e.g. 382 Communications) into
    dsip_lcr_ratedeck immediately. See _iter_code_dest_xlsx_rows for the format."""
    progress('Parsing XLSX file (CODE/DESTINATION layout)...')
    errors   = []
    inserted = 0
    batch    = []

    for dc, ir, inr in _iter_code_dest_xlsx_rows(raw_bytes, errors):
        batch.append({'cid': carrier_id, 'dc': dc, 'ir': ir, 'inr': inr})
        if len(batch) >= 1000:
            inserted += _flush_batch(db, batch)
            db.commit()
            batch = []
            progress(f'Imported {inserted} rows...', inserted)

    if batch:
        inserted += _flush_batch(db, batch)
        db.commit()

    return inserted, errors


def _csv_job(db, raw_bytes, carrier_id, progress):
    """Parse generic CSV with flexible column name matching."""
    progress('Parsing CSV file...')
    try:
        text_data = raw_bytes.decode('utf-8-sig')
    except UnicodeDecodeError:
        text_data = raw_bytes.decode('latin-1')

    stream = io.StringIO(text_data, newline=None)
    reader = csv.DictReader(stream)

    if reader.fieldnames is None:
        raise ValueError('Empty CSV')

    norm = {h.strip().lower().replace(' ', '').replace('_', ''): h for h in reader.fieldnames}

    def col(aliases):
        for a in aliases:
            if a in norm: return norm[a]
        return None

    dc_col  = col(['destcode', 'destcode', 'prefix', 'npanxx', 'npa'])
    ir_col  = col(['interstaterate', 'interstateRate', 'interrate', 'rateinter', 'interrate'])
    inr_col = col(['intrastaterate', 'intrastateRate', 'intrarate', 'rateintra', 'intrarate'])

    if not dc_col or not ir_col or not inr_col:
        raise ValueError(
            f'CSV must have DestCode, InterstateRate, IntrastateRate. Found: {list(reader.fieldnames)}'
        )

    inserted = 0
    errors   = []
    batch    = []

    for row_num, row in enumerate(reader, start=2):
        try:
            dc = str(row[dc_col]).strip()
            if not dc or not dc.isdigit() or not (1 <= len(dc) <= 7):
                errors.append(f'Row {row_num}: invalid DestCode "{dc}"')
                continue
            ir  = float(str(row[ir_col]).strip().lstrip('$') or 0)
            inr = float(str(row[inr_col]).strip().lstrip('$') or 0)
            batch.append({'cid': carrier_id, 'dc': dc, 'ir': ir, 'inr': inr})
        except Exception as e:
            errors.append(f'Row {row_num}: {e}')
            continue

        if len(batch) >= 1000:
            inserted += _flush_batch(db, batch)
            db.commit()
            batch = []
            progress(f'Imported {inserted} rows...', inserted)

    if batch:
        inserted += _flush_batch(db, batch)
        db.commit()

    return inserted, errors


def _csv_pending_job(db, raw_bytes, carrier_id, batch_id, effective_date, replace_all, progress):
    """Parse CSV and stage rows in dsip_lcr_ratedeck_pending."""
    try:
        text_data = raw_bytes.decode('utf-8-sig')
    except UnicodeDecodeError:
        text_data = raw_bytes.decode('latin-1')

    stream = io.StringIO(text_data, newline=None)
    reader = csv.DictReader(stream)

    if reader.fieldnames is None:
        raise ValueError('Empty CSV')

    norm = {h.strip().lower().replace(' ', '').replace('_', ''): h for h in reader.fieldnames}

    def col(aliases):
        for a in aliases:
            if a in norm: return norm[a]
        return None

    dc_col  = col(['destcode', 'prefix', 'npanxx', 'npa'])
    ir_col  = col(['interstaterate', 'interrate', 'rateinter'])
    inr_col = col(['intrastaterate', 'intrarate', 'rateintra'])

    if not dc_col or not ir_col or not inr_col:
        raise ValueError(
            f'CSV must have DestCode, InterstateRate, IntrastateRate. Found: {list(reader.fieldnames)}'
        )

    inserted = 0
    errors   = []
    batch    = []

    for row_num, row in enumerate(reader, start=2):
        try:
            dc = str(row[dc_col]).strip()
            if not dc or not dc.isdigit() or not (1 <= len(dc) <= 7):
                errors.append(f'Row {row_num}: invalid DestCode "{dc}"')
                continue
            ir  = float(str(row[ir_col]).strip().lstrip('$') or 0)
            inr = float(str(row[inr_col]).strip().lstrip('$') or 0)
            batch.append({'bid': batch_id, 'cid': carrier_id, 'dc': dc,
                          'ir': ir, 'inr': inr, 'eff': effective_date, 'repl': 1 if replace_all else 0})
        except Exception as e:
            errors.append(f'Row {row_num}: {e}')
            continue

        if len(batch) >= 1000:
            inserted += _flush_pending_batch(db, batch, effective_date, replace_all)
            db.commit()
            batch = []
            progress(f'Staged {inserted} rows...', inserted)

    if batch:
        inserted += _flush_pending_batch(db, batch, effective_date, replace_all)
        db.commit()

    return inserted, errors


def _xlsx_pending_job(db, raw_bytes, carrier_id, batch_id, effective_date, replace_all, progress):
    """Parse Accelerate/Sinch XLSX and stage rows in dsip_lcr_ratedeck_pending."""
    import openpyxl

    wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
    ws = wb.active

    rows_iter = ws.iter_rows(values_only=True)
    header = next(rows_iter, None)
    if header is None:
        wb.close()
        raise ValueError('Empty spreadsheet')

    norm = {str(h).strip().upper() if h is not None else '': i for i, h in enumerate(header)}

    def idx(aliases):
        for a in aliases:
            if a in norm: return norm[a]
        return None

    npa_idx   = idx(['NPA'])
    nxx_idx   = idx(['NXX'])
    inter_idx = idx(['RATE_INTER', 'INTER_RATE', 'INTERSTATE', 'RATE_INTERSTATE',
                     'INTER_CANADA', 'RATE_INTER_CANADA'])
    intra_idx = idx(['RATE_INTRA', 'INTRA_RATE', 'INTRASTATE', 'RATE_INTRASTATE',
                     'INTRA_CANADA', 'RATE_INTRA_CANADA'])

    if None in (npa_idx, nxx_idx, inter_idx, intra_idx):
        wb.close()
        raise ValueError(f'XLSX must have NPA, NXX, and rate columns. Found: {list(header)}')

    inserted = 0
    errors   = []
    batch    = []

    for row_num, row in enumerate(rows_iter, start=2):
        npa = row[npa_idx]
        nxx = row[nxx_idx]
        if npa is None or nxx is None:
            continue
        try:
            dc  = '1' + str(int(npa)).zfill(3) + str(int(nxx)).zfill(3)
            ir  = float(row[inter_idx] or 0)
            inr = float(row[intra_idx] or 0)
            batch.append({'bid': batch_id, 'cid': carrier_id, 'dc': dc,
                          'ir': ir, 'inr': inr, 'eff': effective_date, 'repl': 1 if replace_all else 0})
        except Exception as e:
            errors.append(f'Row {row_num}: {e}')
            continue

        if len(batch) >= 1000:
            inserted += _flush_pending_batch(db, batch, effective_date, replace_all)
            db.commit()
            batch = []
            progress(f'Staged {inserted} rows...', inserted)

    if batch:
        inserted += _flush_pending_batch(db, batch, effective_date, replace_all)
        db.commit()

    wb.close()
    return inserted, errors


def _xlsx_pending_job_code_dest(db, raw_bytes, carrier_id, batch_id, effective_date, replace_all, progress):
    """Parse a CODE/DESTINATION/INTER/INTRA XLSX (e.g. 382 Communications) and
    stage rows in dsip_lcr_ratedeck_pending. See _iter_code_dest_xlsx_rows."""
    progress('Parsing XLSX file (CODE/DESTINATION layout)...')
    errors   = []
    inserted = 0
    batch    = []

    for dc, ir, inr in _iter_code_dest_xlsx_rows(raw_bytes, errors):
        batch.append({'bid': batch_id, 'cid': carrier_id, 'dc': dc,
                      'ir': ir, 'inr': inr, 'eff': effective_date, 'repl': 1 if replace_all else 0})
        if len(batch) >= 1000:
            inserted += _flush_pending_batch(db, batch, effective_date, replace_all)
            db.commit()
            batch = []
            progress(f'Staged {inserted} rows...', inserted)

    if batch:
        inserted += _flush_pending_batch(db, batch, effective_date, replace_all)
        db.commit()

    return inserted, errors


# ── Pending ratedeck management ───────────────────────────────────────────────

@lcr.route('/lcr/ratedeck/pending', methods=['GET'])
def list_pending_ratedecks():
    """List all pending import batches grouped by batch_id."""
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        rows = db.execute(text(
            "SELECT p.batch_id, p.carrier_id, c.name AS carrier_name, "
            "  p.effective_date, p.replace_all, p.imported_at, COUNT(*) AS row_count "
            "FROM dsip_lcr_ratedeck_pending p "
            "JOIN dsip_lcr_carriers c ON c.id = p.carrier_id "
            "GROUP BY p.batch_id, p.carrier_id, c.name, p.effective_date, p.replace_all, p.imported_at "
            "ORDER BY p.effective_date ASC, p.imported_at ASC"
        )).fetchall()
        data = [
            {
                'batch_id':      r[0],
                'carrier_id':    r[1],
                'carrier_name':  r[2],
                'effective_date': r[3].isoformat() if r[3] else None,
                'replace_all':   r[4],
                'imported_at':   r[5].isoformat() if r[5] else None,
                'row_count':     r[6],
            }
            for r in rows
        ]
        return jsonify({'success': True, 'data': data})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck/pending/<batch_id>', methods=['DELETE'])
def delete_pending_ratedeck(batch_id):
    """Cancel and remove a pending import batch."""
    db = DummySession()
    try:
        db = startSession()
        result = db.execute(
            text("DELETE FROM dsip_lcr_ratedeck_pending WHERE batch_id=:bid"),
            {'bid': batch_id}
        )
        db.commit()
        if result.rowcount == 0:
            return jsonify({'success': False, 'error': 'Batch not found'}), 404
        return jsonify({'success': True, 'deleted': result.rowcount})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck/activate', methods=['POST'])
def activate_pending_ratedecks_route():
    """Manually trigger activation of all pending batches whose effective_date has passed."""
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        activated, synced = _activate_pending_ratedecks(db)
        return jsonify({'success': True, 'activated_batches': activated, 'sync_triggered': synced})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ratedeck/history', methods=['GET'])
def ratedeck_history():
    """
    GET /lcr/ratedeck/history?carrier_id=X&dest_code=YYYYYYY[&limit=N]

    Returns the full rate history for a carrier+dest_code combination: the current
    active rate (if any) plus all archived rates, sorted newest-first.

    Omit dest_code to list all dest_codes for a carrier that have any archived history.
    """
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)

        carrier_id = request.args.get('carrier_id')
        dest_code  = request.args.get('dest_code', '').strip()
        lim        = min(1000, max(1, int(request.args.get('limit', 500))))

        if not carrier_id:
            return jsonify({'success': False, 'error': 'carrier_id required'}), 400
        carrier_id = int(carrier_id)

        if dest_code:
            # Full timeline for one NPA/NXX: current row + archive rows
            current = db.execute(text(
                "SELECT r.id, r.carrier_id, c.name, r.dest_code, "
                "  r.inter_rate, r.intra_rate, r.created_at "
                "FROM dsip_lcr_ratedeck r "
                "JOIN dsip_lcr_carriers c ON c.id = r.carrier_id "
                "WHERE r.carrier_id=:cid AND r.dest_code=:dc"
            ), {'cid': carrier_id, 'dc': dest_code}).fetchone()

            archive = db.execute(text(
                "SELECT a.id, a.carrier_id, c.name, a.dest_code, "
                "  a.inter_rate, a.intra_rate, a.active_from, a.active_to, a.archive_batch "
                "FROM dsip_lcr_ratedeck_archive a "
                "JOIN dsip_lcr_carriers c ON c.id = a.carrier_id "
                "WHERE a.carrier_id=:cid AND a.dest_code=:dc "
                "ORDER BY a.active_to DESC "
                "LIMIT :lim"
            ), {'cid': carrier_id, 'dc': dest_code, 'lim': lim}).fetchall()

            history = []
            if current:
                history.append({
                    'is_current':   True,
                    'carrier_id':   current[1],
                    'carrier_name': current[2],
                    'dest_code':    current[3],
                    'inter_rate':   float(current[4]),
                    'intra_rate':   float(current[5]),
                    'active_from':  current[6].isoformat() if current[6] else None,
                    'active_to':    None,
                })
            for a in archive:
                history.append({
                    'is_current':   False,
                    'carrier_id':   a[1],
                    'carrier_name': a[2],
                    'dest_code':    a[3],
                    'inter_rate':   float(a[4]),
                    'intra_rate':   float(a[5]),
                    'active_from':  a[6].isoformat() if a[6] else None,
                    'active_to':    a[7].isoformat() if a[7] else None,
                    'archive_batch': a[8],
                })
            return jsonify({'success': True, 'data': history})
        else:
            # Summary: dest_codes with archived history for this carrier
            rows = db.execute(text(
                "SELECT a.dest_code, COUNT(*) AS change_count, "
                "  MIN(a.active_from) AS earliest, MAX(a.active_to) AS latest, "
                "  MIN(a.inter_rate) AS rate_min, MAX(a.inter_rate) AS rate_max "
                "FROM dsip_lcr_ratedeck_archive a "
                "WHERE a.carrier_id=:cid "
                "GROUP BY a.dest_code "
                "ORDER BY a.dest_code "
                "LIMIT :lim"
            ), {'cid': carrier_id, 'lim': lim}).fetchall()
            data = [
                {
                    'dest_code':    r[0],
                    'change_count': r[1],
                    'earliest':     r[2].isoformat() if r[2] else None,
                    'latest':       r[3].isoformat() if r[3] else None,
                    'rate_min':     float(r[4]),
                    'rate_max':     float(r[5]),
                }
                for r in rows
            ]
            return jsonify({'success': True, 'data': data})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


def _activate_pending_ratedecks(db):
    """
    Activate all pending ratedeck batches whose effective_date <= NOW().

    For each batch (processed in carrier_id, effective_date order):
      - Archive rows that will change (rate differs) into dsip_lcr_ratedeck_archive
      - If replace_all=1, also archive+delete straggler rows (in old deck but not new batch)
      - UPSERT pending rows into the live dsip_lcr_ratedeck table
      - Delete the batch from dsip_lcr_ratedeck_pending

    Returns (list_of_activated_batch_ids, sync_was_triggered).
    """
    now = datetime.utcnow()

    due_batches = db.execute(text(
        "SELECT DISTINCT batch_id, carrier_id, effective_date, replace_all "
        "FROM dsip_lcr_ratedeck_pending "
        "WHERE effective_date <= :now "
        "ORDER BY carrier_id ASC, effective_date ASC"
    ), {'now': now}).fetchall()

    if not due_batches:
        return [], False

    activated     = []
    archive_batch = str(uuid.uuid4())

    for row in due_batches:
        batch_id    = row[0]
        carrier_id  = row[1]
        replace_all = row[3]

        # Archive straggler rows (exist in live deck but absent from new batch) when replacing all
        if replace_all:
            db.execute(text(
                "INSERT INTO dsip_lcr_ratedeck_archive "
                "  (original_id, carrier_id, dest_code, inter_rate, intra_rate, "
                "   active_from, active_to, archive_batch) "
                "SELECT r.id, r.carrier_id, r.dest_code, r.inter_rate, r.intra_rate, "
                "       r.created_at, NOW(), :abatch "
                "FROM dsip_lcr_ratedeck r "
                "LEFT JOIN dsip_lcr_ratedeck_pending p "
                "  ON p.carrier_id = r.carrier_id AND p.dest_code = r.dest_code "
                "  AND p.batch_id = :bid "
                "WHERE r.carrier_id = :cid AND p.id IS NULL"
            ), {'abatch': archive_batch, 'bid': batch_id, 'cid': carrier_id})

        # Archive rows whose rate will change (both replace modes)
        db.execute(text(
            "INSERT INTO dsip_lcr_ratedeck_archive "
            "  (original_id, carrier_id, dest_code, inter_rate, intra_rate, "
            "   active_from, active_to, archive_batch) "
            "SELECT r.id, r.carrier_id, r.dest_code, r.inter_rate, r.intra_rate, "
            "       r.created_at, NOW(), :abatch "
            "FROM dsip_lcr_ratedeck r "
            "INNER JOIN dsip_lcr_ratedeck_pending p "
            "  ON p.carrier_id = r.carrier_id AND p.dest_code = r.dest_code "
            "  AND p.batch_id = :bid "
            "WHERE r.carrier_id = :cid "
            "  AND (ABS(r.inter_rate - p.inter_rate) > 0.000001 "
            "       OR ABS(r.intra_rate - p.intra_rate) > 0.000001)"
        ), {'abatch': archive_batch, 'bid': batch_id, 'cid': carrier_id})

        # UPSERT pending rows into live table; created_at = effective_date (not NOW())
        # so history shows when the rate was contractually active, not when cron ran
        db.execute(text(
            "INSERT INTO dsip_lcr_ratedeck "
            "  (carrier_id, dest_code, inter_rate, intra_rate, enabled, created_at) "
            "SELECT carrier_id, dest_code, inter_rate, intra_rate, 1, effective_date "
            "FROM dsip_lcr_ratedeck_pending "
            "WHERE batch_id = :bid "
            "ON DUPLICATE KEY UPDATE "
            "  inter_rate = VALUES(inter_rate), intra_rate = VALUES(intra_rate), "
            "  enabled = 1, created_at = VALUES(created_at)"
        ), {'bid': batch_id})

        # Delete straggler live rows when replacing all
        if replace_all:
            db.execute(text(
                "DELETE r FROM dsip_lcr_ratedeck r "
                "LEFT JOIN dsip_lcr_ratedeck_pending p "
                "  ON p.carrier_id = r.carrier_id AND p.dest_code = r.dest_code "
                "  AND p.batch_id = :bid "
                "WHERE r.carrier_id = :cid AND p.id IS NULL"
            ), {'bid': batch_id, 'cid': carrier_id})

        # Remove the now-activated pending batch
        db.execute(text(
            "DELETE FROM dsip_lcr_ratedeck_pending WHERE batch_id=:bid"
        ), {'bid': batch_id})

        db.commit()
        activated.append(batch_id)

    return activated, False


# ── Overrides ────────────────────────────────────────────────────────────────

@lcr.route('/lcr/overrides', methods=['GET'])
def get_overrides():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        rows = db.execute(text(
            "SELECT o.id, o.override_type, o.override_value, o.carrier_id, "
            "c.name AS carrier_name, o.priority, o.description, o.enabled, "
            "o.stop_on_failure, o.reply_code "
            "FROM dsip_lcr_overrides o "
            "JOIN dsip_lcr_carriers c ON c.id = o.carrier_id "
            "ORDER BY o.override_type, o.priority DESC, o.override_value"
        )).fetchall()
        result = [
            {
                'id': r[0], 'override_type': r[1], 'override_value': r[2],
                'carrier_id': r[3], 'carrier_name': r[4],
                'priority': r[5], 'description': r[6], 'enabled': r[7],
                'stop_on_failure': r[8], 'reply_code': r[9]
            }
            for r in rows
        ]
        return jsonify({'success': True, 'data': result})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/overrides', methods=['POST'])
def add_override():
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        otype = data['override_type'].strip().lower()
        if otype not in ('lrn', 'ocn', 'number', 'ani'):
            return jsonify({'success': False, 'error': 'override_type must be lrn, ocn, number, or ani'}), 400
        rc = data.get('reply_code')
        cid = int(data['carrier_id'])
        db.execute(text(
            "INSERT INTO dsip_lcr_overrides "
            "(override_type, override_value, carrier_id, priority, description, enabled, stop_on_failure, reply_code) "
            "VALUES (:otype, :oval, :cid, :pri, :desc, :en, :stop, :rc)"
        ), {
            'otype': otype,
            'oval':  data['override_value'].strip(),
            'cid':   cid,
            'pri':   int(data.get('priority', 0)),
            'desc':  data.get('description', '').strip(),
            'en':    1 if data.get('enabled', True) else 0,
            'stop':  1 if data.get('stop_on_failure', False) else 0,
            'rc':    int(rc) if rc else None,
        })
        # Defensive: covers overrides pointing at a carrier created before this
        # immediate-routing fix shipped, or whose dr_rules row was since dropped.
        carrier = db.execute(text(
            "SELECT gwgroupid, name FROM dsip_lcr_carriers WHERE id=:id"
        ), {'id': cid}).fetchone()
        if carrier:
            _ensure_carrier_dr_rule(db, carrier[0], carrier[1])
        db.commit()
        reload_ok, reload_msg = _reload_drouting()
        return jsonify({'success': True, 'drouting_reloaded': reload_ok, 'reload_message': reload_msg})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/overrides/<int:override_id>', methods=['PUT'])
def update_override(override_id):
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        otype = data['override_type'].strip().lower()
        if otype not in ('lrn', 'ocn', 'number', 'ani'):
            return jsonify({'success': False, 'error': 'override_type must be lrn, ocn, number, or ani'}), 400
        rc = data.get('reply_code')
        cid = int(data['carrier_id'])
        db.execute(text(
            "UPDATE dsip_lcr_overrides "
            "SET override_type=:otype, override_value=:oval, carrier_id=:cid, "
            "priority=:pri, description=:desc, enabled=:en, stop_on_failure=:stop, reply_code=:rc "
            "WHERE id=:id"
        ), {
            'otype': otype,
            'oval':  data['override_value'].strip(),
            'cid':   cid,
            'pri':   int(data.get('priority', 0)),
            'desc':  data.get('description', '').strip(),
            'en':    1 if data.get('enabled', True) else 0,
            'stop':  1 if data.get('stop_on_failure', False) else 0,
            'rc':    int(rc) if rc else None,
            'id':    override_id,
        })
        carrier = db.execute(text(
            "SELECT gwgroupid, name FROM dsip_lcr_carriers WHERE id=:id"
        ), {'id': cid}).fetchone()
        if carrier:
            _ensure_carrier_dr_rule(db, carrier[0], carrier[1])
        db.commit()
        reload_ok, reload_msg = _reload_drouting()
        return jsonify({'success': True, 'drouting_reloaded': reload_ok, 'reload_message': reload_msg})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/overrides/<int:override_id>', methods=['DELETE'])
def delete_override(override_id):
    db = DummySession()
    try:
        db = startSession()
        db.execute(text("DELETE FROM dsip_lcr_overrides WHERE id=:id"), {'id': override_id})
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── Carrier Exclusions ────────────────────────────────────────────────────────

@lcr.route('/lcr/exclusions', methods=['GET'])
def get_exclusions():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        rows = db.execute(text(
            "SELECT e.id, e.carrier_id, c.name AS carrier_name, e.ocn, "
            "e.description, e.enabled "
            "FROM dsip_lcr_carrier_exclusions e "
            "JOIN dsip_lcr_carriers c ON c.id = e.carrier_id "
            "ORDER BY c.name, e.ocn"
        )).fetchall()
        result = [
            {
                'id': r[0], 'carrier_id': r[1], 'carrier_name': r[2],
                'ocn': r[3], 'description': r[4], 'enabled': r[5]
            }
            for r in rows
        ]
        return jsonify({'success': True, 'data': result})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/exclusions', methods=['POST'])
def add_exclusion():
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        db.execute(text(
            "INSERT INTO dsip_lcr_carrier_exclusions "
            "(carrier_id, ocn, description, enabled) "
            "VALUES (:cid, :ocn, :desc, :en)"
        ), {
            'cid':  int(data['carrier_id']),
            'ocn':  data['ocn'].strip(),
            'desc': data.get('description', '').strip(),
            'en':   1 if data.get('enabled', True) else 0,
        })
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/exclusions/<int:excl_id>', methods=['PUT'])
def update_exclusion(excl_id):
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        db.execute(text(
            "UPDATE dsip_lcr_carrier_exclusions "
            "SET carrier_id=:cid, ocn=:ocn, description=:desc, enabled=:en "
            "WHERE id=:id"
        ), {
            'cid':  int(data['carrier_id']),
            'ocn':  data['ocn'].strip(),
            'desc': data.get('description', '').strip(),
            'en':   1 if data.get('enabled', True) else 0,
            'id':   excl_id,
        })
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/exclusions/<int:excl_id>', methods=['DELETE'])
def delete_exclusion(excl_id):
    db = DummySession()
    try:
        db = startSession()
        db.execute(text("DELETE FROM dsip_lcr_carrier_exclusions WHERE id=:id"), {'id': excl_id})
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── STIR/SHAKEN Routes ────────────────────────────────────────────────────────
# Per (carrier, destination OCN) cert-lookup profile, rebuilt every 15 min by
# /opt/dsiprouter/scripts/stirshaken_route_monitor.py; the table's DDL lives in
# enhanced_cdr/routes.py _ensure_table() next to dsip_stirshaken_verification.
# Display + manual override only -- nothing here affects call routing.

@lcr.route('/lcr/stirshaken-routes', methods=['GET'])
def get_stirshaken_routes():
    db = DummySession()
    try:
        db = startSession()
        rows = db.execute(text(
            "SELECT p.carrier_id, c.name, p.ocn, oc.company, p.status, p.status_since, "
            "p.override, p.branches, p.hits, p.recent_branches, p.recent_hits, "
            "p.last_hit_at, p.last_anomaly_at, p.top_fetchers, p.updated_at, "
            "p.dest_family, p.dest_status, p.dest_status_since, p.dest_watch, "
            "p.dest_branches, p.dest_hits, p.dest_recent_branches, p.dest_recent_hits, "
            "p.last_dest_missing_at "
            "FROM dsip_stirshaken_route_profile p "
            "LEFT JOIN dsip_lcr_carriers c ON c.id = p.carrier_id "
            "LEFT JOIN (SELECT ocn, MAX(company) AS company FROM dsip_npanxx_carrier "
            "           GROUP BY ocn) oc ON oc.ocn = p.ocn "
            "ORDER BY FIELD(p.dest_status, 'degraded') DESC, "
            "FIELD(p.status, 'degraded', 'whitelisted', 'inconsistent', 'never', 'learning'), "
            "p.branches DESC"
        )).fetchall()

        # Name the usual fetchers: a manual ASN override label beats the
        # automatic ip-api org (same precedence as the Enhanced CDRs badge).
        ips = {f.rsplit(':', 1)[0] for r in rows for f in (r[13] or '').split(',') if f}
        fetcher_names = {}
        if ips:
            ph = ', '.join(f':i{i}' for i in range(len(ips)))
            params = {f'i{i}': ip for i, ip in enumerate(ips)}
            for ip, org, isp in db.execute(text(
                f"SELECT ip_addr, org, isp FROM dsip_ip_intel WHERE ip_addr IN ({ph})"
            ), params).fetchall():
                fetcher_names[ip] = org or isp or ''
            override_rows = db.execute(text(
                "SELECT ip_addr, override FROM dsip_asn_overrides"
            )).fetchall()
            for ip, override in _match_asn_overrides(ips, override_rows).items():
                fetcher_names[ip] = override

        fmt = lambda d: d.strftime('%Y-%m-%d %H:%M') if d else None
        result = [
            {
                'carrier_id': r[0], 'carrier_name': r[1] or f'#{r[0]}', 'ocn': r[2],
                'company': r[3] or '', 'status': r[4], 'status_since': fmt(r[5]),
                'override': r[6], 'branches': r[7], 'hits': r[8],
                'recent_branches': r[9], 'recent_hits': r[10],
                'last_hit_at': fmt(r[11]), 'last_anomaly_at': fmt(r[12]),
                'top_fetchers': r[13] or '', 'updated_at': fmt(r[14]),
                'dest_family': r[15] or '', 'dest_status': r[16], 'dest_status_since': fmt(r[17]),
                'dest_watch': bool(r[18]), 'dest_branches': r[19], 'dest_hits': r[20],
                'dest_recent_branches': r[21], 'dest_recent_hits': r[22],
                'last_dest_missing_at': fmt(r[23]),
            }
            for r in rows
        ]
        return jsonify({'success': True, 'data': result, 'fetcher_names': fetcher_names})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/stirshaken-routes/<int:carrier_id>/<ocn>', methods=['PUT'])
def update_stirshaken_route(carrier_id, ocn):
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        override = data.get('override') or None
        if override not in (None, 'whitelist', 'ignore'):
            return jsonify({'success': False, 'error': 'override must be whitelist, ignore or empty'}), 400
        res = db.execute(text(
            "UPDATE dsip_stirshaken_route_profile SET override=:ov "
            "WHERE carrier_id=:cid AND ocn=:ocn"
        ), {'ov': override, 'cid': carrier_id, 'ocn': ocn})
        db.commit()
        if res.rowcount == 0 and not db.execute(text(
            "SELECT 1 FROM dsip_stirshaken_route_profile WHERE carrier_id=:cid AND ocn=:ocn"
        ), {'cid': carrier_id, 'ocn': ocn}).fetchone():
            return jsonify({'success': False, 'error': 'route not found'}), 404
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── OCN Rates ─────────────────────────────────────────────────────────────────

def _resync_after_ocn_change():
    """
    OCN rates only take effect once dsip_lcr_ocn_routing is (re)built by
    sync_to_kamailio() -- an OCN rate row by itself is invisible to live call
    routing until that runs (same gap as the LCR carrier/override immediate-
    routing fix, but this one can't be a cheap single-row insert: an OCN
    override changes the cheapest-carrier comparison for every prefix that
    carrier participates in, so a full resync is genuinely required for
    correctness). Never let a sync failure block the OCN rate save itself --
    the rate row is still persisted either way; only report whether it's live.
    """
    try:
        resp = sync_to_kamailio()
        data = (resp[0] if isinstance(resp, tuple) else resp).get_json()
        return bool(data.get('success')), data.get('error') or data.get('reload_message')
    except Exception as ex:
        debugException(ex)
        return False, str(ex)


@lcr.route('/lcr/ocn-rates', methods=['GET'])
def get_ocn_rates():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        rows = db.execute(text(
            "SELECT o.id, o.carrier_id, c.name AS carrier_name, o.match_type, o.ocn, o.rate, o.enabled "
            "FROM dsip_lcr_ocn_rates o "
            "JOIN dsip_lcr_carriers c ON c.id = o.carrier_id "
            "ORDER BY c.name, o.match_type, o.ocn"
        )).fetchall()
        result = [
            {
                'id': r[0], 'carrier_id': r[1], 'carrier_name': r[2],
                'match_type': r[3], 'ocn': r[4], 'rate': float(r[5]), 'enabled': r[6]
            }
            for r in rows
        ]
        return jsonify({'success': True, 'data': result})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ocn-rates', methods=['POST'])
def add_ocn_rate():
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        match_type = str(data.get('match_type', 'ocn')).strip().lower()
        if match_type not in ('ocn', 'spid'):
            return jsonify({'success': False, 'error': "match_type must be 'ocn' or 'spid'"}), 400
        db.execute(text(
            "INSERT INTO dsip_lcr_ocn_rates (carrier_id, match_type, ocn, rate, enabled) "
            "VALUES (:cid, :mt, :ocn, :rate, :en)"
        ), {
            'cid':  int(data['carrier_id']),
            'mt':   match_type,
            'ocn':  data['ocn'].strip(),
            'rate': float(data['rate']),
            'en':   1 if data.get('enabled', True) else 0,
        })
        db.commit()
        synced, sync_detail = _resync_after_ocn_change()
        return jsonify({'success': True, 'synced': synced, 'sync_detail': sync_detail})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ocn-rates/<int:rate_id>', methods=['PUT'])
def update_ocn_rate(rate_id):
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        match_type = str(data.get('match_type', 'ocn')).strip().lower()
        if match_type not in ('ocn', 'spid'):
            return jsonify({'success': False, 'error': "match_type must be 'ocn' or 'spid'"}), 400
        db.execute(text(
            "UPDATE dsip_lcr_ocn_rates "
            "SET carrier_id=:cid, match_type=:mt, ocn=:ocn, rate=:rate, enabled=:en "
            "WHERE id=:id"
        ), {
            'cid':  int(data['carrier_id']),
            'mt':   match_type,
            'ocn':  data['ocn'].strip(),
            'rate': float(data['rate']),
            'en':   1 if data.get('enabled', True) else 0,
            'id':   rate_id,
        })
        db.commit()
        synced, sync_detail = _resync_after_ocn_change()
        return jsonify({'success': True, 'synced': synced, 'sync_detail': sync_detail})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/ocn-rates/<int:rate_id>', methods=['DELETE'])
def delete_ocn_rate(rate_id):
    db = DummySession()
    try:
        db = startSession()
        db.execute(text("DELETE FROM dsip_lcr_ocn_rates WHERE id=:id"), {'id': rate_id})
        db.commit()
        synced, sync_detail = _resync_after_ocn_change()
        return jsonify({'success': True, 'synced': synced, 'sync_detail': sync_detail})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── Carrier Quality Flags ─────────────────────────────────────────────────────

@lcr.route('/lcr/quality', methods=['GET'])
def get_quality_flags():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        rows = db.execute(text(
            "SELECT q.id, q.lrn, q.phone_number, q.carrier_id, c.name AS carrier_name, c.gwgroupid, "
            "q.reason_code, q.description, q.call_id, "
            "q.flag_count, q.created_at, q.updated_at, q.enabled, "
            "m.media_ip, "
            "(SELECT a.lcr_ocn FROM acc a WHERE a.lrn = q.lrn AND a.lcr_ocn != '' LIMIT 1) AS ocn "
            "FROM dsip_lcr_carrier_quality q "
            "JOIN dsip_lcr_carriers c ON c.id = q.carrier_id "
            "LEFT JOIN carrier_call_media m ON m.call_uuid = q.call_id "
            # sip_reason_warning/bad_identity_info are purely informational
            # (never block a route -- see LCR_CHECK_CARRIER_VALID's reason_code
            # exclusion and this table's enabled=0 for both) and fire on
            # ordinary carrier-side SIP Reason/Warning headers often enough
            # that a single occurrence is just noise on this list. Once one
            # recurs (flag_count >= 2) on the same number it's worth a human
            # looking at, even though it still never blocks the route.
            "WHERE NOT (q.reason_code IN ('sip_reason_warning', 'bad_identity_info') AND q.flag_count = 1) "
            "ORDER BY q.updated_at DESC"
        )).fetchall()
        result = [
            {
                'id': r[0], 'lrn': r[1], 'phone_number': r[2],
                'carrier_id': r[3], 'carrier_name': r[4], 'gwgroupid': r[5],
                'reason_code': r[6], 'description': r[7], 'call_id': r[8],
                'flag_count': r[9],
                'created_at': r[10].strftime('%Y-%m-%d %H:%M:%S') if r[10] else '',
                'updated_at': r[11].strftime('%Y-%m-%d %H:%M:%S') if r[11] else '',
                'enabled': r[12],
                'media_ip': r[13] or '',
                'ocn': r[14] or '',
            }
            for r in rows
        ]
        return jsonify({'success': True, 'data': result})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/quality', methods=['POST'])
def add_quality_flag():
    """Manual quality flag creation."""
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        data = request.get_json(force=True)
        db.execute(text(
            "INSERT INTO dsip_lcr_carrier_quality "
            "(lrn, carrier_id, reason_code, description, call_id, enabled) "
            "VALUES (:lrn, :cid, :rc, :desc, :ci, :en) "
            "ON DUPLICATE KEY UPDATE "
            "reason_code=:rc, description=:desc, flag_count=flag_count+1, "
            "updated_at=NOW(), call_id=:ci, enabled=:en"
        ), {
            'lrn':  data['lrn'].strip(),
            'cid':  int(data['carrier_id']),
            'rc':   data.get('reason_code', 'manual'),
            'desc': data.get('description', '').strip(),
            'ci':   data.get('call_id', '').strip(),
            'en':   1 if data.get('enabled', True) else 0,
        })
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/quality/<int:qflag_id>', methods=['PUT'])
def update_quality_flag(qflag_id):
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        db.execute(text(
            "UPDATE dsip_lcr_carrier_quality "
            "SET reason_code=:rc, description=:desc, enabled=:en "
            "WHERE id=:id"
        ), {
            'rc':   data.get('reason_code') or 'manual',
            'desc': data.get('description', '').strip(),
            'en':   1 if data.get('enabled', True) else 0,
            'id':   qflag_id,
        })
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/quality/<int:qflag_id>', methods=['DELETE'])
def delete_quality_flag(qflag_id):
    db = DummySession()
    try:
        db = startSession()
        db.execute(text("DELETE FROM dsip_lcr_carrier_quality WHERE id=:id"), {'id': qflag_id})
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/quality/bulk-delete', methods=['POST'])
def bulk_delete_quality_flags():
    """Delete multiple quality flags by ID."""
    db = DummySession()
    try:
        db = startSession()
        data = request.get_json(force=True)
        ids = [int(i) for i in data.get('ids', []) if str(i).isdigit()]
        if not ids:
            return jsonify({'success': False, 'error': 'No valid IDs provided'}), 400
        db.execute(
            text("DELETE FROM dsip_lcr_carrier_quality WHERE id IN :ids"),
            {'ids': tuple(ids)}
        )
        db.commit()
        return jsonify({'success': True, 'deleted': len(ids)})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/quality/bulk-archive', methods=['POST'])
def bulk_archive_quality_flags():
    """Move quality flags to the archive table, preserving updated_at."""
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        data = request.get_json(force=True)
        ids = [int(i) for i in data.get('ids', []) if str(i).isdigit()]
        if not ids:
            return jsonify({'success': False, 'error': 'No valid IDs provided'}), 400
        db.execute(
            text(
                "INSERT INTO dsip_lcr_carrier_quality_archive "
                "  (original_id, lrn, phone_number, carrier_id, reason_code, "
                "   description, call_id, flag_count, created_at, updated_at, enabled, "
                "   media_ip, advertised_ip, actual_ip) "
                "SELECT id, lrn, phone_number, carrier_id, reason_code, "
                "       description, call_id, flag_count, created_at, updated_at, enabled, "
                "       media_ip, advertised_ip, actual_ip "
                "FROM dsip_lcr_carrier_quality WHERE id IN :ids"
            ),
            {'ids': tuple(ids)}
        )
        db.execute(
            text("DELETE FROM dsip_lcr_carrier_quality WHERE id IN :ids"),
            {'ids': tuple(ids)}
        )
        db.commit()
        return jsonify({'success': True, 'archived': len(ids)})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/quality/archive', methods=['GET'])
def get_archived_quality_flags():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        rows = db.execute(text(
            "SELECT a.id, a.original_id, a.lrn, a.phone_number, a.carrier_id, "
            "c.name AS carrier_name, c.gwgroupid, "
            "a.reason_code, a.description, a.call_id, "
            "a.flag_count, a.created_at, a.updated_at, a.enabled, a.archived_at, "
            "m.media_ip, "
            "(SELECT acc.lcr_ocn FROM acc acc WHERE acc.lrn = a.lrn AND acc.lcr_ocn != '' LIMIT 1) AS ocn "
            "FROM dsip_lcr_carrier_quality_archive a "
            "JOIN dsip_lcr_carriers c ON c.id = a.carrier_id "
            "LEFT JOIN carrier_call_media m ON m.call_uuid = a.call_id "
            "ORDER BY a.archived_at DESC"
        )).fetchall()
        result = [
            {
                'id': r[0], 'original_id': r[1], 'lrn': r[2], 'phone_number': r[3],
                'carrier_id': r[4], 'carrier_name': r[5], 'gwgroupid': r[6],
                'reason_code': r[7], 'description': r[8], 'call_id': r[9],
                'flag_count': r[10],
                'created_at':  r[11].strftime('%Y-%m-%d %H:%M:%S') if r[11] else '',
                'updated_at':  r[12].strftime('%Y-%m-%d %H:%M:%S') if r[12] else '',
                'enabled':     r[13],
                'archived_at': r[14].strftime('%Y-%m-%d %H:%M:%S') if r[14] else '',
                'media_ip': r[15] or '',
                'ocn': r[16] or '',
            }
            for r in rows
        ]
        return jsonify({'success': True, 'data': result})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/quality/analyze', methods=['POST'])
def analyze_quality_flags():
    """
    Batch quality analysis: computes asr_degradation and pdd_regression flags
    by comparing the last 24 hours of CDR data against a 30-day baseline.

    asr_degradation: carrier+NPANXX pairs where current 24h ASR < 30%
                     and >= 20 call attempts (statistically significant).
    pdd_regression:  carriers where current 24h avg PDD > 2× the 30-day baseline,
                     requiring at least 10 calls in the current window and a
                     non-zero baseline.

    Flags are upserted into dsip_lcr_carrier_quality using a synthetic LRN:
      - asr_degradation: "+1{npanxx}0000"  (formats as (NPA) NXX-0000 in the UI)
      - pdd_regression:  "+10000000000"    (carrier-wide sentinel; (000) 000-0000)

    Returns a summary of flagged items.
    """
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Unauthorized'}), 401

    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)

        flagged = {'asr_degradation': [], 'pdd_regression': []}

        # ── asr_degradation ──────────────────────────────────────────────────
        # For each (carrier, NPANXX), compute 24h ASR and flag if < 30% with >= 20 attempts.
        # NPANXX is derived from the LRN column in cdrs (same logic as carrier_stats).
        asr_rows = db.execute(text("""
            SELECT
                c.lcr_carrier                                                   AS carrier_name,
                lc.id                                                           AS carrier_id,
                CASE
                    WHEN c.lrn LIKE '+1%'  THEN SUBSTRING(c.lrn, 3, 6)
                    WHEN c.lrn LIKE '1%'   THEN SUBSTRING(c.lrn, 2, 6)
                    WHEN LENGTH(c.lrn) >= 6 THEN LEFT(c.lrn, 6)
                    ELSE NULL
                END                                                             AS npanxx,
                COUNT(*)                                                        AS total_calls,
                SUM(CASE WHEN c.duration > 0 THEN 1 ELSE 0 END)               AS answered
            FROM cdrs c
            JOIN dsip_lcr_carriers lc ON lc.name = c.lcr_carrier AND lc.enabled = 1
            WHERE c.call_start_time >= NOW() - INTERVAL 24 HOUR
              AND c.lcr_carrier IS NOT NULL AND c.lcr_carrier != ''
            GROUP BY carrier_name, carrier_id, npanxx
            HAVING total_calls >= 20
               AND (answered / total_calls) < 0.30
        """)).fetchall()

        for row in asr_rows:
            carrier_name, carrier_id, npanxx, total_calls, answered = (
                row[0], row[1], row[2], int(row[3]), int(row[4])
            )
            if not npanxx or not carrier_id:
                continue
            asr_pct = round(100.0 * answered / total_calls, 1) if total_calls else 0
            synthetic_lrn = '+1' + npanxx + '0000'
            desc = (
                f'ASR {asr_pct}% ({answered}/{total_calls} calls) in NPANXX {npanxx} '
                f'over last 24h'
            )
            db.execute(text(
                "INSERT INTO dsip_lcr_carrier_quality "
                "(lrn, carrier_id, reason_code, description, call_id, flag_count, enabled) "
                "VALUES (:lrn, :cid, 'asr_degradation', :desc, '', 1, 1) "
                "ON DUPLICATE KEY UPDATE "
                "reason_code='asr_degradation', description=:desc, "
                "flag_count=flag_count+1, updated_at=NOW(), enabled=1"
            ), {'lrn': synthetic_lrn, 'cid': carrier_id, 'desc': desc})
            flagged['asr_degradation'].append({
                'carrier': carrier_name, 'npanxx': npanxx,
                'asr_pct': asr_pct, 'total_calls': total_calls
            })

        # ── pdd_regression ───────────────────────────────────────────────────
        # Per carrier: compare current 24h avg PDD against 30-day baseline.
        # Flag when current > 2× baseline AND absolute avg PDD >= 10s,
        # with >= 10 calls in current window.
        pdd_rows = db.execute(text("""
            SELECT
                c.lcr_carrier                                                   AS carrier_name,
                lc.id                                                           AS carrier_id,
                AVG(NULLIF(c.pdd, 0))                                          AS avg_pdd_24h,
                COUNT(CASE WHEN c.pdd > 0 THEN 1 END)                         AS pdd_calls_24h,
                (
                    SELECT AVG(NULLIF(c2.pdd, 0))
                    FROM cdrs c2
                    WHERE c2.lcr_carrier = c.lcr_carrier
                      AND c2.call_start_time >= NOW() - INTERVAL 30 DAY
                      AND c2.call_start_time <  NOW() - INTERVAL 24 HOUR
                      AND c2.pdd > 0
                )                                                               AS avg_pdd_baseline
            FROM cdrs c
            JOIN dsip_lcr_carriers lc ON lc.name = c.lcr_carrier AND lc.enabled = 1
            WHERE c.call_start_time >= NOW() - INTERVAL 24 HOUR
              AND c.lcr_carrier IS NOT NULL AND c.lcr_carrier != ''
              AND c.pdd > 0
            GROUP BY carrier_name, carrier_id
            HAVING pdd_calls_24h >= 10
               AND avg_pdd_24h IS NOT NULL
               AND avg_pdd_baseline IS NOT NULL
               AND avg_pdd_24h >= 10
               AND avg_pdd_24h > (avg_pdd_baseline * 2)
        """)).fetchall()

        for row in pdd_rows:
            carrier_name, carrier_id = row[0], row[1]
            avg_pdd_24h = round(float(row[2]), 2) if row[2] is not None else 0
            avg_pdd_baseline = round(float(row[4]), 2) if row[4] is not None else 0
            if not carrier_id:
                continue
            desc = (
                f'Avg PDD {avg_pdd_24h}s over last 24h vs {avg_pdd_baseline}s '
                f'30-day baseline ({round(avg_pdd_24h/avg_pdd_baseline, 1)}× regression)'
                if avg_pdd_baseline else f'Avg PDD {avg_pdd_24h}s (no baseline)'
            )
            synthetic_lrn = '+10000000000'
            db.execute(text(
                "INSERT INTO dsip_lcr_carrier_quality "
                "(lrn, carrier_id, reason_code, description, call_id, flag_count, enabled) "
                "VALUES (:lrn, :cid, 'pdd_regression', :desc, '', 1, 1) "
                "ON DUPLICATE KEY UPDATE "
                "reason_code='pdd_regression', description=:desc, "
                "flag_count=flag_count+1, updated_at=NOW(), enabled=1"
            ), {'lrn': synthetic_lrn, 'cid': carrier_id, 'desc': desc})
            flagged['pdd_regression'].append({
                'carrier': carrier_name,
                'avg_pdd_24h': avg_pdd_24h,
                'avg_pdd_baseline': avg_pdd_baseline
            })

        db.commit()
        total = len(flagged['asr_degradation']) + len(flagged['pdd_regression'])
        return jsonify({'success': True, 'flagged': flagged, 'total': total})

    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── Settings ─────────────────────────────────────────────────────────────────

@lcr.route('/lcr/settings', methods=['GET'])
def get_lcr_settings():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        data = _get_settings(db)
        # the LRN API key is a billable credential: dsip_admin only
        if not sessionHasRole(ADMIN_ROLES) and data.get('lrn_api_key'):
            data['lrn_api_key'] = ''
            data['lrn_api_key_set'] = True
        return jsonify({'success': True, 'data': data})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@lcr.route('/lcr/settings', methods=['POST'])
def save_lcr_settings():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        data = request.get_json(force=True)
        if data.get('lrn_api_url'):
            try:
                data['lrn_api_url'] = _https_url(data['lrn_api_url'])
            except ValueError as ex:
                return jsonify({'success': False, 'error': str(ex)}), 400
        for key in ('lrn_api_url', 'lrn_api_key', 'lrn_enabled', 'lrn_cache_ttl'):
            # non-admins never see the key, so an empty value keeps the stored
            # one; only dsip_admin may change it
            # the key and the URL it is sent to are dsip_admin only: an
            # engineer who could repoint the URL would receive the key
            if key in ('lrn_api_key', 'lrn_api_url') and not sessionHasRole(ADMIN_ROLES):
                continue
            if key == 'lrn_api_key' and not data.get(key) and not data.get('clear_lrn_api_key'):
                continue
            if key in data:
                db.execute(text(
                    "INSERT INTO dsip_lcr_settings (setting_key, setting_value) "
                    "VALUES (:k, :v) ON DUPLICATE KEY UPDATE setting_value=:v"
                ), {'k': key, 'v': str(data[key])})
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── LRN Test Lookup ──────────────────────────────────────────────────────────

@lcr.route('/lcr/lrn_lookup', methods=['GET'])
def lrn_lookup():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        s       = _get_settings(db)
        api_url = s.get('lrn_api_url', '')
        api_key = s.get('lrn_api_key', '')
        number  = request.args.get('number', '').strip()
        ani     = request.args.get('ani', number).strip()

        if not api_url or not api_key:
            return jsonify({'success': False, 'error': 'LRN API URL and key not configured'}), 400
        if not number:
            return jsonify({'success': False, 'error': 'number parameter required'}), 400

        return jsonify({'success': True, 'data': _lrn_lookup(number, ani, api_url, api_key)})
    except LrnApiError as ex:
        return jsonify({'success': False, 'error': str(ex)}), 502
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── Cost Lookup (UI) ─────────────────────────────────────────────────────────

@lcr.route('/lcr/cost', methods=['GET'])
def lcr_cost():
    """
    Return the full carrier failover chain for a given phone number.
    Optionally performs an LNP dip (if configured) to use the LRN for prefix matching.

    Query params:
      number  - destination number (E.164, 11-digit, or 10-digit)

    Response JSON:
      { success, data: { dialed, lrn, lrn_source, override, winner, all_carriers } }
    """
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)

        number = request.args.get('number', '').strip()
        ani    = request.args.get('ani', '').strip()
        if not number:
            return jsonify({'success': False, 'error': 'number parameter required'}), 400

        def _to_e164(n):
            d = re.sub(r'\D', '', n)
            if len(d) == 10:
                return '+1' + d
            elif len(d) == 11 and d[0] == '1':
                return '+' + d
            elif len(d) > 11:
                return '+' + d
            return None

        e164 = _to_e164(number)
        if not e164:
            return jsonify({'success': False, 'error': f'Cannot normalize number: {number}'}), 400

        ani_e164 = _to_e164(ani) if ani else None

        # Optional LNP dip
        s = _get_settings(db)
        lrn_e164 = None
        lrn_source = 'none'

        recipient_ocn     = None   # OCN of the terminating carrier (from LNP)
        recipient_carrier = None   # Carrier name from LNP (may not be available)

        if s.get('lrn_enabled') in ('1', 'true', True):
            api_url = s.get('lrn_api_url', '')
            api_key = s.get('lrn_api_key', '')
            if api_url and api_key:
                try:
                    lrn_data = _lrn_lookup(e164, e164, api_url, api_key)
                    raw_lrn = str(lrn_data.get('lrn', '') or '').strip()
                    lrn_digits = re.sub(r'\D', '', raw_lrn)
                    if len(lrn_digits) == 10:
                        lrn_e164 = '+1' + lrn_digits
                    elif len(lrn_digits) == 11:
                        lrn_e164 = '+' + lrn_digits
                    if lrn_e164:
                        lrn_source = 'api'
                    # Extract OCN and carrier name; field names vary by LNP provider
                    raw_ocn = str(lrn_data.get('ocn', '') or '').strip()
                    if raw_ocn:
                        recipient_ocn = raw_ocn
                    for field in ('lec', 'carrier_name', 'company', 'carrier', 'spid_name', 'entity_name'):
                        val = str(lrn_data.get(field, '') or '').strip()
                        if val:
                            recipient_carrier = val
                            break
                except Exception:
                    pass  # LNP dip failed; continue without LRN

        # Use LRN (if available) for prefix matching, fall back to dialed number
        route_e164 = lrn_e164 or e164
        rn_digits = route_e164.lstrip('+')   # e.g. "18185550100"
        pfx7 = rn_digits[:7]                 # e.g. "1818555"
        pfx4 = rn_digits[:4]                 # e.g. "1818"
        pfx1 = rn_digits[:1]                 # "1"

        # 1. Overrides (number -> lrn), checked before rate deck
        override_result = None
        number_bare = e164.lstrip('+')
        lrn_bare    = lrn_e164.lstrip('+') if lrn_e164 else ''

        ocn_bare = str(recipient_ocn).strip() if recipient_ocn else ''
        for otype, oval in [('number', number_bare), ('lrn', lrn_bare), ('ocn', ocn_bare)]:
            if not oval:
                continue
            row = db.execute(text(
                "SELECT o.carrier_id, c.name, c.gwgroupid "
                "FROM dsip_lcr_overrides o "
                "JOIN dsip_lcr_carriers c ON c.id = o.carrier_id "
                "WHERE o.override_type=:t AND o.override_value=:v AND o.enabled=1 AND c.enabled=1 "
                "ORDER BY o.priority DESC LIMIT 1"
            ), {'t': otype, 'v': oval}).fetchone()
            if row:
                override_result = {
                    'carrier': row[1], 'gwgroupid': row[2],
                    'override_type': otype, 'override_value': oval
                }
                break

        # Determine intrastate flag: compare NPA (digits 2-4 of 11-digit number) of dest vs ANI.
        # LRN/dest is always E.164 (+1NPA...), ANI may be 10-digit or 11-digit.
        dest_npa = rn_digits[1:4]  # chars 2-4 of "1NPAXXXXXXX" -> NPA
        if ani_e164:
            ani_digits = ani_e164.lstrip('+')
            ani_npa = ani_digits[1:4] if len(ani_digits) == 11 else ani_digits[0:3]
            intrastate = (dest_npa == ani_npa)
        else:
            intrastate = None  # unknown - show both rates

        # 2. Per-carrier COALESCE(7-digit, 4-digit, 1-digit) rate lookup - return both rates
        carrier_rows = db.execute(text("""
            SELECT c.id, c.name, c.gwgroupid, c.priority,
                   COALESCE(r7.inter_rate, r4.inter_rate, r1.inter_rate) AS inter_rate,
                   COALESCE(r7.intra_rate, r4.intra_rate, r1.intra_rate) AS intra_rate,
                   CASE
                       WHEN r7.inter_rate IS NOT NULL THEN :pfx7
                       WHEN r4.inter_rate IS NOT NULL THEN :pfx4
                       WHEN r1.inter_rate IS NOT NULL THEN :pfx1
                   END AS matched_prefix
            FROM dsip_lcr_carriers c
            LEFT JOIN dsip_lcr_ratedeck r7
                ON r7.carrier_id = c.id AND r7.dest_code = :pfx7
                AND LENGTH(r7.dest_code) = 7 AND r7.enabled = 1
            LEFT JOIN dsip_lcr_ratedeck r4
                ON r4.carrier_id = c.id AND r4.dest_code = :pfx4
                AND LENGTH(r4.dest_code) = 4 AND r4.enabled = 1
            LEFT JOIN dsip_lcr_ratedeck r1
                ON r1.carrier_id = c.id AND r1.dest_code = :pfx1
                AND LENGTH(r1.dest_code) = 1 AND r1.enabled = 1
            WHERE c.enabled = 1
            ORDER BY inter_rate ASC, c.priority DESC, c.id ASC
        """), {'pfx7': pfx7, 'pfx4': pfx4, 'pfx1': pfx1}).fetchall()

        # Carrier IDs excluded for this OCN (if OCN known)
        excl_carrier_ids = set()
        ocn_rate_by_carrier_id = {}
        if recipient_ocn:
            ocn_str = str(recipient_ocn).strip()
            excl_rows = db.execute(text(
                "SELECT carrier_id FROM dsip_lcr_carrier_exclusions WHERE ocn=:ocn AND enabled=1"
            ), {'ocn': ocn_str}).fetchall()
            excl_carrier_ids = {r[0] for r in excl_rows}
            ocn_rate_rows = db.execute(text(
                "SELECT carrier_id, rate FROM dsip_lcr_ocn_rates WHERE ocn=:ocn AND enabled=1 AND match_type='ocn'"
            ), {'ocn': ocn_str}).fetchall()
            ocn_rate_by_carrier_id = {r[0]: float(r[1]) for r in ocn_rate_rows}

        # Carrier IDs with active quality flags for this LRN
        quality_carrier_ids = set()
        route_bare = route_e164.lstrip('+')
        quality_rows = db.execute(text(
            "SELECT carrier_id FROM dsip_lcr_carrier_quality WHERE lrn=:lrn AND enabled=1"
        ), {'lrn': route_bare}).fetchall()
        quality_carrier_ids = {r[0] for r in quality_rows}

        all_carriers = []
        for row in carrier_rows:
            _cid, cname, gwgroupid, _priority, inter_rate, intra_rate, matched_prefix = row
            if inter_rate is None:
                continue
            ocn_override = ocn_rate_by_carrier_id.get(_cid)
            if ocn_override is not None:
                inter_rate   = ocn_override
                intra_rate   = ocn_override
                matched_prefix = f'OCN:{recipient_ocn}'
            # Determine the applicable rate based on intrastate flag
            if intrastate is True:
                applicable_rate = float(intra_rate) if intra_rate is not None else float(inter_rate)
            elif intrastate is False:
                applicable_rate = float(inter_rate)
            else:
                applicable_rate = float(inter_rate)  # default sort by inter when ANI unknown
            all_carriers.append({
                'carrier':        cname,
                'gwgroupid':      gwgroupid,
                'rate':           applicable_rate,
                'inter_rate':     float(inter_rate),
                'intra_rate':     float(intra_rate) if intra_rate is not None else None,
                'dest_code':      matched_prefix,
                'intrastate':     intrastate,
                'excluded':       _cid in excl_carrier_ids,
                'quality_flagged': _cid in quality_carrier_ids,
            })
        # Re-sort by applicable rate (inter was used for initial SQL sort; intra may differ)
        all_carriers.sort(key=lambda c: c['rate'])

        winner = None
        if override_result:
            winner = {
                'carrier':   override_result['carrier'],
                'gwgroupid': override_result['gwgroupid'],
                'rate':      None,
                'dest_code': None,
                'source':    f"override:{override_result['override_type']}"
            }
        elif all_carriers:
            winner = dict(all_carriers[0], source='ratedeck')

        return jsonify({
            'success': True,
            'data': {
                'dialed':             e164,
                'ani':                ani_e164,
                'intrastate':         intrastate,
                'lrn':                lrn_e164,
                'lrn_source':         lrn_source,
                'route_number':       route_e164,
                'recipient_ocn':      recipient_ocn,
                'recipient_carrier':  recipient_carrier,
                'override':           override_result,
                'winner':             winner,
                'all_carriers':       all_carriers
            }
        })

    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── LCR Decision Lookup (Kamailio HTTP fetch) ────────────────────────────────

@lcr.route('/lcr/route', methods=['GET'])
def lcr_route():
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)

        did        = request.args.get('did', '').strip().lstrip('+').lstrip('1')
        lrn        = request.args.get('lrn', '').strip()
        ocn        = request.args.get('ocn', '').strip()
        interstate = request.args.get('interstate', '1') == '1'

        # 1. Overrides (number -> ocn -> lrn)
        for otype, oval in [('number', did), ('ocn', ocn), ('lrn', lrn)]:
            if not oval:
                continue
            row = db.execute(text(
                "SELECT o.carrier_id, c.name, c.gwgroupid "
                "FROM dsip_lcr_overrides o "
                "JOIN dsip_lcr_carriers c ON c.id = o.carrier_id "
                "WHERE o.override_type=:t AND o.override_value=:v AND o.enabled=1 AND c.enabled=1 "
                "ORDER BY o.priority DESC LIMIT 1"
            ), {'t': otype, 'v': oval}).fetchone()
            if row:
                return jsonify({'gwgroupid': row[2], 'carrier': row[1], 'rate': 0.0,
                                'source': f'override:{otype}'})

        # 2. Rate deck - longest prefix match
        candidates = ['1' + did[:n] for n in range(min(6, len(did)), 0, -1)] + \
                     [did[:n] for n in range(min(7, len(did)), 0, -1)]
        rate_col = 'inter_rate' if interstate else 'intra_rate'

        for dc in candidates:
            row = db.execute(text(
                f"SELECT r.carrier_id, c.name, c.gwgroupid, r.{rate_col} "
                "FROM dsip_lcr_ratedeck r "
                "JOIN dsip_lcr_carriers c ON c.id = r.carrier_id "
                f"WHERE r.dest_code=:dc AND r.enabled=1 AND c.enabled=1 "
                f"ORDER BY r.{rate_col} ASC, c.priority DESC LIMIT 1"
            ), {'dc': dc}).fetchone()
            if row:
                return jsonify({'gwgroupid': row[2], 'carrier': row[1],
                                'rate': float(row[3]), 'source': 'ratedeck'})

        return jsonify({'error': 'no route'}), 404

    except Exception as ex:
        debugException(ex)
        return jsonify({'error': str(ex)}), 500
    finally:
        db.close()


# ── Sync to Kamailio ─────────────────────────────────────────────────────────

@lcr.route('/lcr/sync', methods=['POST'])
def sync_to_kamailio():
    """
    Aggregate rate deck to NPA level (~4-digit prefixes), populate the dsip_lcr
    htable used by Kamailio WITH_LCR, create per-carrier dr_rules entries in the
    10000+ groupid range (one per unique cheapest-carrier), then reload the htable.

    The htable iterator in kamailio.cfg is O(n) per call, so we aggregate all
    7-digit NPA+NXX prefixes up to their 4-digit NPA (e.g. 1207763->1207) to keep
    the htable small (~400-500 entries) while still giving per-area-code LCR.
    """
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)

        # 1. Load enabled carriers, ordered by priority (determines failover chain)
        carrier_rows = db.execute(text(
            "SELECT id, name, gwgroupid, priority FROM dsip_lcr_carriers "
            "WHERE enabled=1 ORDER BY priority DESC, id ASC"
        )).fetchall()

        if not carrier_rows:
            return jsonify({'success': False, 'error': 'No enabled LCR carriers configured'}), 400

        # index: carrier_id -> (id, name, gwgroupid, priority)
        carrier_map = {c[0]: c for c in carrier_rows}

        # 2. Resolve each carrier's actual gateway IDs from dr_gw_lists.
        #    The drouting module requires a SINGLE #N reference per dr_rules.gwlist -
        #    it cannot handle comma-separated #N1,#N2,#N3.  We therefore build
        #    combined dr_gw_lists entries that contain the raw gateway IDs in the
        #    desired failover order, then point dr_rules at a single #N.
        gw_rows = db.execute(text(
            "SELECT id, gwlist FROM dr_gw_lists WHERE id IN :ids"
        ), {'ids': tuple(c[2] for c in carrier_rows)}).fetchall()
        # gwgroupid -> first gateway ID string (most carrier groups have exactly one gw)
        gw_by_group = {r[0]: r[1].split(',')[0].strip() for r in gw_rows}

        def build_gwid_list(winner_cid, failover_cids):
            """Return comma-separated gateway IDs: winner first, then failover in given order."""
            ids = [gw_by_group[carrier_map[winner_cid][2]]]
            for cid in failover_cids:
                gwg = carrier_map[cid][2]
                if gwg in gw_by_group:
                    ids.append(gw_by_group[gwg])
            return ','.join(ids)

        # 3. NPA-level base routing: for each 4-digit prefix in any carrier's rate deck,
        #    find each carrier's applicable rate using their own longest-prefix match
        #    (4-digit entry first, then 1-digit fallback).  Pick the cheapest carrier.
        #    This is correct per-carrier longest-prefix comparison, not AVG aggregation.
        npa_rows = db.execute(text("""
            SELECT npa.npa_prefix, c.id AS carrier_id,
                   COALESCE(r4.inter_rate, r1.inter_rate) AS applicable_rate,
                   COALESCE(r4.intra_rate, r1.intra_rate, r4.inter_rate, r1.inter_rate) AS applicable_intra_rate,
                   c.priority
            FROM (
                SELECT DISTINCT
                    CASE WHEN LENGTH(dest_code) >= 4 THEN LEFT(dest_code, 4)
                         ELSE dest_code END AS npa_prefix
                FROM dsip_lcr_ratedeck WHERE enabled = 1
            ) npa
            CROSS JOIN dsip_lcr_carriers c
            LEFT JOIN dsip_lcr_ratedeck r4
                ON r4.carrier_id = c.id
                AND r4.dest_code = npa.npa_prefix
                AND LENGTH(r4.dest_code) = 4
                AND r4.enabled = 1
            LEFT JOIN dsip_lcr_ratedeck r1
                ON r1.carrier_id = c.id
                AND r1.dest_code = LEFT(npa.npa_prefix, 1)
                AND LENGTH(r1.dest_code) = 1
                AND r1.enabled = 1
            WHERE c.enabled = 1
              AND COALESCE(r4.inter_rate, r1.inter_rate) IS NOT NULL
            ORDER BY npa.npa_prefix ASC, applicable_rate ASC, c.priority DESC, c.id ASC
        """)).fetchall()

        if not npa_rows:
            return jsonify({'success': False, 'error': 'No enabled rate deck entries found'}), 400

        # Pick cheapest carrier per NPA prefix (first row per prefix after ordering)
        prefix_carrier    = {}   # 4-digit NPA prefix -> carrier_id
        prefix_rate       = {}   # 4-digit NPA prefix -> winning inter_rate (Decimal)
        prefix_intra_rate = {}   # 4-digit NPA prefix -> winning intra_rate (Decimal)
        for row in npa_rows:
            prefix = row[0]
            if prefix not in prefix_carrier:
                prefix_carrier[prefix]    = row[1]   # carrier_id
                prefix_rate[prefix]       = row[2]   # inter_rate
                prefix_intra_rate[prefix] = row[3]   # intra_rate

        # 3b. NXX-level exceptions: for each 7-digit NXX in any carrier's rate deck,
        #     find each carrier's applicable rate using their own longest-prefix match
        #     (7-digit first, then 4-digit, then 1-digit fallback).
        #
        #     Ordering: pure rate ascending — cheapest effective rate wins regardless of
        #     whether the rate came from a 7-digit NXX entry or a catch-all.  OCN-based
        #     routing (dsip_lcr_ocn_routing) handles carriers that are more expensive for
        #     specific OCNs, so there is no longer a reason to penalise catch-all rates
        #     during winner selection.
        # NOTE: this is a CROSS JOIN of every distinct 7-digit prefix against every
        # enabled carrier (229k distinct NXXes x 6 carriers = ~1.4M combinations on
        # this box). Pulling that many rows into Python via fetchall() OOM-killed the
        # whole dsiprouter process once a 6th carrier's ratedeck pushed the row count
        # up (2.28GB RSS on a 5.8GB host). The per-carrier longest-prefix comparison
        # still has to run at that cardinality, but MySQL can do it and hand back one
        # GROUP_CONCAT'd row per prefix instead of one row per (prefix, carrier) pair -
        # with only 6 carriers the concat string per row is tiny (well under
        # group_concat_max_len), so the result set shrinks by ~6x and Python only ever
        # holds one row list of ~229k short strings instead of ~1.4M typed Row objects.
        nxx_rows = db.execute(text("""
            SELECT t.dest_code,
                   GROUP_CONCAT(
                       t.carrier_id, ':', CAST(t.applicable_rate AS CHAR),
                       ':', CAST(t.applicable_intra_rate AS CHAR)
                       ORDER BY t.applicable_rate ASC, t.priority DESC, t.carrier_id ASC
                       SEPARATOR '|'
                   ) AS carrier_chain
            FROM (
                SELECT nxx.dest_code, c.id AS carrier_id,
                       COALESCE(r7.inter_rate, r4.inter_rate, r1.inter_rate) AS applicable_rate,
                       COALESCE(r7.intra_rate, r4.intra_rate, r1.intra_rate,
                                r7.inter_rate, r4.inter_rate, r1.inter_rate) AS applicable_intra_rate,
                       c.priority
                FROM (
                    SELECT DISTINCT dest_code FROM dsip_lcr_ratedeck
                    WHERE LENGTH(dest_code) = 7 AND enabled = 1
                ) nxx
                CROSS JOIN dsip_lcr_carriers c
                LEFT JOIN dsip_lcr_ratedeck r7
                    ON r7.carrier_id = c.id
                    AND r7.dest_code = nxx.dest_code
                    AND LENGTH(r7.dest_code) = 7
                    AND r7.enabled = 1
                LEFT JOIN dsip_lcr_ratedeck r4
                    ON r4.carrier_id = c.id
                    AND r4.dest_code = LEFT(nxx.dest_code, 4)
                    AND LENGTH(r4.dest_code) = 4
                    AND r4.enabled = 1
                LEFT JOIN dsip_lcr_ratedeck r1
                    ON r1.carrier_id = c.id
                    AND r1.dest_code = LEFT(nxx.dest_code, 1)
                    AND LENGTH(r1.dest_code) = 1
                    AND r1.enabled = 1
                WHERE c.enabled = 1
                  AND COALESCE(r7.inter_rate, r4.inter_rate, r1.inter_rate) IS NOT NULL
            ) t
            GROUP BY t.dest_code
        """)).fetchall()

        nxx_winner     = {}   # 7-digit dest_code -> carrier_id (cheapest per NXX)
        nxx_rate       = {}   # 7-digit dest_code -> winning inter_rate (float)
        nxx_intra_rate = {}   # 7-digit dest_code -> winning intra_rate (float)
        # Build per-prefix rate lookups for failover ordering (pure rate ASC).
        nxx_failover_rates = {}   # nxx -> [(rate, cid), ...] sorted rate ASC
        for dc, chain in nxx_rows:
            pairs = []
            for item in chain.split('|'):
                cid_str, rate_str, intra_str = item.split(':')
                pairs.append((int(cid_str), float(rate_str), float(intra_str)))
            winner_cid, winner_rate, winner_intra = pairs[0]
            nxx_winner[dc]     = winner_cid
            nxx_rate[dc]       = winner_rate
            nxx_intra_rate[dc] = winner_intra
            nxx_failover_rates[dc] = sorted(
                ((rate, cid) for cid, rate, _intra in pairs),
                key=lambda x: (x[0], x[1])
            )

        npa_failover_rates = {}   # npa -> [(rate, cid), ...] sorted rate ASC
        for row in npa_rows:
            npa, cid, inter_rate = row[0], row[1], row[2]
            if inter_rate is not None:
                npa_failover_rates.setdefault(npa, []).append((float(inter_rate), cid))
        for npa in npa_failover_rates:
            npa_failover_rates[npa].sort(key=lambda x: (x[0], x[1]))

        # All carrier IDs in default order (priority DESC, id ASC) — used as tiebreaker
        # for carriers that have no rate for a given prefix.
        _all_cids_ordered = tuple(c[0] for c in carrier_rows)

        def get_failover(rate_pairs, winner_cid):
            """Rate-ordered failover tuple: carriers with a rate come first (cheapest
            to most expensive), then carriers without a rate for this prefix in default
            carrier order.  Winner is excluded."""
            with_rate = [(r, c) for r, c in rate_pairs if c != winner_cid]
            with_rate.sort(key=lambda x: (x[0], x[1]))
            with_rate_cids = {c for _, c in with_rate}
            no_rate = [c for c in _all_cids_ordered
                       if c != winner_cid and c not in with_rate_cids]
            return tuple(c for _, c in with_rate) + tuple(no_rate)

        nxx_exceptions = {}   # 7-digit NXX -> carrier_id (winner or failover chain differs from NPA)
        for nxx, cid in nxx_winner.items():
            npa = nxx[:4]
            npa_cid = prefix_carrier.get(npa)
            if npa_cid != cid:
                nxx_exceptions[nxx] = cid
                continue
            # Winner matches the NPA winner, but the chain behind it can still be wrong:
            # a carrier with only a granular NXX-level rate (no 4-digit/1-digit catch-all)
            # is invisible to the NPA-level computation and gets pushed to the back of the
            # failover order in default carrier-id order, even when its real per-NXX rate
            # would place it ahead of a catch-all-only competitor. Create an override
            # whenever the NXX-level chain diverges from the NPA-level one.
            nxx_fo = get_failover(nxx_failover_rates.get(nxx, []), cid)
            npa_fo = get_failover(npa_failover_rates.get(npa, []), npa_cid) if npa_cid is not None else tuple()
            if nxx_fo != npa_fo:
                nxx_exceptions[nxx] = cid

        # 4. Create/replace LCR infrastructure.
        #    One (dr_gw_lists + dr_rules) per unique (winner_cid, failover_order) pair.
        #    Different NXXes with the same winner but different rate structures get
        #    different DR groups so their failover chains are independently rate-optimal.
        #    groupid range 50001-59999: invisible to the dSIPRouter Outbound Routes UI.
        #    The whole range is cleared, so groups a sync numbered past 50999 do not
        #    outlive it; 60000+ belongs to _ensure_carrier_dr_rule() and is kept.
        db.execute(text("DELETE FROM dr_gw_lists WHERE description LIKE 'lcr_sync:%'"))
        db.execute(text(
            "DELETE FROM dr_rules "
            "WHERE CAST(groupid AS UNSIGNED) >= 50000 "
            "AND CAST(groupid AS UNSIGNED) < 60000"
        ))

        # Default outbound carrier = cheapest 1-digit catch-all (independent of priority).
        _one_digit = db.execute(text(
            "SELECT carrier_id FROM dsip_lcr_ratedeck "
            "WHERE LENGTH(dest_code)=1 AND enabled=1 "
            "ORDER BY inter_rate ASC, carrier_id ASC LIMIT 1"
        )).fetchone()
        default_cid = _one_digit[0] if _one_digit else carrier_rows[0][0]

        dr_group_map   = {}    # (winner_cid, failover_tuple) -> groupid_str
        _dr_group_seq  = [50001]
        _default_lid   = [None]

        def get_or_create_dr_group(winner_cid, failover_cids):
            key = (winner_cid, failover_cids)
            if key in dr_group_map:
                return dr_group_map[key]
            gid    = str(_dr_group_seq[0])
            _dr_group_seq[0] += 1
            gwids  = build_gwid_list(winner_cid, failover_cids)
            res    = db.execute(text(
                "INSERT INTO dr_gw_lists (gwlist, description) VALUES (:gwlist, :desc)"
            ), {'gwlist': gwids,
                'desc':   f'lcr_sync:winner_{carrier_map[winner_cid][2]},type:0'})
            lid = res.lastrowid
            if winner_cid == default_cid and _default_lid[0] is None:
                _default_lid[0] = lid
            db.execute(text(
                "INSERT INTO dr_rules "
                "  (groupid, prefix, timerec, priority, routeid, gwlist, description) "
                "VALUES (:gid, '', '', 0, '', :gwlist, :desc)"
            ), {'gid':    gid,
                'gwlist': '#' + str(lid),
                'desc':   'name:LCR Route - ' + carrier_map[winner_cid][1]})
            dr_group_map[key] = gid
            return gid

        # 4b. Replace dsip_lcr sync entries.
        #    Calls arrive in E.164 format: $tU = "+15085550100", $fU = "+12065550104"
        #    so $var(lookup) = "+12065550104-+15085550100".
        #    Kamailio builds the match regex as:
        #      escaped(from_part) + "([0-9])*-" + escaped(to_part) + "([0-9])*"
        #    For pattern "-+1508", to_part = "+1508" -> escaped -> "\+1508"
        #    -> regex "([0-9])*-\+1508([0-9])*"  which matches the lookup string. ✓
        #    Pattern "-1508" (no +) would build "([0-9])*-1508([0-9])*" and would
        #    NOT match because the "+" before "1508" in the to-number breaks it.
        #    from_prefix = 'lcr_sync' marks our rows for safe future replacement.
        db.execute(text("DELETE FROM dsip_lcr WHERE from_prefix='lcr_sync'"))

        # NPA base entries + NXX exception entries, each with their own rate-optimal DR group
        batch = []
        for pfx, cid in prefix_carrier.items():
            fo  = get_failover(npa_failover_rates.get(pfx, []), cid)
            gid = get_or_create_dr_group(cid, fo)
            batch.append({'pattern': '-+' + pfx, 'dr_groupid': gid})

        for nxx, cid in nxx_exceptions.items():
            fo  = get_failover(nxx_failover_rates.get(nxx, []), cid)
            gid = get_or_create_dr_group(cid, fo)
            batch.append({'pattern': '-+' + nxx, 'dr_groupid': gid})

        # Ensure default carrier has a DR group for FLT_OUTBOUND even if it wins no prefix
        get_or_create_dr_group(default_cid,
                               get_failover(npa_failover_rates.get('1', []), default_cid))

        winning_carriers = set(prefix_carrier.values()) | set(nxx_exceptions.values())

        # ── OCN/SPID-specific DR groups ──────────────────────────────────────────
        # For each OCN or SPID configured in dsip_lcr_ocn_rates, create routing
        # entries where the adjusted carrier rates produce a different (winner,
        # failover) than the standard base rates.  Entries use keys like
        # "ocn_6529_-+1206334" / "spid_392A_-+1206334" and take precedence over
        # standard "-+1206334" in LCR_LNP_REPLY (kamailio.cfg only checks SPID
        # when the OCN check found no match -- SPID is a fallback tier, never
        # overrides an existing OCN-specific entry).
        #
        # Lookup order in Kamailio (after this sync):
        #   1. ocn_{OCN}_-+{NXX}     (OCN-adjusted NXX exception)
        #   2. ocn_{OCN}_-+{NPA}     (OCN-adjusted NPA fallback)
        #   3. spid_{SPID}_-+{NXX}   (SPID-adjusted NXX exception, only if #1/#2 missed)
        #   4. spid_{SPID}_-+{NPA}   (SPID-adjusted NPA fallback, only if #1/#2 missed)
        #   5. -+{NXX}                (standard NXX exception)
        #   6. -+{NPA}                (standard NPA base)
        #   7. -+{catch-all}
        def get_ocn_winner_and_failover(base_rate_pairs, ocn_rate_map):
            """Apply OCN/SPID rate overrides to base_rate_pairs, return (winner_cid, failover_tuple).
            Uses pure rate comparison (no match_specificity): these rates are explicit costs."""
            if not base_rate_pairs:
                return None, tuple()
            adjusted = [(ocn_rate_map.get(cid, rate), cid) for rate, cid in base_rate_pairs]
            adjusted.sort(key=lambda x: (x[0], x[1]))
            winner_cid = adjusted[0][1]
            with_rate = adjusted[1:]
            with_rate_cids = {c for _, c in with_rate}
            no_rate = [c for c in _all_cids_ordered
                       if c != winner_cid and c not in with_rate_cids]
            return winner_cid, tuple(c for _, c in with_rate) + tuple(no_rate)

        # Insert statement for dsip_lcr_ocn_routing, shared by every flush below.
        _ocn_routing_insert = text(
            "INSERT INTO dsip_lcr_ocn_routing (pattern, dr_groupid) "
            "VALUES (:pattern, :dr_groupid) "
            "ON DUPLICATE KEY UPDATE dr_groupid=VALUES(dr_groupid)"
        )
        _OCN_CHUNK = 5000

        def _build_match_routing_batch(carrier_rates_by_key, key_prefix):
            """carrier_rates_by_key: {key_str: {carrier_id: rate}} (one key_str
            per distinct OCN or SPID value). Streams INSERTs into
            dsip_lcr_ocn_routing in chunks as rows are computed and returns the
            total row count.

            With NXX-level granularity this can legitimately produce millions of
            rows (every distinct 7-digit prefix x every OCN/SPID key whose
            adjusted carrier rank differs from the standard one - common once a
            carrier's rate deck covers hundreds of thousands of NXXes). Buffering
            that many {'pattern','dr_groupid'} dicts in a single Python list before
            inserting reproduces the same kind of in-process memory blowup this
            sync endpoint already OOM-killed the GUI over once (see the nxx_rows
            query above), so flush a small buffer as we go instead of
            accumulating one giant list for the whole run.
            """
            out = []
            total = 0

            def _flush():
                nonlocal out, total
                if out:
                    db.execute(_ocn_routing_insert, out)
                    total += len(out)
                    out = []

            for key_str, rate_map in carrier_rates_by_key.items():
                # NPA base entries — track the adjusted NPA group ID for NXX comparison below.
                key_npa_gids = {}   # npa_prefix -> dr_group_id when adjusted differs from standard
                for pfx, std_winner_cid in prefix_carrier.items():
                    base_rates = npa_failover_rates.get(pfx, [])
                    winner_cid, fo = get_ocn_winner_and_failover(base_rates, rate_map)
                    if winner_cid is None:
                        winner_cid = std_winner_cid
                    std_fo = get_failover(base_rates, std_winner_cid)
                    if winner_cid != std_winner_cid or fo != std_fo:
                        gid = get_or_create_dr_group(winner_cid, fo)
                        out.append({'pattern': f'{key_prefix}{key_str}_-+{pfx}', 'dr_groupid': gid})
                        key_npa_gids[pfx] = gid
                        if len(out) >= _OCN_CHUNK:
                            _flush()

                # NXX entries — ALL NXXes, not just standard exceptions.
                # A carrier like Endstream may have NXX-specific rates that make it cheaper than
                # IDT at the NXX level even though IDT wins the adjusted NPA entry (because
                # Endstream has no 4-digit NPA rate, so it's invisible to NPA-level ordering).
                # Baseline: the DR group that would actually be used without this NXX entry,
                # which is the adjusted NPA entry when present, else the standard NXX or NPA entry.
                for nxx in nxx_winner:
                    npa = nxx[:4]
                    base_rates = nxx_failover_rates.get(nxx, [])

                    # Determine baseline DR group (what Kamailio would use without this NXX entry)
                    if npa in key_npa_gids:
                        baseline_gid = key_npa_gids[npa]
                    elif nxx in nxx_exceptions:
                        std_nxx_winner = nxx_exceptions[nxx]
                        std_nxx_fo = get_failover(base_rates, std_nxx_winner)
                        baseline_gid = dr_group_map.get((std_nxx_winner, std_nxx_fo))
                    else:
                        std_npa_winner = prefix_carrier.get(npa)
                        if std_npa_winner:
                            npa_fo = get_failover(npa_failover_rates.get(npa, []), std_npa_winner)
                            baseline_gid = dr_group_map.get((std_npa_winner, npa_fo))
                        else:
                            baseline_gid = None

                    # Adjusted routing for this NXX
                    winner_cid, fo = get_ocn_winner_and_failover(base_rates, rate_map)
                    if winner_cid is None:
                        winner_cid = nxx_winner[nxx]

                    # Look up existing group before creating to avoid unnecessary DB writes
                    nxx_gid = dr_group_map.get((winner_cid, fo))
                    if nxx_gid is None:
                        nxx_gid = get_or_create_dr_group(winner_cid, fo)

                    if str(nxx_gid) != str(baseline_gid):
                        out.append({'pattern': f'{key_prefix}{key_str}_-+{nxx}', 'dr_groupid': nxx_gid})
                        if len(out) >= _OCN_CHUNK:
                            _flush()
            _flush()
            return total

        ocn_rate_rows = db.execute(text(
            "SELECT carrier_id, CAST(ocn AS CHAR), CAST(rate AS DECIMAL(10,6)) "
            "FROM dsip_lcr_ocn_rates WHERE enabled=1 AND match_type='ocn'"
        )).fetchall()
        # {ocn_str: {carrier_id: float_rate}}
        ocn_carrier_rates = {}
        for row in ocn_rate_rows:
            cid, ocn_str, rate = row[0], str(row[1]).strip(), float(row[2])
            ocn_carrier_rates.setdefault(ocn_str, {})[cid] = rate

        spid_rate_rows = db.execute(text(
            "SELECT carrier_id, CAST(ocn AS CHAR), CAST(rate AS DECIMAL(10,6)) "
            "FROM dsip_lcr_ocn_rates WHERE enabled=1 AND match_type='spid'"
        )).fetchall()
        # {spid_str: {carrier_id: float_rate}}
        spid_carrier_rates = {}
        for row in spid_rate_rows:
            cid, spid_str, rate = row[0], str(row[1]).strip(), float(row[2])
            spid_carrier_rates.setdefault(spid_str, {})[cid] = rate

        # OCN/SPID routing entries go into dsip_lcr_ocn_routing (NOT dsip_lcr / tofromprefix
        # htable) so they don't inflate Kamailio's shared memory.  Kamailio queries
        # this table via SQL at call time — one indexed PK lookup per LNP'd call.
        db.execute(text("DELETE FROM dsip_lcr_ocn_routing WHERE pattern LIKE 'ocn_%' OR pattern LIKE 'spid_%'"))
        ocn_entries = _build_match_routing_batch(ocn_carrier_rates, 'ocn_')
        ocn_entries += _build_match_routing_batch(spid_carrier_rates, 'spid_')

        dr_rules_created = len(dr_group_map)

        # Update FLT_OUTBOUND (groupid=8000) to use the default carrier's gw_list.
        if _default_lid[0] is not None:
            db.execute(text(
                "UPDATE dr_rules SET gwlist=:gwlist WHERE groupid='8000'"
            ), {'gwlist': '#' + str(_default_lid[0])})

        # Standard entries (no OCN prefix) go into dsip_lcr / tofromprefix htable
        if batch:
            db.execute(text(
                "INSERT INTO dsip_lcr "
                "  (pattern, key_type, dr_groupid, value_type, cost, from_prefix, expires) "
                "VALUES (:pattern, '0', :dr_groupid, '0', 0, 'lcr_sync', 0) "
                "ON DUPLICATE KEY UPDATE dr_groupid=VALUES(dr_groupid), from_prefix='lcr_sync'"
            ), batch)

        # 5. Write dsip_lcr_rateinfo - same prefix keys as dsip_lcr but value is
        #    "{inter_rate:.6f}~{intra_rate:.6f}~{carrier_name}" for the P-Charge-Info
        #    header in 200 OK.  Kamailio compares the ANI NPA against the LRN NPA to
        #    choose between inter and intra rate at call time.
        #    The tilde (~) is the field separator used by the lcr_rateinfo htable.
        def _safe_carrier_name(cid):
            name = carrier_map[cid][1]
            return name.replace('~', '-').replace(' ', '_')

        db.execute(text("DELETE FROM dsip_lcr_rateinfo WHERE pattern LIKE '-+%'"))
        rateinfo_batch = (
            [
                {
                    'pattern':   '-+' + pfx,
                    'rate_info': (
                        f'{float(prefix_rate[pfx]):.6f}'
                        f'~{float(prefix_intra_rate[pfx]):.6f}'
                        f'~{_safe_carrier_name(cid)}'
                    )
                }
                for pfx, cid in prefix_carrier.items()
            ] + [
                {
                    'pattern':   '-+' + nxx,
                    'rate_info': (
                        f'{float(nxx_rate[nxx]):.6f}'
                        f'~{float(nxx_intra_rate[nxx]):.6f}'
                        f'~{_safe_carrier_name(cid)}'
                    )
                }
                for nxx, cid in nxx_exceptions.items()
            ]
        )
        if rateinfo_batch:
            db.execute(text(
                "INSERT INTO dsip_lcr_rateinfo (pattern, rate_info) "
                "VALUES (:pattern, :rate_info) "
                "ON DUPLICATE KEY UPDATE rate_info=VALUES(rate_info)"
            ), rateinfo_batch)

        db.commit()

        # 6. Reload Kamailio via HTTP JSONRPC (same mechanism as the top-bar Reload button).
        #    This avoids the kamcmd Unix socket permission issue - the JSONRPC HTTP
        #    endpoint on port 5060 is accessible to any local process.
        reload_ok  = True
        reload_msg = 'Htable and drouting reloaded.'
        try:
            sendJsonRpcCmd('127.0.0.1', 'htable.reload', ['tofromprefix'])
            sendJsonRpcCmd('127.0.0.1', 'htable.reload', ['lcr_rateinfo'])
            sendJsonRpcCmd('127.0.0.1', 'drouting.reload')
        except Exception as ex:
            reload_ok  = False
            reload_msg = str(ex)

        return jsonify({
            'success':           True,
            'synced_prefixes':   len(prefix_carrier),
            'nxx_exceptions':    len(nxx_exceptions),
            'ocn_entries':       ocn_entries,
            'total_htable_keys': len(batch),
            'dr_rules_created':  dr_rules_created,
            'carriers_used':     [carrier_map[cid][1] for cid in winning_carriers],
            'htable_reloaded':   reload_ok,
            'reload_message':    reload_msg,
        })

    except Exception as ex:
        db.rollback()
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()
