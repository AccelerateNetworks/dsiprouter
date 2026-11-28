import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import hashlib
import ipaddress
import json
import re
import secrets
import threading
import time
from datetime import datetime, timedelta
from functools import lru_cache

import requests as http_requests
from flask import Blueprint, abort, jsonify, redirect, render_template, request, session, url_for
from sqlalchemy.sql import text
from werkzeug.security import check_password_hash, generate_password_hash

import settings
from database import DummySession, startSession
from shared import IO, debugException, forkRoleCheck, sessionHasRole, ADMIN_ROLES

complaint_portal = Blueprint('complaint_portal', __name__)


@complaint_portal.before_request
def _require_role():
    """GUI sessions: portal users and magic links are admin-only; other
    changes need a write role. Portal-user sessions are checked by
    _portal_auth() in each route."""
    return forkRoleCheck(admin_prefixes=('/complaints/users', '/complaints/links'),
                         exempt_endpoints=('complaint_portal.portal_login', 'complaint_portal.portal_logout'),
                         write_prefixes=('/complaints/media-ips',))

_REASON_LABELS = {
    'rang_endlessly':   'Phone number rang endlessly',
    'rang_silence':     'Phone number rang {n} time(s) and connected to silence',
    'rang_no_voicemail':'Phone number rang {n} time(s) and hung up without reaching voicemail',
    'never_rang':       'Phone number never rang',
    'generic_voicemail':'Generic voicemail greeting reached',
}

_DDL = [
    """
    CREATE TABLE IF NOT EXISTS dsip_complaint_users (
        id          INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        username    VARCHAR(64)  NOT NULL UNIQUE,
        password    VARCHAR(255) NOT NULL,
        gwgroupid   INT UNSIGNED NOT NULL,
        label       VARCHAR(255) NOT NULL DEFAULT '',
        enabled     TINYINT(1)   NOT NULL DEFAULT 1,
        created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
        KEY idx_cu_gwgroup (gwgroupid)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_complaint_portal_links (
        id          INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        token       VARCHAR(64)  NOT NULL UNIQUE,
        label       VARCHAR(255) NOT NULL DEFAULT '',
        gwgroupid   INT UNSIGNED NOT NULL,
        caller_ids  TEXT         NOT NULL DEFAULT '[]',
        created_by  VARCHAR(255) NOT NULL DEFAULT '',
        expires_at  DATETIME     NULL,
        created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
        enabled     TINYINT(1)   NOT NULL DEFAULT 1,
        KEY idx_cp_token   (token),
        KEY idx_cp_gwgroup (gwgroupid)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3
    """,
    """
    CREATE TABLE IF NOT EXISTS dsip_complaint_reports (
        id            INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        phone_number  VARCHAR(20)  NOT NULL,
        lrn           VARCHAR(20)  NOT NULL DEFAULT '',
        carrier_id    INT UNSIGNED NULL,
        carrier_name  VARCHAR(64)  NOT NULL DEFAULT '',
        sip_call_id   VARCHAR(255) NOT NULL DEFAULT '',
        reason        VARCHAR(64)  NOT NULL,
        ring_count    SMALLINT UNSIGNED NULL,
        contact_name  VARCHAR(255) NOT NULL DEFAULT '',
        gwgroupid     INT UNSIGNED NULL,
        reporter_ip   VARCHAR(64)  NOT NULL DEFAULT '',
        magic_link_id INT UNSIGNED NULL,
        notes         TEXT,
        created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        KEY idx_cr_phone   (phone_number),
        KEY idx_cr_lrn     (lrn),
        KEY idx_cr_created (created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3
    """,
]


def _ensure_tables(db):
    for stmt in _DDL:
        db.execute(text(stmt.strip()))
    db.commit()


def _normalize_phone(raw):
    """Strip every non-digit character."""
    return re.sub(r'\D', '', raw)


def _phone_candidates(raw):
    """Return the set of digit-only forms we should match against in the DB.

    Covers: stripped input, 10-digit (no country code), 11-digit NANPA (1+NPA+NXX+XXXX).
    """
    pn = _normalize_phone(raw)
    candidates = {pn}
    if len(pn) == 11 and pn.startswith('1'):
        candidates.add(pn[1:])          # 10-digit
    elif len(pn) == 10:
        candidates.add('1' + pn)        # prepend NANPA country code
    return candidates


def _get_endpoint_groups(db):
    rows = db.execute(text(
        "SELECT id, description FROM dr_gw_lists "
        "WHERE description LIKE '%type:9%' ORDER BY id"
    )).all()
    groups = []
    for r in rows:
        m = re.search(r'name:([^,]+)', r.description or '')
        groups.append({'id': r.id, 'name': m.group(1) if m else str(r.id)})
    return groups


def _lookup_cdrs(db, phone, gwgroupid=None, caller_ids=None, hours=72):
    candidates = list(_phone_candidates(phone))
    since = datetime.utcnow() - timedelta(hours=hours)

    params = {'since': since}
    for i, c in enumerate(candidates):
        params[f'ph_{i}'] = c
    ph_placeholders = ', '.join(f':ph_{i}' for i in range(len(candidates)))

    extra = ''
    if gwgroupid:
        extra += ' AND c.src_gwgroupid = :gwgroupid'
        params['gwgroupid'] = str(gwgroupid)

    if caller_ids:
        cid_placeholders = ', '.join(f':cid_{i}' for i in range(len(caller_ids)))
        extra += f' AND c.src_username IN ({cid_placeholders})'
        for i, cid in enumerate(caller_ids):
            params[f'cid_{i}'] = cid

    return db.execute(text(f"""
        SELECT c.sip_call_id, c.src_username, c.dst_username, c.orig_dst_user,
               c.call_start_time, c.duration, c.sip_code, c.lrn,
               c.lcr_carrier, c.src_gwgroupid, c.dst_gwgroupid, c.pdd,
               c.media_ip
        FROM cdrs c
        WHERE (REPLACE(c.dst_username,  '+', '') IN ({ph_placeholders})
            OR REPLACE(c.orig_dst_user, '+', '') IN ({ph_placeholders})
            OR REPLACE(c.lrn,           '+', '') IN ({ph_placeholders}))
          AND c.call_start_time >= :since
          {extra}
        ORDER BY c.call_start_time DESC
        LIMIT 50
    """), params).all()


def _find_carrier_id(db, carrier_name):
    row = db.execute(
        text("SELECT id FROM dsip_lcr_carriers WHERE name = :n"),
        {'n': carrier_name}
    ).first()
    return row.id if row else None


@lru_cache(maxsize=512)
def _isp_lookup(ip):
    """Return the ISP/org name for an IP address. Cached per process lifetime."""
    if not ip:
        return ''
    try:
        resp = http_requests.get(f'https://ipinfo.io/{ip}/json', timeout=4)
        if resp.ok:
            data = resp.json()
            org = data.get('org', '')       # e.g. "AS7018 AT&T Services"
            if org:
                # Strip the leading ASN ("AS12345 ") if present
                return re.sub(r'^AS\d+\s+', '', org)
    except Exception:
        pass
    return ip  # fall back to raw IP if lookup fails


@lru_cache(maxsize=256)
def _load_label_map_cached(cache_key):
    """Load all ip_addr→label rows; cache_key is a timestamp bucket for invalidation."""
    from database import startSession, DummySession
    db = DummySession()
    try:
        db = startSession()
        rows = db.execute(text("SELECT ip_addr, label FROM dsip_media_ip_labels")).fetchall()
        exact, cidrs = {}, []
        for ip_addr, label in rows:
            try:
                net = ipaddress.ip_network(ip_addr, strict=False)
                if net.prefixlen == 32 or net.prefixlen == 128:
                    exact[ip_addr] = label
                else:
                    cidrs.append((net, label))
            except ValueError:
                exact[ip_addr] = label
        return exact, tuple(cidrs)
    finally:
        db.close()


def _label_for_ip(ip_str):
    """Look up a single IP string against exact and CIDR entries. Returns label or None."""
    import time
    bucket = int(time.time()) // 300  # 5-minute cache buckets
    exact, cidrs = _load_label_map_cached(bucket)
    if ip_str in exact:
        return exact[ip_str]
    try:
        addr = ipaddress.ip_address(ip_str)
        for net, label in cidrs:
            if addr in net:
                return label
    except ValueError:
        pass
    return None


def _resolve_media_label(db, ip):
    """Return display label for a media IP (comma-separated list OK).
    Returns DB label unless it's 'Fraud', in which case falls back to ISP lookup.
    """
    if not ip:
        return ''
    candidates = [s.strip() for s in ip.split(',') if s.strip()]
    for candidate in candidates:
        label = _label_for_ip(candidate)
        if label and label.strip().lower() != 'fraud':
            return label
    # ISP lookup on the first routable IP
    for candidate in candidates:
        try:
            addr = ipaddress.ip_address(candidate)
            if addr.is_global:
                return _isp_lookup(candidate)
        except ValueError:
            pass
    return _isp_lookup(candidates[0]) if candidates else ''


def _send_push(title, body, priority='default'):
    url = getattr(settings, 'COMPLAINT_NTFY_TOPIC_URL', '').strip()
    if not url:
        return
    try:
        http_requests.post(url, data=body.encode('utf-8'), headers={
            'Title': title,
            'Priority': priority,
            'Tags': 'telephone_receiver,warning',
        }, timeout=5)
    except Exception as ex:
        IO.printwarn(f'[complaint_portal] push notification failed: {ex}')


def _resolve_token(db, token):
    """Validate token and return (link_row) or abort."""
    row = db.execute(text(
        "SELECT id, label, gwgroupid, caller_ids, expires_at "
        "FROM dsip_complaint_portal_links "
        "WHERE token = :t AND enabled = 1"
    ), {'t': token}).first()
    if not row:
        abort(404)
    if row.expires_at and datetime.utcnow() > row.expires_at:
        abort(410)
    return row


def _pw_hash(password):
    """Salted, slow hash (werkzeug PBKDF2-SHA256, 600k rounds by default)."""
    return generate_password_hash(password)


_LEGACY_SHA256 = re.compile(r'[0-9a-f]{64}')
# Burned on unknown usernames so a miss costs the same as a wrong password.
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


def _pw_check(stored, password):
    """Return (ok, needs_rehash). Accepts legacy unsalted SHA-256 rows so
    existing users can still log in; those get rehashed on success."""
    if stored and _LEGACY_SHA256.fullmatch(stored):
        legacy = hashlib.sha256(password.encode()).hexdigest()
        return secrets.compare_digest(stored, legacy), True
    return check_password_hash(stored or _DUMMY_HASH, password), False


# ── login throttling ──────────────────────────────────────────────────────────
# Failed attempts per client IP and per username in a sliding window. The GUI
# runs as one bjoern process, so process memory is shared by all requests.
_LOGIN_WINDOW_SECS = 15 * 60
_LOGIN_MAX_PER_USER = 5
_LOGIN_MAX_PER_IP = 20
_login_failures = {}
_login_lock = threading.Lock()


def _login_recent(key, now):
    hits = [t for t in _login_failures.get(key, ()) if now - t < _LOGIN_WINDOW_SECS]
    if hits:
        _login_failures[key] = hits
    else:
        _login_failures.pop(key, None)
    return hits


def _login_blocked(ip, username):
    """Return seconds until the next attempt is allowed, or 0."""
    now = time.monotonic()
    with _login_lock:
        wait = 0
        for key, limit in ((('ip', ip), _LOGIN_MAX_PER_IP), (('user', username.lower()), _LOGIN_MAX_PER_USER)):
            hits = _login_recent(key, now)
            if len(hits) >= limit:
                wait = max(wait, int(_LOGIN_WINDOW_SECS - (now - hits[0])) + 1)
        return wait


def _login_failed(ip, username):
    now = time.monotonic()
    with _login_lock:
        for key in (('ip', ip), ('user', username.lower())):
            _login_failures.setdefault(key, []).append(now)


def _login_succeeded(username):
    with _login_lock:
        _login_failures.pop(('user', username.lower()), None)


def _portal_auth():
    """Return (is_authed, gwgroupid_restriction).

    GUI login → (True, None) — unrestricted (writes are limited by role in
    the blueprint's before_request hook).
    Complaint-portal user → (True, gwgroupid) — scoped to that group.
    Not logged in → (False, None).
    """
    if session.get('logged_in'):
        return True, None
    gwg = session.get('complaint_user_gwgroupid')
    if gwg:
        return True, gwg
    return False, None


# ── restricted-user login ─────────────────────────────────────────────────────

@complaint_portal.route('/complaints/login', methods=['GET'])
def portal_login_page():
    authed, _ = _portal_auth()
    if authed:
        return redirect('/complaints')
    return render_template('complaint_portal_login.html')


@complaint_portal.route('/complaints/login', methods=['POST'])
def portal_login():
    data     = request.get_json(force=True)
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    if not username or not password:
        return jsonify({'success': False, 'error': 'Username and password required'}), 400

    client_ip = request.remote_addr or ''
    wait = _login_blocked(client_ip, username)
    if wait:
        resp = jsonify({'success': False, 'error': 'Too many failed logins, try again later'})
        resp.headers['Retry-After'] = str(wait)
        return resp, 429

    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        row = db.execute(text(
            "SELECT id, gwgroupid, password FROM dsip_complaint_users "
            "WHERE username = :u AND enabled = 1"
        ), {'u': username}).first()
        ok, needs_rehash = _pw_check(row.password if row else None, password)
        if not row or not ok:
            _login_failed(client_ip, username)
            return jsonify({'success': False, 'error': 'Invalid credentials'}), 401
        _login_succeeded(username)
        if needs_rehash:
            db.execute(text("UPDATE dsip_complaint_users SET password = :p WHERE id = :i"),
                       {'p': _pw_hash(password), 'i': row.id})
            db.commit()
        # a portal login replaces any GUI session in this cookie: the two
        # must not mix (_portal_auth trusts a GUI session first)
        session.clear()
        session.permanent = True
        session['complaint_user_gwgroupid'] = row.gwgroupid
        session['complaint_username']       = username
        return jsonify({'success': True})
    finally:
        db.close()


@complaint_portal.route('/complaints/logout', methods=['POST'])
def portal_logout():
    session.clear()
    return jsonify({'success': True})


# ── portal-user management (full admin only) ──────────────────────────────────

@complaint_portal.route('/complaints/users', methods=['GET'])
def list_portal_users():
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        rows = db.execute(text(
            "SELECT u.id, u.username, u.gwgroupid, u.label, u.enabled, u.created_at, "
            "       g.description AS grp_desc "
            "FROM dsip_complaint_users u "
            "LEFT JOIN dr_gw_lists g ON g.id = u.gwgroupid "
            "ORDER BY u.created_at DESC"
        )).all()
        users = []
        for r in rows:
            m = re.search(r'name:([^,]+)', r.grp_desc or '')
            users.append({
                'id':         r.id,
                'username':   r.username,
                'gwgroupid':  r.gwgroupid,
                'group_name': m.group(1) if m else str(r.gwgroupid),
                'label':      r.label,
                'enabled':    bool(r.enabled),
                'created_at': r.created_at.strftime('%Y-%m-%d') if r.created_at else None,
            })
        return jsonify({'success': True, 'users': users})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@complaint_portal.route('/complaints/users', methods=['POST'])
def create_portal_user():
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    data = request.get_json(force=True)
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '').strip()
    gwgroupid = data.get('gwgroupid')
    if not username or not password or not gwgroupid:
        return jsonify({'success': False, 'error': 'username, password, gwgroupid required'}), 400
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        db.execute(text(
            "INSERT INTO dsip_complaint_users (username, password, gwgroupid, label) "
            "VALUES (:u, :p, :g, :l)"
        ), {
            'u': username,
            'p': _pw_hash(password),
            'g': int(gwgroupid),
            'l': (data.get('label') or '').strip(),
        })
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        debugException(ex)
        db.rollback()
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@complaint_portal.route('/complaints/users/<int:user_id>', methods=['DELETE'])
def delete_portal_user(user_id):
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    db = DummySession()
    try:
        db = startSession()
        db.execute(text("DELETE FROM dsip_complaint_users WHERE id = :id"), {'id': user_id})
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        debugException(ex)
        db.rollback()
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── decline log ───────────────────────────────────────────────────────────────

@complaint_portal.route('/complaints/declines', methods=['GET'])
def declines():
    authed, restriction = _portal_auth()
    if not authed:
        return jsonify({'success': False, 'error': 'Authentication required'}), 401

    gwgroupid = restriction or request.args.get('gwgroupid')
    hours     = int(request.args.get('hours', 72))

    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)

        params = {'since': datetime.utcnow() - timedelta(hours=hours)}
        extra  = ''
        if gwgroupid:
            extra = 'AND c.src_gwgroupid = :gwg'
            params['gwg'] = str(gwgroupid)

        rows = db.execute(text(f"""
            SELECT dl.id, dl.call_id, dl.src_username, dl.dst_username,
                   dl.lrn, dl.carrier, dl.sip_code, dl.sip_reason,
                   dl.reason_header, dl.handled, dl.notes, dl.created_at,
                   c.media_ip
            FROM dsip_decline_log dl
            JOIN cdrs c ON c.sip_call_id = dl.call_id
            WHERE dl.created_at >= :since
              {extra}
            ORDER BY dl.created_at DESC
            LIMIT 200
        """), params).all()

        results = [{
            'id':            r.id,
            'call_id':       r.call_id,
            'src_username':  r.src_username,
            'dst_username':  r.dst_username,
            'lrn':           r.lrn,
            'carrier':       r.carrier,
            'sip_code':      r.sip_code,
            'sip_reason':    r.sip_reason,
            'reason_header': r.reason_header,
            'handled':       bool(r.handled),
            'notes':         r.notes or '',
            'created_at':    r.created_at.strftime('%Y-%m-%d %H:%M:%S') if r.created_at else '',
            'media_label':   _resolve_media_label(db, r.media_ip or ''),
        } for r in rows]

        return jsonify({'success': True, 'declines': results})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@complaint_portal.route('/complaints/declines/<int:decline_id>', methods=['PUT'])
def update_decline(decline_id):
    authed, restriction = _portal_auth()
    if not authed:
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    data = request.get_json(force=True)
    db = DummySession()
    try:
        db = startSession()
        fields, params = [], {'id': decline_id}
        if 'handled' in data:
            fields.append('handled = :handled')
            params['handled'] = 1 if data['handled'] else 0
        if 'notes' in data:
            fields.append('notes = :notes')
            params['notes'] = (data['notes'] or '').strip()
        if not fields:
            return jsonify({'success': False, 'error': 'Nothing to update'}), 400
        scope = ''
        if restriction:
            # a portal user may only touch declines of calls from its own group
            scope = (' AND EXISTS (SELECT 1 FROM cdrs c WHERE c.sip_call_id = dsip_decline_log.call_id'
                     ' AND c.src_gwgroupid = :gwg)')
            params['gwg'] = str(restriction)
        res = db.execute(text(f"UPDATE dsip_decline_log SET {', '.join(fields)} WHERE id = :id{scope}"), params)
        if restriction and getattr(res, 'rowcount', 1) == 0:
            db.rollback()
            return jsonify({'success': False, 'error': 'Not found'}), 404
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        debugException(ex)
        try:
            db.rollback()
        except Exception:
            pass
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@complaint_portal.route('/complaints/declines/bulk-handled', methods=['POST'])
def bulk_handled():
    authed, restriction = _portal_auth()
    if not authed:
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    data = request.get_json(force=True)
    ids = []
    for i in (data.get('ids') or []):
        try:
            ids.append(int(i))
        except (ValueError, TypeError):
            pass
    if not ids:
        return jsonify({'success': False, 'error': 'No IDs provided'}), 400
    db = DummySession()
    try:
        db = startSession()
        placeholders = ', '.join(f':id_{i}' for i in range(len(ids)))
        params = {f'id_{i}': v for i, v in enumerate(ids)}
        scope = ''
        if restriction:
            scope = (' AND EXISTS (SELECT 1 FROM cdrs c WHERE c.sip_call_id = dsip_decline_log.call_id'
                     ' AND c.src_gwgroupid = :gwg)')
            params['gwg'] = str(restriction)
        res = db.execute(text(f"UPDATE dsip_decline_log SET handled = 1 WHERE id IN ({placeholders}){scope}"), params)
        db.commit()
        updated = getattr(res, 'rowcount', len(ids))
        return jsonify({'success': True, 'updated': updated if isinstance(updated, int) and updated >= 0 else len(ids)})
    except Exception as ex:
        debugException(ex)
        try:
            db.rollback()
        except Exception:
            pass
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── media IP label management ─────────────────────────────────────────────────

@complaint_portal.route('/complaints/media-ips/unlabeled', methods=['GET'])
def unlabeled_media_ips():
    """Return unique media IPs from recent declines that have no label, with ISP suggestions."""
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Admin required'}), 403
    # role: the blueprint hook requires dsip_admin/dsip_engineer (write_prefixes)
    hours = int(request.args.get('hours', 72))
    db = DummySession()
    try:
        db = startSession()
        rows = db.execute(text("""
            SELECT DISTINCT c.media_ip
            FROM dsip_decline_log dl
            JOIN cdrs c ON c.sip_call_id = dl.call_id
            WHERE dl.created_at >= NOW() - INTERVAL :h HOUR
              AND c.media_ip IS NOT NULL AND c.media_ip != ''
        """), {'h': hours}).fetchall()

        results = []
        seen = set()
        for (raw_ip,) in rows:
            for ip in (s.strip() for s in raw_ip.split(',') if s.strip()):
                if ip in seen:
                    continue
                seen.add(ip)
                label = _label_for_ip(ip)
                if label:
                    continue  # already labeled (exact or CIDR)
                isp = _isp_lookup(ip)
                results.append({'ip': ip, 'isp': isp})

        results.sort(key=lambda x: x['ip'])
        return jsonify({'success': True, 'ips': results})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@complaint_portal.route('/complaints/media-ips', methods=['POST'])
def save_media_ip_label():
    """Upsert a label for a single IP. Body: {ip_addr, label}"""
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Admin required'}), 403
    data = request.get_json(force=True)
    ip_addr = (data.get('ip_addr') or '').strip()
    label   = (data.get('label')   or '').strip()
    if not ip_addr or not label:
        return jsonify({'success': False, 'error': 'ip_addr and label required'}), 400
    try:
        ipaddress.ip_network(ip_addr, strict=False)
    except ValueError:
        return jsonify({'success': False, 'error': 'Invalid IP or CIDR'}), 400
    db = DummySession()
    try:
        db = startSession()
        db.execute(text("""
            INSERT INTO dsip_media_ip_labels (ip_addr, label)
            VALUES (:ip, :lbl)
            ON DUPLICATE KEY UPDATE label = VALUES(label)
        """), {'ip': ip_addr, 'lbl': label})
        db.commit()
        _load_label_map_cached.cache_clear()
        return jsonify({'success': True})
    except Exception as ex:
        debugException(ex)
        try:
            db.rollback()
        except Exception:
            pass
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── public portal ─────────────────────────────────────────────────────────────

@complaint_portal.route('/complaints')
def index():
    authed, restriction = _portal_auth()
    if not authed:
        return redirect('/complaints/login')
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        # the admin UI (all groups, link and user management) needs dsip_admin
        is_admin  = bool(session.get('logged_in')) and sessionHasRole(ADMIN_ROLES)
        groups    = _get_endpoint_groups(db) if is_admin else []
        return render_template('complaint_portal.html',
                               magic_link_token=None,
                               magic_link_label=None,
                               scoped_gwgroupid=restriction,
                               scoped_caller_ids=[],
                               endpoint_groups=groups,
                               is_admin=is_admin,
                               portal_username=session.get('complaint_username'))
    finally:
        db.close()


@complaint_portal.route('/complaints/<token>')
def magic_link(token):
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        row = _resolve_token(db, token)
        caller_ids = json.loads(row.caller_ids or '[]')
        return render_template('complaint_portal.html',
                               magic_link_token=token,
                               magic_link_label=row.label or 'Routing Issue Report',
                               scoped_gwgroupid=row.gwgroupid,
                               scoped_caller_ids=caller_ids,
                               endpoint_groups=[],
                               is_admin=False,
                               portal_username=None)
    finally:
        db.close()


@complaint_portal.route('/complaints/lookup', methods=['POST'])
def lookup():
    data = request.get_json(force=True)
    phone = data.get('phone_number', '').strip()
    if not phone:
        return jsonify({'success': False, 'error': 'phone_number required'}), 400

    token      = data.get('token')
    gwgroupid  = data.get('gwgroupid')
    caller_ids = []

    # Admins, scoped portal users, or holders of a valid magic-link token
    # (checked by _resolve_token below) only.
    authed, restriction = _portal_auth()
    if not authed and not token:
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    # Enforce restriction for portal-user logins
    if restriction:
        gwgroupid = restriction

    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)

        if token:
            row = _resolve_token(db, token)
            gwgroupid  = row.gwgroupid
            caller_ids = json.loads(row.caller_ids or '[]')

        cdrs = _lookup_cdrs(db, phone, gwgroupid=gwgroupid,
                            caller_ids=caller_ids or None)

        results = [{
            'sip_call_id':     r.sip_call_id,
            'src_username':    r.src_username,
            'dst_username':    r.dst_username,
            'call_start_time': r.call_start_time.strftime('%Y-%m-%d %H:%M:%S') if r.call_start_time else '',
            'duration':        r.duration,
            'sip_code':        r.sip_code,
            'lrn':             r.lrn,
            'lcr_carrier':     r.lcr_carrier,
            'pdd':             r.pdd,
            'media_label':     _resolve_media_label(db, r.media_ip or ''),
        } for r in cdrs]

        return jsonify({'success': True, 'calls': results})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@complaint_portal.route('/complaints/report', methods=['POST'])
def report():
    data        = request.get_json(force=True)
    phone       = data.get('phone_number', '').strip()
    sip_call_id = data.get('sip_call_id', '').strip()
    reason      = data.get('reason', '').strip()
    ring_count  = data.get('ring_count')
    contact_name= data.get('contact_name', '').strip()
    notes       = data.get('notes', '').strip()
    token       = data.get('token')
    gwgroupid   = data.get('gwgroupid')

    if not phone or not reason:
        return jsonify({'success': False, 'error': 'phone_number and reason required'}), 400

    # Admins, scoped portal users, or holders of a valid magic-link token
    # (checked by _resolve_token below) only.
    authed, restriction = _portal_auth()
    if not authed and not token:
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    # Enforce restriction for portal-user logins
    if restriction:
        gwgroupid = restriction

    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)

        magic_link_id = None
        caller_ids    = []

        if token:
            row           = _resolve_token(db, token)
            magic_link_id = row.id
            gwgroupid     = row.gwgroupid
            caller_ids    = json.loads(row.caller_ids or '[]')

        # Find the most relevant CDR for LRN + carrier
        cdr = None
        if sip_call_id:
            sql = "SELECT lrn, lcr_carrier FROM cdrs WHERE sip_call_id = :cid"
            params = {'cid': sip_call_id}
            # Scoped callers (portal user or magic link) may only report
            # their own group's calls, never another tenant's.
            if restriction or token:
                sql += " AND src_gwgroupid = :gwg"
                params['gwg'] = str(gwgroupid)
                if caller_ids:
                    sql += " AND src_username IN (" + ", ".join(
                        f":cid_{i}" for i in range(len(caller_ids))) + ")"
                    params.update({f'cid_{i}': c for i, c in enumerate(caller_ids)})
            cdr = db.execute(text(sql + " LIMIT 1"), params).first()
        if not cdr:
            rows = _lookup_cdrs(db, phone, gwgroupid=gwgroupid,
                                caller_ids=caller_ids or None, hours=72)
            if rows:
                cdr = rows[0]

        pn           = _normalize_phone(phone)
        lrn          = (cdr.lrn if cdr else '') or pn
        carrier_name = (cdr.lcr_carrier if cdr else '') or ''
        carrier_id   = _find_carrier_id(db, carrier_name) if carrier_name else None

        # Human-readable reason label
        label_template = _REASON_LABELS.get(reason, reason)
        reason_label   = label_template.replace('{n}', str(ring_count or '?'))
        desc_parts     = [reason_label]
        if contact_name:
            desc_parts.append(f'Trying to reach: {contact_name}')
        if notes:
            desc_parts.append(notes)
        description = ' | '.join(desc_parts)

        # Store report
        db.execute(text("""
            INSERT INTO dsip_complaint_reports
              (phone_number, lrn, carrier_id, carrier_name, sip_call_id,
               reason, ring_count, contact_name, gwgroupid,
               reporter_ip, magic_link_id, notes)
            VALUES
              (:phone, :lrn, :cid, :cname, :sci,
               :reason, :rc, :cname2, :gwg,
               :ip, :mlid, :notes)
        """), {
            'phone':  pn,
            'lrn':    lrn,
            'cid':    carrier_id,
            'cname':  carrier_name,
            'sci':    sip_call_id,
            'reason': reason,
            'rc':     ring_count,
            'cname2': contact_name,
            'gwg':    gwgroupid,
            'ip':     request.remote_addr or '',
            'mlid':   magic_link_id,
            'notes':  notes,
        })
        db.commit()

        # Flag the carrier in quality table
        if lrn and carrier_id:
            db.execute(text(
                "INSERT INTO dsip_lcr_carrier_quality "
                "(lrn, phone_number, carrier_id, reason_code, description, call_id, enabled) "
                "VALUES (:lrn, :pn, :cid, 'manual', :desc, :ci, 1) "
                "ON DUPLICATE KEY UPDATE "
                "reason_code='manual', description=:desc, "
                "flag_count=flag_count+1, updated_at=NOW(), call_id=:ci, enabled=1"
            ), {
                'lrn':  lrn,
                'pn':   pn,
                'cid':  carrier_id,
                'desc': description,
                'ci':   sip_call_id,
            })
            db.commit()

        # Push notification
        body = f"Number: {pn}\nReason: {reason_label}\n"
        if contact_name:
            body += f"Trying to reach: {contact_name}\n"
        if carrier_name:
            body += f"Carrier flagged: {carrier_name}\n"
        if lrn and lrn != pn:
            body += f"LRN: {lrn}\n"
        _send_push(f"Routing Complaint: {pn}", body, priority='high')

        return jsonify({'success': True, 'carrier_flagged': carrier_name or None,
                        'lrn': lrn})
    except Exception as ex:
        debugException(ex)
        db.rollback()
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


# ── magic link management (login required) ────────────────────────────────────

@complaint_portal.route('/complaints/links', methods=['GET'])
def list_links():
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        rows = db.execute(text(
            "SELECT l.id, l.token, l.label, l.gwgroupid, l.caller_ids, "
            "       l.created_by, l.expires_at, l.created_at, l.enabled, "
            "       g.description AS grp_desc "
            "FROM dsip_complaint_portal_links l "
            "LEFT JOIN dr_gw_lists g ON g.id = l.gwgroupid "
            "ORDER BY l.created_at DESC"
        )).all()
        links = []
        for r in rows:
            m = re.search(r'name:([^,]+)', r.grp_desc or '')
            grp_name = m.group(1) if m else str(r.gwgroupid)
            links.append({
                'id':         r.id,
                'token':      r.token,
                'label':      r.label,
                'gwgroupid':  r.gwgroupid,
                'group_name': grp_name,
                'caller_ids': json.loads(r.caller_ids or '[]'),
                'created_by': r.created_by,
                'expires_at': r.expires_at.strftime('%Y-%m-%d') if r.expires_at else None,
                'created_at': r.created_at.strftime('%Y-%m-%d %H:%M') if r.created_at else None,
                'enabled':    bool(r.enabled),
            })
        return jsonify({'success': True, 'links': links})
    except Exception as ex:
        debugException(ex)
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@complaint_portal.route('/complaints/links', methods=['POST'])
def create_link():
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    db = DummySession()
    try:
        db = startSession()
        _ensure_tables(db)
        data      = request.get_json(force=True)
        token     = secrets.token_urlsafe(32)
        gwgroupid = int(data['gwgroupid'])

        caller_ids = data.get('caller_ids', [])
        if isinstance(caller_ids, str):
            caller_ids = [c.strip() for c in caller_ids.split(',') if c.strip()]

        expires_at = None
        if data.get('expires_days'):
            expires_at = datetime.utcnow() + timedelta(days=int(data['expires_days']))

        db.execute(text(
            "INSERT INTO dsip_complaint_portal_links "
            "(token, label, gwgroupid, caller_ids, created_by, expires_at) "
            "VALUES (:tok, :lbl, :gwg, :cids, :by, :exp)"
        ), {
            'tok':  token,
            'lbl':  data.get('label', '').strip(),
            'gwg':  gwgroupid,
            'cids': json.dumps(caller_ids),
            'by':   session.get('username', ''),
            'exp':  expires_at,
        })
        db.commit()

        proto    = getattr(settings, 'DSIP_PROTO', 'https')
        base_url = f"{proto}://{request.host}"
        return jsonify({'success': True, 'token': token,
                        'url': f"{base_url}/complaints/{token}"})
    except Exception as ex:
        debugException(ex)
        db.rollback()
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@complaint_portal.route('/complaints/links/<int:link_id>', methods=['DELETE'])
def delete_link(link_id):
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    db = DummySession()
    try:
        db = startSession()
        db.execute(text(
            "DELETE FROM dsip_complaint_portal_links WHERE id = :id"
        ), {'id': link_id})
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        debugException(ex)
        db.rollback()
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()


@complaint_portal.route('/complaints/links/<int:link_id>', methods=['PUT'])
def toggle_link(link_id):
    if not session.get('logged_in'):
        return jsonify({'success': False, 'error': 'Authentication required'}), 401
    data = request.get_json(force=True)
    db = DummySession()
    try:
        db = startSession()
        db.execute(text(
            "UPDATE dsip_complaint_portal_links SET enabled = :en WHERE id = :id"
        ), {'en': 1 if data.get('enabled') else 0, 'id': link_id})
        db.commit()
        return jsonify({'success': True})
    except Exception as ex:
        debugException(ex)
        db.rollback()
        return jsonify({'success': False, 'error': str(ex)}), 500
    finally:
        db.close()
