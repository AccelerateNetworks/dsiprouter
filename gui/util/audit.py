"""Audit trail of GUI and API writes.

Two parts, both best effort (an audit failure logs a warning and the
request goes on):

- RequestAuditor: after every write request (any method but GET, HEAD and
  OPTIONS, plus GET/HEAD under the write prefixes and under its own extra
  prefixes: logout and the full backup download are GETs) one JSON line to syslog
  (facility local0, tag dsiprouter-audit) and one row in
  dsip_audit.gui_requests (created by resources/audit/apply.sh): user,
  roles, auth source, endpoint, method, path with the query parameter names
  only, client IP and status. Never request bodies, query values, cookies or
  the Authorization header.
- the DB actor: while a request runs, every statement SQLAlchemy sends sets
  @dsip_actor = '<user>@gui' on its connection first (when it differs), so
  the audit triggers on the kamailio tables record who made the change. A
  connection going back to the pool gets @dsip_actor reset to NULL, and a
  statement run outside a request resets it too, so it never carries over to
  the next request or a cron job. The raw pymysql connections of ocnfraud
  and ai_screening set @dsip_actor themselves, once, when they are opened in
  a request (their db.py); other raw connections (fusionpbx sync) don't go
  through SQLAlchemy: their changes are attributed by the DB account
  (db_user) only.

Stdlib only at import time (the unit tests load it without Flask).
"""
import contextvars
import json
import logging
import logging.handlers
import threading
import time

READ_METHODS = ('GET', 'HEAD', 'OPTIONS')
SYSLOG_TAG = 'dsiprouter-audit'
MAX_PATH = 1024
MAX_PARAM = 64
MAX_FIELD = 255
# after a failed insert, how long the DB part is skipped (seconds)
DB_MISSING_RETRY = 600
DB_ERROR_RETRY = 30
# after a syslog error, how long before the next try (seconds)
SYSLOG_RETRY = 60
# unknown database, unknown table, no INSERT grant: apply.sh not run yet
DB_MISSING_CODES = (1049, 1146, 1142)

INSERT_SQL = (
    'INSERT INTO dsip_audit.gui_requests '
    '(username, roles, auth_source, endpoint, method, path, client_ip, status) '
    'VALUES (:username, :roles, :auth_source, :endpoint, :method, :path, :client_ip, :status)'
)

_log = logging.getLogger('dsiprouter.audit')


def _warn(msg, *args):
    try:
        _log.warning(msg, *args)
    except Exception:
        pass


def _cut(value, n=MAX_FIELD):
    if value is None:
        return None
    value = str(value)
    return value if len(value) <= n else value[:n]


# ---------------------------------------------------------------- what to log

def underPath(path, prefixes):
    """Whether path is one of prefixes or below one, on segment boundaries
    (same rule as shared._underPath, which forkRoleCheck uses)."""
    path = (path or '').rstrip('/') or '/'
    for p in prefixes:
        p = p.rstrip('/') or '/'
        if path == p or path.startswith(p + '/'):
            return True
    return False


def shouldAudit(method, path, write_prefixes, extra_prefixes=()):
    method = (method or '').upper()
    if method not in READ_METHODS:
        return True
    # Flask answers HEAD with the GET view: it has the same side effects
    return method in ('GET', 'HEAD') and (underPath(path, write_prefixes) or underPath(path, extra_prefixes))


def routeOf(request):
    rule = getattr(request, 'url_rule', None)
    return getattr(rule, 'rule', None) or '<no route>'


def auditPath(path, args=None):
    """The path with the query parameter names, never their values."""
    names = []
    for k in (args.keys() if args is not None else ()):
        k = _cut(k, MAX_PARAM)
        if k not in names:
            names.append(k)
    out = (path or '') + ('?' + '&'.join(names) if names else '')
    return out[:MAX_PATH]


def authContext(session, headers=None):
    """(user, roles, auth source) of a request. A GUI login is
    'session:<settings|module|dsip_user>'; the API token is shared, so its
    callers are all 'api-token' (the route checks whether it is valid)."""
    session = session or {}
    if session.get('logged_in'):
        return (_cut(session.get('username')), [str(r) for r in (session.get('user_groups') or [])],
                'session:' + str(session.get('auth_source') or 'unknown'))
    if session.get('complaint_username'):
        return _cut('portal:' + str(session.get('complaint_username'))), [], 'complaint_portal'
    if headers is not None and 'Authorization' in headers:
        return 'api-token', [], 'api_token'
    return None, [], 'none'


def actorFor(user):
    return _cut(f'{user}@gui') if user else None


# ---------------------------------------------------------------- the DB actor

_ACTOR = contextvars.ContextVar('dsip_audit_actor', default=None)
_INFO_KEY = 'dsip_audit_actor'
_UNKNOWN = '\0unknown'  # the connection's value is not known: set it again


def setActor(actor):
    _ACTOR.set(_cut(actor) if actor else None)


def clearActor():
    _ACTOR.set(None)


def currentActor():
    return _ACTOR.get()


def syncActor(conn, cursor, statement, parameters, context, executemany):
    """SQLAlchemy before_cursor_execute: the connection's @dsip_actor follows
    the request that uses it. One dict lookup per statement; a SET only when
    the value changes."""
    want = _ACTOR.get()
    try:
        info = conn.info
    except Exception:
        return
    if info.get(_INFO_KEY) == want:
        return
    try:
        # the statement's own cursor: SET returns no rows, the statement
        # runs on it right after
        cursor.execute('SET @dsip_actor = %s', (want,))
        if want is None:
            info.pop(_INFO_KEY, None)
        else:
            info[_INFO_KEY] = want
    except Exception as ex:
        info[_INFO_KEY] = _UNKNOWN
        _warn('audit: could not set @dsip_actor: %s', type(ex).__name__)


def resetActorOnCheckin(dbapi_connection, connection_record):
    """Pool checkin: a connection back in the pool holds no actor."""
    try:
        info = connection_record.info
        if info.get(_INFO_KEY) is None:
            return
        if dbapi_connection is None:  # invalidated: the next one starts clean
            info.pop(_INFO_KEY, None)
            return
        cur = dbapi_connection.cursor()
        try:
            cur.execute('SET @dsip_actor = NULL')
        finally:
            cur.close()
        info.pop(_INFO_KEY, None)
    except Exception as ex:
        try:
            connection_record.info[_INFO_KEY] = _UNKNOWN
        except Exception:
            pass
        _warn('audit: could not reset @dsip_actor on checkin: %s', type(ex).__name__)


def installActorHooks(engine):
    """Attach the @dsip_actor listeners to a SQLAlchemy engine (once)."""
    from sqlalchemy import event
    if not event.contains(engine, 'before_cursor_execute', syncActor):
        event.listen(engine, 'before_cursor_execute', syncActor)
    if not event.contains(engine, 'checkin', resetActorOnCheckin):
        event.listen(engine, 'checkin', resetActorOnCheckin)


# ---------------------------------------------------------------- request audit

def engineInserter(get_engine):
    """db_insert for RequestAuditor: one parameterized INSERT on the
    SQLAlchemy engine get_engine() returns (None: skip)."""
    def insert(params):
        engine = get_engine()
        if engine is None:
            return
        from sqlalchemy.sql import text
        # gui_requests has no triggers: skip the @dsip_actor round trips
        token = _ACTOR.set(None)
        try:
            with engine.begin() as conn:
                conn.execute(text(INSERT_SQL), params)
        finally:
            _ACTOR.reset(token)
    return insert


def _dbErrorCode(ex):
    orig = getattr(ex, 'orig', ex)
    args = getattr(orig, 'args', ())
    return args[0] if args and isinstance(args[0], int) else None


def _syslogLogger():
    handler = logging.handlers.SysLogHandler(address='/dev/log',
                                             facility=logging.handlers.SysLogHandler.LOG_LOCAL0)
    handler.ident = SYSLOG_TAG + ': '
    handler.setFormatter(logging.Formatter('%(message)s'))
    logger = logging.getLogger(SYSLOG_TAG)
    for h in list(logger.handlers):
        logger.removeHandler(h)
        h.close()
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False  # not into the app log as well
    return logger


class RequestAuditor:
    """Call before() from a before_request hook and after() from an
    after_request hook; neither ever raises."""

    def __init__(self, write_prefixes, db_insert=None, syslog=None, extra_prefixes=()):
        # write_prefixes: GETs that need a write role (the role check's list);
        # extra_prefixes: GETs that are audited besides (logout, backup download)
        self.write_prefixes = tuple(write_prefixes)
        self.extra_prefixes = tuple(extra_prefixes)
        self.db_insert = db_insert
        self.syslog = syslog
        self._syslog_off_until = 0.0
        self._syslog_warned = False
        self._db_off_until = 0.0
        self._db_missing_warned = False
        self._lock = threading.Lock()

    def before(self, request, session):
        """Who is asking, set as the DB actor and returned for after():
        logout clears the session before after_request runs."""
        try:
            ctx = authContext(session, getattr(request, 'headers', None))
            setActor(actorFor(ctx[0]))
            return ctx
        except Exception as ex:
            clearActor()
            _warn('audit: request context failed: %s', type(ex).__name__)
            return None

    def record(self, request, session, response, before=None):
        user, roles, source = authContext(session, getattr(request, 'headers', None))
        if user is None and before and before[0] is not None:
            user, roles, source = before
        return {
            'user': _cut(user),
            'roles': roles,
            'auth': source,
            'endpoint': _cut(getattr(request, 'endpoint', None)),
            'method': _cut(request.method, 16),
            # the route template, not the raw path: a token in a path
            # segment must not reach the log
            'path': auditPath(routeOf(request), getattr(request, 'args', None)),
            'ip': _cut(getattr(request, 'remote_addr', None), 45),
            'status': getattr(response, 'status_code', None),
        }

    def after(self, request, session, response, before=None):
        try:
            if not shouldAudit(request.method, request.path, self.write_prefixes, self.extra_prefixes):
                return
            rec = self.record(request, session, response, before)
        except Exception as ex:
            _warn('audit: request record failed: %s', type(ex).__name__)
            return
        self._toSyslog(rec)
        self._toDb(rec)

    def _toSyslog(self, rec):
        try:
            if self.syslog is None:
                if time.monotonic() < self._syslog_off_until:
                    return
                try:
                    self.syslog = _syslogLogger()
                except OSError as ex:
                    self._syslog_off_until = time.monotonic() + SYSLOG_RETRY
                    if not self._syslog_warned:
                        self._syslog_warned = True
                        _warn('audit: no syslog at /dev/log, request audit goes to the DB only '
                              '(retrying every %ss): %s', SYSLOG_RETRY, ex)
                    return
            self.syslog.info(json.dumps(rec, separators=(',', ':'), default=str))
            self._syslog_warned = False
        except Exception as ex:
            # drop the handler: the next try after the back-off reconnects
            self.syslog = None
            self._syslog_off_until = time.monotonic() + SYSLOG_RETRY
            if not self._syslog_warned:
                self._syslog_warned = True
                _warn('audit: syslog write failed (retrying every %ss): %s', SYSLOG_RETRY, type(ex).__name__)

    def _toDb(self, rec):
        if self.db_insert is None:
            return
        if time.monotonic() < self._db_off_until:
            return
        params = {
            'username': _cut(rec['user']),
            'roles': _cut(','.join(rec['roles'])),
            'auth_source': _cut(rec['auth'], 32),
            'endpoint': rec['endpoint'],
            'method': rec['method'],
            'path': rec['path'],
            'client_ip': rec['ip'],
            'status': rec['status'],
        }
        try:
            self.db_insert(params)
        except Exception as ex:
            code = _dbErrorCode(ex)
            # after the insert: a slow failure (timeout) must not eat the back-off
            now = time.monotonic()
            with self._lock:
                if code in DB_MISSING_CODES:
                    self._db_off_until = now + DB_MISSING_RETRY
                    if not self._db_missing_warned:
                        self._db_missing_warned = True
                        _warn('audit: dsip_audit.gui_requests is missing or not writable (run '
                              'resources/audit/apply.sh); GUI requests go to syslog only')
                else:
                    self._db_off_until = now + DB_ERROR_RETRY
                    _warn('audit: gui_requests insert failed (%s %s); retrying in %ss',
                          type(ex).__name__, code, DB_ERROR_RETRY)
