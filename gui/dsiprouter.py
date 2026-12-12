#!/opt/dsiprouter/venv/bin/python

# make sure the generated source files are imported instead of the template ones
import sys

if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

# all of our standard and project file imports
import os, json, urllib.parse, glob, datetime, csv, logging, signal, bjoern, secrets, time, socket
import importlib.util
import hashlib
import threading
from ansi2html import Ansi2HTMLConverter
from copy import copy
from functools import wraps
from importlib import reload
from flask import Flask, render_template, request, redirect, flash, session, url_for, send_from_directory, Blueprint, Response, g
from flask_wtf.csrf import CSRFProtect
from itsdangerous import URLSafeTimedSerializer
from pygtail import Pygtail
from sqlalchemy import exc as sql_exceptions, Integer
from sqlalchemy.orm import load_only
from sqlalchemy.sql import text, func, select
from sqlalchemy.orm.session import close_all_sessions
from werkzeug import exceptions as http_exceptions
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix
from sysloginit import initSyslogLogger
from shared import updateConfig, getCustomRoutes, debugException, debugEndpoint, forkRoleCheck, \
    stripDictVals, strFieldsToDict, dictToStrFields, allowed_file, showError, IO, objToDict, StatusCodes, \
    loginThrottled, loginFailed, loginFailsClear
from util.networking import safeUriToHost, safeFormatSipUri, safeStripPort
from database import DummySession, createSessionObjects, startSession, settingsTableToDict, \
    DB_ENGINE_NAME, SESSION_LOADER_NAME, settingsToTableFormat, getDsipSettingsTableAsDict, \
    Gateways, Address, InboundMapping, OutboundRoutes, Subscribers, dSIPLCR, UAC, GatewayGroups, \
    Domain, DomainAttrs, dSIPMultiDomainMapping, dSIPHardFwd, dSIPFailFwd, updateDsipSettingsTable, \
    Dispatcher, DsipGwgroup2LB, dSIPUser
from modules import flowroute
from modules.domain.domain_routes import domains
from modules.api.api_routes import api
from modules.api.mediaserver.routes import mediaserver
from modules.api.carriergroups.routes import carriergroups, addCarrierGroups
from modules.api.carriergroups.functions import addUpdateCarriers, displayCarrierGroups, displayCarriers
from modules.api.kamailio.functions import reloadKamailio
from modules.api.licensemanager.classes import WoocommerceError
from modules.api.licensemanager.functions import licenseDictToStateDict, getLicenseStatusFromStateDict, \
    getLicenseStatus
from modules.api.licensemanager.routes import license_manager
from modules.api.auth.routes import user
from modules.enhanced_cdr.routes import enhanced_cdr
from modules.lcr.routes import lcr
from modules.complaint_portal.routes import complaint_portal
from modules.redress.routes import redress
from modules.api.auth.functions import getUserRoles, parseRoleString, lookupUserRoles
from util.security import Credentials, urandomChars, AES_CTR
from util.audit import RequestAuditor, engineInserter, clearActor
from util.ipc import SETTINGS_SHMEM_NAME, STATE_SHMEM_NAME, createSharedMemoryDict, getSharedMemoryDict
from util.parse_json import CreateEncoder
from util.persistence import updatePersistentState, setPersistentState
from util.sysrequests import UPGRADE_LOG, fileRequest, isRequestOngoing, getUpgradeExitCode
from modules.upgrade import UpdateUtils
from modules.ocnfraud import registry as ocnfraud_registry, report as ocnfraud_report, \
    escalation as ocnfraud_escalation, ocn_block as ocnfraud_block, detect as ocnfraud_detect, \
    analytics as ocnfraud_analytics, rmd as ocnfraud_rmd, signer_flip as ocnfraud_signer_flip, \
    tn_mismatch as ocnfraud_tn_mismatch, cert_spc as ocnfraud_cert_spc, caller_block as ocnfraud_caller_block, \
    tn_spam as ocnfraud_tn_spam, call_flags as ocnfraud_call_flags, \
    did_reputation as ocnfraud_did_reputation
from modules.ai_screening import outcomes as ai_screening_outcomes
import settings

# TODO: unit testing per component
# TODO: many of these routes could use some updating...
#       possibly look into this as well when reworking the architecture for API
# TODO: do license checks on login and store in session variables
#       this alleviates the extra requests and can be updated easily
#       marked for implementation in v0.80
# TODO: move settings to read/write from shared memory instead of using module replacement
#       marked for implementation in v0.80
# TODO: go through templates/routes and replace redundant references to settings/globals
#       they are both injected on every request via the context processor
# TODO: remove references to "ipc.sock" / DSIP_IPC_SOCK
#       we moved to shared memory instead of domain sockets for sharing state across processes

# module constants
# position of the upgrade page in the upgrade log, the log itself is written by the handler of the upgrade request
UPGRADE_OFFSET = f'{settings.BACKUP_FOLDER}/upgrade.log.offset'

# module variables
app = Flask(__name__, static_folder="./static", static_url_path="/static")
app.register_blueprint(domains)
app.register_blueprint(api)
app.register_blueprint(mediaserver)
app.register_blueprint(carriergroups)
app.register_blueprint(user)
app.register_blueprint(license_manager)
app.register_blueprint(enhanced_cdr)
app.register_blueprint(lcr)
app.register_blueprint(complaint_portal)
app.register_blueprint(redress)
app.register_blueprint(Blueprint('docs', 'docs', static_url_path='/docs', static_folder=settings.DSIP_DOCS_DIR))
csrf = CSRFProtect(app)
csrf.exempt(api)
csrf.exempt(mediaserver)
csrf.exempt(carriergroups)
csrf.exempt(user)
csrf.exempt(license_manager)
csrf.exempt(enhanced_cdr)
csrf.exempt(lcr)
csrf.exempt(complaint_portal)
numbers_api = flowroute.Numbers()
ansi_converter = Ansi2HTMLConverter(inline=True)
auth_modules = []


def _nanp_display(tn):
    """'4255550100' / '+14255550100' -> '425-555-0100' (anything else unchanged)."""
    d = ''.join(ch for ch in str(tn) if ch.isdigit())
    if len(d) == 11 and d.startswith('1'):
        d = d[1:]
    return f"{d[:3]}-{d[3:6]}-{d[6:]}" if len(d) == 10 else str(tn)


@app.before_first_request
def before_first_request():
    # replace werkzeug and sqlalchemy loggers
    log_handler = initSyslogLogger()
    replaceAppLoggers(log_handler)


@app.before_request
def before_request():
    # set the session lifetime to gui inactive timeout
    # if we are in debug mode force it to last for entire day
    session.permanent = True
    if settings.DEBUG:
        app.permanent_session_lifetime = datetime.timedelta(days=1)
    else:
        app.permanent_session_lifetime = datetime.timedelta(minutes=settings.GUI_INACTIVE_TIMEOUT)
    session.modified = True

    # Roles for every GUI session, then a default-deny write gate for the
    # whole app: once dsip_user accounts can log in, a dsip_guest or a user
    # with no role must not change routing, carriers, settings or services.
    _refreshSessionRoles()
    # who is asking: the DB actor for the audit triggers, and the user for
    # the request audit after logout has cleared the session
    g.dsip_audit_ctx = request_auditor.before(request, session)
    return forkRoleCheck(admin_prefixes=GUI_ADMIN_PREFIXES, exempt_endpoints=GUI_EXEMPT_ENDPOINTS,
                         read_endpoints=GUI_READ_POST_ENDPOINTS, write_prefixes=GUI_WRITE_PREFIXES)


# dsip_admin only, any method: backups, upgrades, service restarts, licenses,
# settings.py rewrites (teleblock/transnexus/stirshaken pages), user and
# complaint-portal account management
GUI_ADMIN_PREFIXES = (
    '/backupandrestore', '/upgrade', '/api/v1/backupandrestore',
    '/api/v1/reload/dsiprouter', '/licensing', '/api/v1/licensing',
    '/teleblock', '/transnexus', '/stirshaken',
    '/api/v1/auth/user', '/complaints/users', '/complaints/links',
)
# need a write role even for GET: lease minting (a GET that creates an
# endpoint and SIP credentials), call recordings (presigned URLs), paid LRN
# dips, outbound ipinfo / ip-api lookups
GUI_WRITE_PREFIXES = (
    '/api/v1/lease', '/enhanced-cdrs/api/recording', '/enhanced-cdrs/api/recordings',
    '/lcr/lrn_lookup', '/lcr/cost', '/complaints/media-ips',
    '/enhanced-cdrs/media-labels/suggest', '/enhanced-cdrs/asn-overrides/suggest',
)
# POST routes that only read
GUI_READ_POST_ENDPOINTS = (
    'enhanced_cdr.getEnhancedCDRS', 'enhanced_cdr.getCdrFilterValues',
)
GUI_EXEMPT_ENDPOINTS = (
    'login', 'logout', 'complaint_portal.portal_login', 'complaint_portal.portal_logout',
)

# GETs audited besides GUI_WRITE_PREFIXES, which stay as they are for the role
# check (a guest must still be able to log out): logout and the full backup
# download
GUI_AUDIT_GET_PREFIXES = ('/logout', '/api/v1/backupandrestore/backup')

# Every write (and every GET under GUI_WRITE_PREFIXES and
# GUI_AUDIT_GET_PREFIXES) to syslog
# (local0, dsiprouter-audit) and dsip_audit.gui_requests; see util/audit.py
# and resources/audit/apply.sh. Never raises, never logs bodies or secrets.
request_auditor = RequestAuditor(GUI_WRITE_PREFIXES, extra_prefixes=GUI_AUDIT_GET_PREFIXES,
                                 db_insert=engineInserter(lambda: globals().get(DB_ENGINE_NAME)))


@app.after_request
def audit_after_request(response):
    try:
        request_auditor.after(request, session, response, g.get('dsip_audit_ctx'))
    except Exception:
        pass
    return response


@app.teardown_request
def audit_teardown_request(exc=None):
    # the next request (or a cron job on this thread) starts without an actor
    clearActor()


def _refreshSessionRoles():
    """Keep session['user_groups'] current: roles live in a signed client
    cookie, so a demoted or deleted dsip_user would otherwise keep them
    until the session expires."""
    if not session.get('logged_in'):
        return
    source = session.get('auth_source')
    if source is None:
        # cookie from before roles existed: only the settings admin had one
        if session.get('username') == settings.DSIP_USERNAME:
            session['user_groups'] = ['dsip_admin']
            session['auth_source'] = 'settings'
        else:
            session.clear()
        return
    if source == 'settings':
        if session.get('username') != settings.DSIP_USERNAME:
            session.clear()
        return
    # static files and logout don't need fresh roles (and shouldn't cost a
    # DB query each); a DB error fails closed to no roles
    if request.endpoint in ('static', 'favicon', 'logout'):
        return
    try:
        roles = lookupUserRoles(session.get('username'))
    except Exception:
        session['user_groups'] = []
        return
    if roles is None and source == 'dsip_user':
        session.clear()  # account deleted
        return
    session['user_groups'] = roles or []


# DEPRECATED: overridden by csrf.exempt(api), need to revist this, marked for review in v0.80
@api.before_request
def api_before_request():
    # for ua to api w/ api token disable csrf
    # we only want csrf checks on service to service requests
    if 'Authorization' not in request.headers:
        csrf.protect()


@app.route('/')
def index():
    try:
        if (settings.DEBUG):
            debugEndpoint()

        if not session.get('logged_in'):
            return render_template('index.html', version=settings.VERSION)
        else:
            action = request.args.get('action')
            return render_template('dashboard.html', show_add_onload=action, version=settings.VERSION)

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/error')
def displayError():
    type = request.args.get("type", "")
    code = int(request.args.get("code", StatusCodes.HTTP_INTERNAL_SERVER_ERROR))
    msg = request.args.get("msg", None)
    return showError(type, code, msg)


def has_permissions(required_groups):
    """
    Check whether the session user has one of the given roles.

    :param required_groups:     list of role names to check for
    :type required_groups:      list
    :return:                    whether the session user has one of the roles
    :rtype:                     bool
    """
    return bool(set(session.get('user_groups', []) or []).intersection(required_groups))


def require_permissions(required_groups):
    """
    Deny access to a route unless the session user has one of the given roles.

    :param required_groups:     list of role names that may access the route
    :type required_groups:      list
    :return:                    decorated route handler
    """
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if not session.get('logged_in'):
                return render_template('index.html', version=settings.VERSION)
            if not has_permissions(required_groups):
                flash('You do not have permission to access this page')
                return redirect(url_for('index'))
            return func(*args, **kwargs)
        return wrapper
    return decorator


@app.route('/backupandrestore')
@require_permissions(['dsip_admin'])
def backupandrestore():
    try:
        if (settings.DEBUG):
            debugEndpoint()

        if not session.get('logged_in'):
            return render_template('index.html', version=settings.VERSION)
        else:
            action = request.args.get('action')
            return render_template('backupandrestore.html', show_add_onload=action, version=settings.VERSION)

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex, log_ex=False, print_ex=True, showstack=False)
        error = "server"
        return showError(type=error)


@app.route('/certificates')
@require_permissions(['dsip_admin', 'dsip_engineer'])
def certificates():
    try:
        if (settings.DEBUG):
            debugEndpoint()

        if not session.get('logged_in'):
            return render_template('index.html', version=settings.VERSION)
        else:
            action = request.args.get('action')
            return render_template('certificates.html', show_add_onload=action, version=settings.VERSION)


    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex, log_ex=False, print_ex=True, showstack=False)
        error = "server"
        return showError(type=error)


@app.route('/favicon.ico')
def favicon():
    return send_from_directory(os.path.join(app.root_path, 'static'),
        'favicon.ico', mimetype='image/vnd.microsoft.icon')



# ── GUI login helpers ────────────────────────────────────────────────────────
# The failed-login throttle lives in shared.py: /api/v1/auth/login uses it too.


def _startGuiSession(username, groups, source):
    """Start a GUI session from a clean cookie (no fixation, no leftover
    complaint-portal keys). source: settings | module | dsip_user."""
    session.clear()
    session.permanent = True  # clear() drops the flag set in before_request
    session['logged_in'] = True
    session['username'] = username
    session['user_groups'] = list(groups)
    session['auth_source'] = source
    loginFailsClear(username)


@app.route('/login', methods=['GET', 'POST'])
def login():
    try:
        if (settings.DEBUG):
            debugEndpoint()

        # redirect GET requests to index
        if request.method == 'GET':
            return redirect(url_for('index'))

        form = stripDictVals(request.form.to_dict())
        if 'username' not in form or 'password' not in form:
            raise http_exceptions.BadRequest('Username and Password are required')
        elif not isinstance(form['username'], str) or not isinstance(form['password'], str):
            raise http_exceptions.BadRequest('Username or Password is malformed')

        # Get Environment Variables if in debug mode
        # This is the only case we allow plain text password comparison
        if settings.DEBUG:
            settings.DSIP_USERNAME = os.getenv('DSIP_USERNAME', settings.DSIP_USERNAME)
            settings.DSIP_PASSWORD = os.getenv('DSIP_PASSWORD', settings.DSIP_PASSWORD)

        if loginThrottled(form['username']):
            flash('Too many failed logins, try again later')
            return redirect(url_for('index'))

        # if username valid, hash password and compare with stored password.
        # The settings admin's name is reserved in any case (the dsip_user
        # check is case-insensitive), so ADMIN never falls through either.
        if form['username'].lower() == str(settings.DSIP_USERNAME).strip().lower():
            try:
                if isinstance(settings.DSIP_PASSWORD, bytes):
                    pwcheck = Credentials.hashCreds(form['password'], settings.DSIP_PASSWORD[-(Credentials.SALT_LEN * 2):])
                else:
                    pwcheck = form['password']
                matched = secrets.compare_digest(pwcheck, settings.DSIP_PASSWORD)
            except (ValueError, TypeError):
                # hashCreds refuses passwords over 64 bytes: a failed login, not a 500
                matched = False

            if matched and form['username'] == settings.DSIP_USERNAME:
                _startGuiSession(form['username'], ['dsip_admin'], 'settings')
                return redirect(url_for('index'))
            # the settings admin's name never falls through to other logins
            loginFailed(form['username'])
            flash('Wrong Username or Password')
            return redirect(url_for('index'))

        # Check for user in other auth modules
        for auth_mod in auth_modules:
            if auth_mod.authenticate(form['username'], form['password']):
                _startGuiSession(form['username'], getUserRoles(form['username']), 'module')
                return redirect(url_for('index'))

        # Authenticate against the dsip_user table (multi-user support)
        # Passwords are AES-CTR encrypted (same scheme as /api/v1/auth/login)
        db = startSession()
        try:
            db_user = db.query(dSIPUser).filter(dSIPUser.username == form['username']).first()
            if db_user is not None and db_user.password:
                # Compare SHA-256 digests of the bytes: secrets.compare_digest
                # raises TypeError on non-ASCII str, and a corrupt ciphertext
                # must fail the login, not reach the error handler.
                try:
                    stored = hashlib.sha256(AES_CTR.decrypt(db_user.password, decode=False)).digest()
                    provided = hashlib.sha256(str(form['password']).encode('utf-8')).digest()
                except Exception:
                    stored, provided = None, b''
                if stored is not None and secrets.compare_digest(stored, provided):
                    _startGuiSession(form['username'], parseRoleString(db_user.roles), 'dsip_user')
                    return redirect(url_for('index'))
        finally:
            db.close()

        # if we got here auth failed
        loginFailed(form['username'])
        flash('Wrong Username or Password')
        return redirect(url_for('index'))

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/logout')
def logout():
    try:
        if (settings.DEBUG):
            debugEndpoint()

        # also drops any complaint-portal session in the same cookie
        session.clear()
        return redirect(url_for('index'))

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


app.add_url_rule('/carriergroups', view_func=displayCarrierGroups, methods=['GET'])
app.add_url_rule('/carriergroups/<int:gwgroup>', view_func=displayCarrierGroups, methods=['GET'])


@app.route('/carriergroups', methods=['POST'])
def addUpdateCarrierGroups():
    """
    Add or Update a group of carriers
    """

    # TODO: toss this in a decorator func with error handling and use for gui auth checks
    if not session.get('logged_in'):
        return redirect(url_for('index'))

    return addCarrierGroups()


@app.route('/carriergroupdelete', methods=['POST'])
def deleteCarrierGroups():
    """
    Delete a group of carriers
    """

    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        form = stripDictVals(request.form.to_dict())

        gwgroup = form['gwgroup']
        gwlist = form['gwlist'] if 'gwlist' in form else ''

        Gwgroup = db.query(GatewayGroups).filter(GatewayGroups.id == gwgroup)
        gwgroup_row = Gwgroup.first()
        if gwgroup_row is None:
            return displayCarrierGroups()

        db.query(Address).filter(
            Address.tag.regexp_match(f'gwgroup:{gwgroup}(,|$)')
        ).delete(synchronize_session=False)
        db.query(UAC).filter(
            UAC.l_uuid == gwgroup_row.id
        ).delete(synchronize_session=False)
        db.query(Dispatcher).filter(
            Dispatcher.setid == gwgroup
        ).delete(synchronize_session=False)
        # validate this group has gateways assigned to it
        if len(gwlist) > 0:
            GWs = db.query(Gateways).filter(Gateways.gwid.in_(list(map(int, gwlist.split(",")))))
            GWs.delete(synchronize_session=False)
        Gwgroup.delete(synchronize_session=False)

        db.commit()
        getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True
        return displayCarrierGroups()

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()


app.add_url_rule('/carriers', view_func=displayCarriers, methods=['GET'])
app.add_url_rule('/carriers/<int:gwid>', view_func=displayCarriers, methods=['GET'])
app.add_url_rule('/carriers/group/<int:gwgroup>', view_func=displayCarriers, methods=['GET'])
app.add_url_rule('/carriers', view_func=addUpdateCarriers, methods=['POST'])


@app.route('/carrierdelete', methods=['POST'])
def deleteCarriers():
    """
    Delete a carrier
    """

    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        form = stripDictVals(request.form.to_dict())

        gwid = form['gwid']
        hostname = form['ip_addr'] if len(form['ip_addr']) > 0 else ''
        gwgroup = form['gwgroup'] if 'gwgroup' in form else ''
        related_rules = json.loads(form['related_rules']) if 'related_rules' in form else ''

        sip_addr = safeUriToHost(hostname, default_port=5060)

        Gateway = db.query(Gateways).filter(Gateways.gwid == gwid)
        Gateway_Row = Gateway.first()
        gw_fields = strFieldsToDict(Gateway_Row.description)

        # find associated gwgroup if not provided
        if len(gwgroup) <= 0:
            gwgroup = gw_fields['gwgroup'] if 'gwgroup' in gw_fields else ''

        # remove associated address if exists
        if 'addr_id' in gw_fields:
            Addr = db.query(Address).filter(Address.id == gw_fields['addr_id'])
            Addr.delete(synchronize_session=False)

        # grab any related carrier groups
        Gatewaygroups = db.execute(
            text('SELECT * FROM dr_gw_lists WHERE FIND_IN_SET(:gwid, dr_gw_lists.gwlist)'),
            {'gwid': gwid}
        )

        # remove gateway
        Gateway.delete(synchronize_session=False)

        # remove from carrier from dispatcher
        db.query(Dispatcher).filter(
            Dispatcher.description.regexp_match(f'gwid={gwid}(;|$)')
        ).delete(synchronize_session=False)

        # remove carrier from gwlist in carrier group
        for Gatewaygroup in Gatewaygroups:
            gwlist = list(filter(None, Gatewaygroup[1].split(",")))
            gwlist.remove(gwid)
            db.query(GatewayGroups).filter(GatewayGroups.id == str(Gatewaygroup[0])).update(
                {'gwlist': ','.join(gwlist)}, synchronize_session=False)

        # remove carrier from gwlist in carrier rules
        if len(related_rules) > 0:
            rule_ids = related_rules.keys()
            rules = db.query(OutboundRoutes).filter(OutboundRoutes.ruleid.in_(rule_ids)).all()
            for rule in rules:
                gwlist = list(filter(None, rule.gwlist.split(",")))
                gwlist.remove(gwid)
                rule.gwlist = ','.join(gwlist)

        db.commit()
        getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True
        return displayCarriers(gwgroup=gwgroup)

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()


@app.route('/endpointgroups')
def displayEndpointGroups():
    """
    Display Endpoint Groups / Endpoints in the view
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        # NOTE: not including IPv6 address here as we only need to connect over IPv4 to fusion DB
        return render_template('endpointgroups.html', dsiprouter_ip=settings.EXTERNAL_IP_ADDR,
            DEFAULT_auth_domain=settings.DEFAULT_AUTH_DOMAIN)

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/numberenrichment')
def displayNumberEnrichment():
    """
    Display Endpoint Groups / Endpoints in the view
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        return render_template('dnid_enrichment.html')

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/cdrs')
def displayCDRS():
    """
    Display Endpoint Groups / Endpoints in the view
    """
    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        license_status = getLicenseStatus(license_tag='DSIP_CORE')
        if license_status == 0:
            return render_template('license_required.html', msg='DSIP_CORE license is required to use this feature')

        if license_status == 1:
            return render_template('license_required.html', msg='license is not valid, ensure your license is still active')

        if license_status == 2:
            return render_template('license_required.html', msg='license is associated with another machine, re-associate it with this machine first')


        return render_template('cdrs.html')

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/licensing')
def displayLicenseManager():
    """
    Display License Manager page
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        return render_template('license_manager.html')

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


# TODO: why are we doing this weird api workaround, instead of making the gui and api separate??
@app.route('/endpointgroups', methods=['POST'])
def addUpdateEndpointGroups():
    """
    Add or Update a PBX / Endpoint
    """

    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        # form = stripDictVals(request.form.to_dict())
        #
        # TODO: change ip_addr field to hostname or domainname, we already support this
        # gwid = form['gwid']
        # gwgroupid = request.form.get("gwgroup", None)
        name = request.form.get("name", None)
        # ip_addr = request.form.get("ip_addr", None)
        # strip = form['strip'] if len(form['strip']) > 0 else "0"
        # prefix = form['prefix'] if len(form['prefix']) > 0 else ""
        # authtype = form['authtype']
        # fusionpbx_db_server = form['fusionpbx_db_server']
        # fusionpbx_db_username = form['fusionpbx_db_username']
        # fusionpbx_db_password = form['fusionpbx_db_password']
        # auth_username = form['auth_username']
        # auth_password = form['auth_password']
        # auth_domain = form['auth_domain'] if len(form['auth_domain']) > 0 else settings.DEFAULT_AUTH_DOMAIN
        # calllimit = form['calllimit'] if len(form['calllimit']) > 0 else ""
        #
        # multi_tenant_domain_enabled = False
        # multi_tenant_domain_type = dSIPMultiDomainMapping.FLAGS.TYPE_UNKNOWN.value
        # single_tenant_domain_enabled = False
        # single_tenant_domain_type = dSIPDomainMapping.FLAGS.TYPE_UNKNOWN.value

        if name is not None:
            Gwgroup = GatewayGroups(name, type=settings.FLT_PBX)
            db.add(Gwgroup)
            db.commit()

        getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True
        return displayEndpointGroups()

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()


# TODO: is this route still in use?
@app.route('/pbxdelete', methods=['POST'])
def deletePBX():
    """
    Delete a PBX / Endpoint
    """

    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        form = stripDictVals(request.form.to_dict())

        gwid = form['gwid']
        name = form['name']

        gateway = db.query(Gateways).filter(Gateways.gwid == gwid)
        gateway.delete(synchronize_session=False)
        address = db.query(Address).filter(
            Address.tag.regexp_match(f'name:{name}(,|$)')
        )
        address.delete(synchronize_session=False)
        subscriber = db.query(Subscribers).filter(Subscribers.rpid == gwid)
        subscriber.delete(synchronize_session=False)
        address.delete(synchronize_session=False)

        domainmultimapping = db.query(dSIPMultiDomainMapping).filter(dSIPMultiDomainMapping.pbx_id == gwid)
        res = domainmultimapping.options(load_only("domain_list", "attr_list")).first()
        if res is not None:
            # make sure mapping has domains
            if len(res.domain_list) > 0:
                domains = list(map(int, filter(None, res.domain_list.split(","))))
                domain = db.query(Domain).filter(Domain.id.in_(domains))
                domain.delete(synchronize_session=False)
            # make sure mapping has attributes
            if len(res.attr_list) > 0:
                attrs = list(map(int, filter(None, res.attr_list.split(","))))
                domainattrs = db.query(DomainAttrs).filter(DomainAttrs.id.in_(attrs))
                domainattrs.delete(synchronize_session=False)

            # delete the entry in the multi domain mapping table
            domainmultimapping.delete(synchronize_session=False)

        db.commit()
        getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True
        return displayEndpointGroups()

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()


@app.route('/inboundmapping')
def displayInboundMapping():
    """
    Displaying of dr_rules table (inbound routes only)\n
    Partially Supports rule definitions for Kamailio Drouting module\n
    Documentation: `Drouting module <https://kamailio.org/docs/modules/4.4.x/modules/drouting.html>`_
    """

    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        res = db.execute(
            text("""
SELECT * FROM (
    SELECT r.ruleid, r.groupid, r.prefix, r.gwlist, r.description AS rule_description, g.id AS gwgroupid, g.description AS gwgroup_description FROM dr_rules AS r LEFT JOIN dr_gw_lists AS g ON g.id = REPLACE(r.gwlist, '#', '') WHERE r.groupid = :flt_inbound
) AS t1 LEFT JOIN (
    SELECT hf.dr_ruleid AS hf_ruleid, hf.dr_groupid AS hf_groupid, hf.did AS hf_fwddid, g.id AS hf_gwgroupid FROM dsip_hardfwd AS hf LEFT JOIN dr_rules AS r ON hf.dr_groupid = r.groupid LEFT JOIN dr_gw_lists AS g ON g.id = REPLACE(r.gwlist, '#', '') WHERE hf.dr_groupid <> :flt_outbound
    UNION ALL
    SELECT hf.dr_ruleid AS hf_ruleid, hf.dr_groupid AS hf_groupid, hf.did AS hf_fwddid, NULL AS hf_gwgroupid FROM dsip_hardfwd AS hf LEFT JOIN dr_rules AS r ON hf.dr_ruleid = r.ruleid WHERE hf.dr_groupid = :flt_outbound
) AS t2 ON t1.ruleid = t2.hf_ruleid LEFT JOIN (
    SELECT ff.dr_ruleid AS ff_ruleid, ff.dr_groupid AS ff_groupid, ff.did AS ff_fwddid, g.id AS ff_gwgroupid FROM dsip_failfwd AS ff LEFT JOIN dr_rules AS r ON ff.dr_groupid = r.groupid LEFT JOIN dr_gw_lists AS g ON g.id = REPLACE(r.gwlist, '#', '') WHERE ff.dr_groupid <> :flt_outbound
    UNION ALL
    SELECT ff.dr_ruleid AS ff_ruleid, ff.dr_groupid AS ff_groupid, ff.did AS ff_fwddid, NULL AS ff_gwgroupid FROM dsip_failfwd AS ff LEFT JOIN dr_rules AS r ON ff.dr_ruleid = r.ruleid WHERE ff.dr_groupid = :flt_outbound
) AS t3 ON t1.ruleid = t3.ff_ruleid"""), {"flt_inbound": settings.FLT_INBOUND, "flt_outbound": settings.FLT_OUTBOUND})

        epgroups = db.query(GatewayGroups).filter(
            GatewayGroups.description.regexp_match(GatewayGroups.FILTER.ENDPOINT.value)
        ).all()
        gwgroups = db.query(GatewayGroups).filter(
            GatewayGroups.description.regexp_match(GatewayGroups.FILTER.ENDPOINT_OR_CARRIER.value)
        ).all()

        gatewayList = db.query(Gateways).all()

        # sort endpoint groups by name
        epgroups.sort(key=lambda x: strFieldsToDict(x.description)['name'].lower())
        # sort gateway groups by type then by name
        gwgroups.sort(key=lambda x: (strFieldsToDict(x.description)['type'], strFieldsToDict(x.description)['name'].lower()))

        dids = []
        if len(settings.FLOWROUTE_ACCESS_KEY) > 0 and len(settings.FLOWROUTE_SECRET_KEY) > 0:
            try:
                dids = numbers_api.getNumbers()
            except http_exceptions.HTTPException as ex:
                debugException(ex)
                return showError(type="http", code=ex.code, msg="Flowroute Credentials Not Valid")

        return render_template('inboundmapping.html', rows=res, gwgroups=gwgroups, epgroups=epgroups, imported_dids=dids, gatewayList=gatewayList)

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()


@app.route('/inboundmapping', methods=['POST'])
def addUpdateInboundMapping():
    """
    Adding and Updating of dr_rules table (inbound routes only)\n
    Partially Supports rule definitions for Kamailio Drouting module\n
    Documentation: `Drouting module <https://kamailio.org/docs/modules/4.4.x/modules/drouting.html>`_
    """

    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        form = stripDictVals(request.form.to_dict())

        # get form data
        ruleid = form['ruleid'] if 'ruleid' in form else None
        gwgroupid = form['gwgroupid'] if 'gwgroupid' in form and form['gwgroupid'] != "0" else ''
        prefix = form['prefix'] if 'prefix' in form else ''
        desc_dict = {'name': form['rulename']} if 'rulename' in form else {}
        hardfwd_enabled = int(form['hardfwd_enabled'])
        hf_gwgroupid = form['hf_gwgroupid'] if 'hf_gwgroupid' in form and form['hf_gwgroupid'] != "0" else ''
        hf_groupid = form['hf_groupid'] if 'hf_groupid' in form else ''
        hf_fwddid = form['hf_fwddid'] if 'hf_fwddid' in form else ''
        failfwd_enabled = int(form['failfwd_enabled'])
        ff_gwgroupid = form['ff_gwgroupid'] if 'ff_gwgroupid' in form and form['ff_gwgroupid'] != "0" else ''
        ff_groupid = form['ff_groupid'] if 'ff_groupid' in form else ''
        ff_fwddid = form['ff_fwddid'] if 'ff_fwddid' in form else ''

        fwdgroupid = None

        # TODO: seperate redundant code into functions
        # TODO  need to add support for updating and deleting a LB Rule

        # Adding
        if not ruleid:
            inserts = []

            # don't allow duplicate entries
            if db.query(InboundMapping).filter(InboundMapping.prefix == prefix).filter(InboundMapping.groupid == settings.FLT_INBOUND).scalar():
                raise http_exceptions.BadRequest("Duplicate DID's are not allowed")

            if "lb_" in gwgroupid:
                x = gwgroupid.split("_")
                gwgroupid = x[1]
                desc_dict['lb_enabled'] = '1'
            else:
                desc_dict['lb_enabled'] = '0'
            description = dictToStrFields(desc_dict)
            # we only support a single gwgroup at this time
            gwlist = '#{}'.format(gwgroupid) if len(gwgroupid) > 0 else ''
            #     dispatcher_id = x[2].zfill(4)
            #
            #     Gateway = db.query(Gateways).filter(Gateways.description.like("%drouting_to_dispatcher%"), Gateways.address == "localhost", Gateways.strip == 0, Gateways.pri_prefix == dispatcher_id, Gateways.type == settings.FLT_PBX).first()
            #
            #     if not Gateway:
            #         # Create a gateway
            #         Gateway = Gateways("drouting_to_dispatcher", "localhost", 0, dispatcher_id, settings.FLT_PBX, gwgroup=gwgroupid)
            #
            #         db.add(Gateway)
            #         db.flush()
            #
            #     addresses = [Address("myself", settings.INTERNAL_IP_ADDR, 32, 1, gwgroup=gwgroupid)]
            #     if settings.IPV6_ENABLED:
            #         addresses.append(Address("myself", settings.INTERNAL_IP6_ADDR, 32, 1, gwgroup=gwgroupid))
            #     db.add_all(addresses)
            #
            #     # Define an Inbound Mapping that maps to the newly created gateway
            #     gwlist = Gateway.gwid
            #     IMap = InboundMapping(settings.FLT_INBOUND, prefix, gwlist, description)
            #     db.add(IMap)
            #
            #     db.commit()
            #     return displayInboundMapping()

            IMap = InboundMapping(settings.FLT_INBOUND, prefix, gwlist, description)
            inserts.append(IMap)

            # find last rule in dr_rules
            res = db.execute(
                text("SELECT AUTO_INCREMENT FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA=:db_name AND TABLE_NAME='dr_rules'"),
                {"db_name": settings.KAM_DB_NAME}
            ).first()
            ruleid = int(res[0])

            if hardfwd_enabled:
                # when gwgroup is set we need to create a dr_rule that maps to the gwlist of that gwgroup
                if len(hf_gwgroupid) > 0:
                    gwlist = '#{}'.format(hf_gwgroupid)

                    # find last forwarding rule
                    lastfwd = db.query(InboundMapping).filter(InboundMapping.groupid >= settings.FLT_FWD_MIN).order_by(
                        InboundMapping.groupid.desc()).first()

                    # Start forwarding routes with a groupid set in settings (default is 20000)
                    if lastfwd is None:
                        fwdgroupid = settings.FLT_FWD_MIN
                    else:
                        fwdgroupid = int(lastfwd.groupid) + 1

                    hfwd = InboundMapping(fwdgroupid, '', gwlist, 'name:Hard Forward from {} to DID {}'.format(prefix, hf_fwddid))
                    inserts.append(hfwd)
                # if no gwgroup selected we dont need dr_rules we set dr_groupid to FLT_OUTBOUND and we create hardfwd/failfwd rules
                else:
                    fwdgroupid = settings.FLT_OUTBOUND

                hfwd_htable = dSIPHardFwd(ruleid, hf_fwddid, fwdgroupid)
                inserts.append(hfwd_htable)

            if failfwd_enabled:
                # when gwgroup is set we need to create a dr_rule that maps to the gwlist of that gwgroup
                if len(ff_gwgroupid) > 0:
                    gwlist = '#{}'.format(ff_gwgroupid)

                    # skip lookup if we just found the groupid
                    if fwdgroupid is not None:
                        fwdgroupid += 1
                    else:
                        # find last forwarding rule
                        lastfwd = db.query(InboundMapping).filter(InboundMapping.groupid >= settings.FLT_FWD_MIN).order_by(
                            InboundMapping.groupid.desc()).first()

                        # Start forwarding routes with a groupid set in settings (default is 20000)
                        if lastfwd is None:
                            fwdgroupid = settings.FLT_FWD_MIN
                        else:
                            fwdgroupid = int(lastfwd.groupid) + 1

                    ffwd = InboundMapping(fwdgroupid, '', gwlist, 'name:Failover Forward from {} to DID {}'.format(prefix, ff_fwddid))
                    inserts.append(ffwd)
                # if no gwgroup selected we dont need dr_rules we set dr_groupid to FLT_OUTBOUND and we create hardfwd/failfwd rules
                else:
                    fwdgroupid = settings.FLT_OUTBOUND

                ffwd_htable = dSIPFailFwd(ruleid, ff_fwddid, fwdgroupid)
                inserts.append(ffwd_htable)

            db.add_all(inserts)

            # enabling/disabling load balancing on one route must enable them all due to current limitations
            db.flush()
            if desc_dict['lb_enabled'] == '1':
                lb_find = 'lb_enabled:0'
                lb_repl = 'lb_enabled:1'
            else:
                lb_find = 'lb_enabled:1'
                lb_repl = 'lb_enabled:0'
            for row in db.query(InboundMapping).filter(
                InboundMapping.groupid == settings.FLT_INBOUND
            ).filter(
                InboundMapping.gwlist == IMap.gwlist
            ).filter(
                InboundMapping.ruleid != IMap.ruleid
            ):
                row.description = row.description.replace(lb_find, lb_repl)

        # Updating
        else:
            inserts = []

            if "lb_" in gwgroupid:
                # logging.info("In the load balancing update logic")
                x = gwgroupid.split("_")
                gwgroupid = x[1]
                desc_dict['lb_enabled'] = '1'
            else:
                desc_dict['lb_enabled'] = '0'
            description = dictToStrFields(desc_dict)
            # we only support a single gwgroup at this time
            gwlist = '#{}'.format(gwgroupid) if len(gwgroupid) > 0 else ''
            # dispatcher_id = x[2].zfill(4)
            #
            # # logging.info("Searching for the gateway by description")
            # # Create a gateway
            # Gateway = db.query(Gateways).filter(Gateways.description.like(gwgroupid) & Gateways.description.like("lb:{}".format(dispatcher_id))).first()
            # if Gateway:
            #     logging.info("Gateway found")
            #     fields = strFieldsToDict(Gateway.description)
            #     fields['lb'] = dispatcher_id
            #     fields['gwgroup'] = gwgroupid
            #     Gateway.update({'prefix': dispatcher_id, 'description': dictToStrFields(fields)})
            # else:
            #     # logging.info("Gateway not found")
            #     Gateway = db.query(Gateways).filter(Gateways.description.like("%drouting_to_dispatcher%"), Gateways.address == "localhost", Gateways.strip == 0, Gateways.pri_prefix == dispatcher_id, Gateways.type == settings.FLT_PBX).first()
            #     if not Gateway:
            #         logging.info("Gateway not found, creating new gateway")
            #         # Create a gateway
            #         Gateway = Gateways("drouting_to_dispatcher", "localhost", 0, dispatcher_id, settings.FLT_PBX, gwgroup=gwgroupid)
            #         db.add(Gateway)
            #         db.flush()
            #
            #     # Gateway = Gateways("drouting_to_dispatcher", "localhost", 0, dispatcher_id, settings.FLT_PBX, gwgroup=gwgroupid)
            #     # db.add(Gateway)
            #
            # db.flush()
            # # Assign Gateway id to the gateway list
            # gwlist = Gateway.gwid
            #
            # try:
            #     if not db.query(Address).filter(Address.ip_addr == settings.INTERNAL_IP_ADDR).scalar():
            #         db.add(Address("myself", settings.INTERNAL_IP_ADDR, 32, 1, gwgroup=gwgroupid))
            #     if settings.IPV6_ENABLED:
            #         if not db.query(Address).filter(Address.ip_addr == settings.INTERNAL_IP6_ADDR).scalar():
            #             db.add(Address("myself", settings.INTERNAL_IP6_ADDR, 32, 1, gwgroup=gwgroupid))
            # except sql_exceptions.MultipleResultsFound as ex:
            #     logging.info("Multiple Address rows found")

            IMap = db.query(InboundMapping).filter(InboundMapping.ruleid == ruleid).first()
            IMap.prefix = prefix
            IMap.gwlist = gwlist
            IMap.description = description

            hardfwd_exists = True if db.query(dSIPHardFwd).filter(dSIPHardFwd.dr_ruleid == ruleid).scalar() else False
            db.flush()

            if hardfwd_enabled:

                # create fwd htable if it does not exist
                if not hardfwd_exists:
                    # only create rule if gwgroup has been selected
                    if len(hf_gwgroupid) > 0:
                        gwlist = '#{}'.format(hf_gwgroupid)

                        # find last forwarding rule
                        lastfwd = db.query(InboundMapping).filter(InboundMapping.groupid >= settings.FLT_FWD_MIN).order_by(
                            InboundMapping.groupid.desc()).first()

                        # Start forwarding routes with a groupid set in settings (default is 20000)
                        if lastfwd is None:
                            fwdgroupid = settings.FLT_FWD_MIN
                        else:
                            fwdgroupid = int(lastfwd.groupid) + 1

                        hfwd = InboundMapping(fwdgroupid, '', gwlist, 'name:Hard Forward from {} to DID {}'.format(prefix, hf_fwddid))
                        inserts.append(hfwd)
                    # if no gwgroup selected we dont need dr_rules we set dr_groupid to FLT_OUTBOUND and we create htable
                    else:
                        fwdgroupid = settings.FLT_OUTBOUND

                    hfwd_htable = dSIPHardFwd(ruleid, hf_fwddid, fwdgroupid)
                    inserts.append(hfwd_htable)

                # update existing fwd htable
                else:
                    # intially set fwdgroupid to update (if we create new rule it will change)
                    fwdgroupid = int(hf_groupid) if len(hf_gwgroupid) > 0 else settings.FLT_OUTBOUND

                    # only update rule if one exists, which we know only happens if groupid != FLT_OUTBOUND
                    if hf_groupid != str(settings.FLT_OUTBOUND):
                        # if gwgroup is selected we update the rule, if not selected we delete the rule
                        if len(hf_gwgroupid) > 0:
                            gwlist = '#{}'.format(hf_gwgroupid)
                            db.query(InboundMapping).filter(InboundMapping.groupid == hf_groupid).update(
                                {'prefix': '', 'gwlist': gwlist, 'description': 'name:Hard Forward from {} to DID {}'.format(prefix, hf_fwddid)},
                                synchronize_session=False)
                        else:
                            hf_rule = db.query(InboundMapping).filter(
                                ((InboundMapping.groupid == hf_groupid) & (InboundMapping.groupid != settings.FLT_OUTBOUND)) |
                                ((InboundMapping.ruleid == ruleid) & (InboundMapping.groupid == settings.FLT_OUTBOUND)))
                            if hf_rule.scalar():
                                hf_rule.delete(synchronize_session=False)
                    else:
                        # if gwgroup is selected we create the rule
                        if len(hf_gwgroupid) > 0:
                            gwlist = '#{}'.format(hf_gwgroupid)

                            # find last forwarding rule
                            lastfwd = db.query(InboundMapping).filter(InboundMapping.groupid >= settings.FLT_FWD_MIN).order_by(
                                InboundMapping.groupid.desc()).first()

                            # Start forwarding routes with a groupid set in settings (default is 20000)
                            if lastfwd is None:
                                fwdgroupid = settings.FLT_FWD_MIN
                            else:
                                fwdgroupid = int(lastfwd.groupid) + 1

                            hfwd = InboundMapping(fwdgroupid, '', gwlist, 'name:Hard Forward from {} to DID {}'.format(prefix, hf_fwddid))
                            inserts.append(hfwd)

                    db.query(dSIPHardFwd).filter(dSIPHardFwd.dr_ruleid == ruleid).update(
                        {'did': hf_fwddid, 'dr_groupid': fwdgroupid}, synchronize_session=False)

            else:
                # delete existing fwd htable and possibly fwd rule
                if hardfwd_exists:
                    hf_rule = db.query(InboundMapping).filter(
                        ((InboundMapping.groupid == hf_groupid) & (InboundMapping.groupid != settings.FLT_OUTBOUND)) |
                        ((InboundMapping.ruleid == ruleid) & (InboundMapping.groupid == settings.FLT_OUTBOUND)))
                    if hf_rule.scalar():
                        hf_rule.delete(synchronize_session=False)
                    hf_htable = db.query(dSIPHardFwd).filter(dSIPHardFwd.dr_ruleid == ruleid)
                    hf_htable.delete(synchronize_session=False)

            failfwd_exists = True if db.query(dSIPFailFwd).filter(dSIPFailFwd.dr_ruleid == ruleid).scalar() else False
            db.flush()

            if failfwd_enabled:

                # create fwd htable if it does not exist
                if not failfwd_exists:
                    # only create rule if gwgroup has been selected
                    if len(ff_gwgroupid) > 0:
                        gwlist = '#{}'.format(ff_gwgroupid)

                        # find last forwarding rule
                        lastfwd = db.query(InboundMapping).filter(InboundMapping.groupid >= settings.FLT_FWD_MIN).order_by(
                            InboundMapping.groupid.desc()).first()

                        # Start forwarding routes with a groupid set in settings (default is 20000)
                        if lastfwd is None:
                            fwdgroupid = settings.FLT_FWD_MIN
                        else:
                            fwdgroupid = int(lastfwd.groupid) + 1

                        ffwd = InboundMapping(fwdgroupid, '', gwlist, 'name:Failover Forward from {} to DID {}'.format(prefix, ff_fwddid))
                        inserts.append(ffwd)
                    # if no gwgroup selected we dont need dr_rules we set dr_groupid to FLT_OUTBOUND and we create htable
                    else:
                        fwdgroupid = settings.FLT_OUTBOUND

                    ffwd_htable = dSIPFailFwd(ruleid, ff_fwddid, fwdgroupid)
                    inserts.append(ffwd_htable)

                # update existing fwd htable
                else:
                    # intially set fwdgroupid to update (if we create new rule it will change)
                    fwdgroupid = int(ff_groupid) if len(ff_gwgroupid) > 0 else settings.FLT_OUTBOUND

                    # only update rule if one exists, which we know only happens if groupid != FLT_OUTBOUND
                    if ff_groupid != str(settings.FLT_OUTBOUND):
                        # if gwgroup is selected we update the rule, if not selected we delete the rule
                        if len(ff_gwgroupid) > 0:
                            gwlist = '#{}'.format(ff_gwgroupid)
                            db.query(InboundMapping).filter(InboundMapping.groupid == ff_groupid).update(
                                {'prefix': '', 'gwlist': gwlist, 'description': 'name:Failover Forward from {} to DID {}'.format(prefix, ff_fwddid)},
                                synchronize_session=False)
                        else:
                            ff_rule = db.query(InboundMapping).filter(
                                ((InboundMapping.groupid == ff_groupid) & (InboundMapping.groupid != settings.FLT_OUTBOUND)) |
                                ((InboundMapping.ruleid == ruleid) & (InboundMapping.groupid == settings.FLT_OUTBOUND)))
                            if ff_rule.scalar():
                                ff_rule.delete(synchronize_session=False)
                    else:
                        # if gwgroup is selected we create the rule
                        if len(ff_gwgroupid) > 0:
                            gwlist = '#{}'.format(ff_gwgroupid)

                            # find last forwarding rule
                            lastfwd = db.query(InboundMapping).filter(InboundMapping.groupid >= settings.FLT_FWD_MIN).order_by(
                                InboundMapping.groupid.desc()).first()

                            # Start forwarding routes with a groupid set in settings (default is 20000)
                            if lastfwd is None:
                                fwdgroupid = settings.FLT_FWD_MIN
                            else:
                                fwdgroupid = int(lastfwd.groupid) + 1

                            ffwd = InboundMapping(fwdgroupid, '', gwlist, 'name:Failover Forward from {} to DID {}'.format(prefix, ff_fwddid))
                            inserts.append(ffwd)

                    db.query(dSIPFailFwd).filter(dSIPFailFwd.dr_ruleid == ruleid).update(
                        {'did': ff_fwddid, 'dr_groupid': fwdgroupid}, synchronize_session=False)

            else:
                # delete existing fwd htable and possibly fwd rule
                if failfwd_exists:
                    ff_rule = db.query(InboundMapping).filter(
                        ((InboundMapping.groupid == ff_groupid) & (InboundMapping.groupid != settings.FLT_OUTBOUND)) |
                        ((InboundMapping.ruleid == ruleid) & (InboundMapping.groupid == settings.FLT_OUTBOUND)))
                    if ff_rule.scalar():
                        ff_rule.delete(synchronize_session=False)
                    ff_htable = db.query(dSIPFailFwd).filter(dSIPFailFwd.dr_ruleid == ruleid)
                    ff_htable.delete(synchronize_session=False)

            if len(inserts) > 0:
                db.add_all(inserts)

            # enabling/disabling load balancing on one route must enable them all due to current limitations
            db.flush()
            if desc_dict['lb_enabled'] == '1':
                lb_find = 'lb_enabled:0'
                lb_repl = 'lb_enabled:1'
            else:
                lb_find = 'lb_enabled:1'
                lb_repl = 'lb_enabled:0'
            for row in db.query(InboundMapping).filter(
                InboundMapping.groupid == settings.FLT_INBOUND
            ).filter(
                InboundMapping.gwlist == IMap.gwlist
            ).filter(
                InboundMapping.ruleid != IMap.ruleid
            ):
                row.description = row.description.replace(lb_find, lb_repl)

        db.commit()
        getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True
        return displayInboundMapping()

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()


@app.route('/inboundmappingdelete', methods=['POST'])
def deleteInboundMapping():
    """
    Deleting of dr_rules table (inbound routes only)\n
    Partially Supports rule definitions for Kamailio Drouting module\n
    Documentation: `Drouting module <https://kamailio.org/docs/modules/4.4.x/modules/drouting.html>`_
    """

    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        form = stripDictVals(request.form.to_dict())

        ruleid = form['ruleid']
        hf_ruleid = form['hf_ruleid']
        hf_groupid = form['hf_groupid']
        ff_ruleid = form['ff_ruleid']
        ff_groupid = form['ff_groupid']

        im_rule = db.query(InboundMapping).filter(InboundMapping.ruleid == ruleid).first()
        # Delete the gateway if it's being used for Load Balancing
        if '#' not in im_rule.gwlist:
            dispatcher_gateway = db.query(Gateways).filter(Gateways.gwid == im_rule.gwlist)
            dispatcher_gateway.delete(synchronize_session=False)
        # Delete the rule now
        db.delete(im_rule)

        if len(hf_ruleid) > 0:
            # no dr_rules created for fwding without a gwgroup selected
            hf_rule = db.query(InboundMapping).filter(
                ((InboundMapping.groupid == hf_groupid) & (InboundMapping.groupid != settings.FLT_OUTBOUND)) |
                ((InboundMapping.ruleid == ruleid) & (InboundMapping.groupid == settings.FLT_OUTBOUND)))
            if hf_rule.scalar():
                hf_rule.delete(synchronize_session=False)
            hf_htable = db.query(dSIPHardFwd).filter(dSIPHardFwd.dr_ruleid == ruleid)
            hf_htable.delete(synchronize_session=False)

        if len(ff_ruleid) > 0:
            # no dr_rules created for fwding without a gwgroup selected
            ff_rule = db.query(InboundMapping).filter(
                ((InboundMapping.groupid == ff_groupid) & (InboundMapping.groupid != settings.FLT_OUTBOUND)) |
                ((InboundMapping.ruleid == ruleid) & (InboundMapping.groupid == settings.FLT_OUTBOUND)))
            if ff_rule.scalar():
                ff_rule.delete(synchronize_session=False)
            ff_htable = db.query(dSIPFailFwd).filter(dSIPFailFwd.dr_ruleid == ruleid)
            ff_htable.delete(synchronize_session=False)

        db.commit()

        getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True
        return displayInboundMapping()

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()

# TODO: add support for hard/fail forwarding
def processInboundMappingImport(filename, override_gwgroupid, db):
    try:
        # sql = insert(
        #     InboundMapping
        # ).values(
        #     groupid=str(settings.FLT_INBOUND),
        #     prefix=bindparam("prefix"),
        #     gwlist=bindparam("gwlist"),
        #     description=f'name:{bindparam("name")}',
        # ).on_duplicate_key_update(
        #     prefix=bindparam("prefix"),
        #     gwlist=bindparam("gwlist"),
        #     # description=bindparam('name', callable_=lambda name: text(f"REGEXP_REPLACE(description, '(.*?)name:[^,|$]*(.*?)', '\\1name:{name}\\2')"),
        # )
        insert_sql = text("""
INSERT INTO dr_rules (groupid, prefix, timerec, routeid, gwlist, description)
VALUES (:groupid, :prefix, '', '', :gwlist, CONCAT('name:', :name))
        """)
        update_sql = text("""
UPDATE dr_rules SET
prefix = :prefix, gwlist = :gwlist, description = REGEXP_REPLACE(description, '(.*?)name:[^,|$]*(.*?)', CONCAT('\\\\1name:', :name, '\\\\2'))
WHERE prefix = :prefix
        """)
        insert_sql_args = []
        update_sql_args = []
        # prefix: sql_args
        dids_uploaded = {}

        with open(os.path.join(settings.UPLOAD_FOLDER, filename), 'r', newline='') as csv_file:
            csv_file = csv.DictReader(csv_file)

            for row in csv_file:
                if len(row) == 0:
                    continue

                prefix = row['DID']
                if override_gwgroupid is not None:
                    gwlist = override_gwgroupid
                else:
                    gwlist = f'#{row["EndpointGroupID"]}'
                name = row["Name"]

                dids_uploaded[prefix] = {'groupid': str(settings.FLT_INBOUND), 'prefix': prefix, 'gwlist': gwlist, 'name': name}

        # bulk SELECT
        select_sql = select(InboundMapping.prefix).filter(
            (InboundMapping.groupid == settings.FLT_INBOUND) &
            (InboundMapping.prefix.in_(dids_uploaded.keys()))
        )
        existing_dids = db.execute(select_sql).scalars().all()
        for did in dids_uploaded:
            if did in existing_dids:
                update_sql_args.append(dids_uploaded[did])
            else:
                insert_sql_args.append(dids_uploaded[did])

        db.execute(insert_sql, insert_sql_args)
        db.execute(update_sql, update_sql_args)
        db.commit()

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)


@app.route('/inboundmappingimport', methods=['POST'])
def importInboundMapping():
    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        form = stripDictVals(request.form.to_dict())

        # get form data
        gwgroupid = form['gwgroupid'] if 'gwgroupid' in form else None

        if 'file' not in request.files:
            flash('No file part')
            return redirect(url_for('displayInboundMapping'))
        file = request.files['file']
        # if user does not select file, browser also
        # submit a empty part without filename
        if file.filename == '':
            flash('No selected file')
            return redirect(request.url)
        if file and allowed_file(file.filename, ALLOWED_EXTENSIONS={'csv'}):
            filename = secure_filename(file.filename)
            file.save(os.path.join(settings.UPLOAD_FOLDER, filename))
            processInboundMappingImport(filename, gwgroupid, db)
            flash('DIDs were successfully imported')
            getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True
            return redirect(url_for('displayInboundMapping', filename=filename))

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()


@app.route('/teleblock')
def displayTeleBlock():
    """
    Display teleblock settings in view
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        teleblock = {}
        teleblock["gw_enabled"] = settings.TELEBLOCK_GW_ENABLED
        teleblock["gw_ip"] = settings.TELEBLOCK_GW_IP
        teleblock["gw_port"] = settings.TELEBLOCK_GW_PORT
        teleblock["media_ip"] = settings.TELEBLOCK_MEDIA_IP
        teleblock["media_port"] = settings.TELEBLOCK_MEDIA_PORT

        return render_template('teleblock.html', teleblock=teleblock)

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/teleblock', methods=['POST'])
def addUpdateTeleBlock():
    """
    Update teleblock config file settings
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())

        # Update the teleblock settings
        teleblock = {}
        teleblock['TELEBLOCK_GW_ENABLED'] = int(form.get('gw_enabled', 0))
        teleblock['TELEBLOCK_GW_IP'] = form['gw_ip']
        teleblock['TELEBLOCK_GW_PORT'] = form['gw_port']
        teleblock['TELEBLOCK_MEDIA_IP'] = form['media_ip']
        teleblock['TELEBLOCK_MEDIA_PORT'] = form['media_port']

        updateConfig(settings, teleblock, hot_reload=True)

        getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True
        return displayTeleBlock()

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/transnexus')
def displayTransNexus(msg=None):
    """
    Display TransNexus settings in view
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        license_status = getLicenseStatus(license_tag='DSIP_TRANSNEXUS')
        if license_status == 0:
            return render_template('license_required.html', msg=None)

        if license_status == 1:
            return render_template('license_required.html', msg='license is not valid, ensure your license is still active')

        if license_status == 2:
            return render_template('license_required.html', msg='license is associated with another machine, re-associate it with this machine first')

        return render_template(
            'transnexus.html',
            msg=msg
        )

    except WoocommerceError as ex:
        return render_template('license_required.html', msg=str(ex))
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/transnexus', methods=['POST'])
def addUpdateTransNexus():
    """
    Update TransNexus config file settings
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        license_status = getLicenseStatus(license_tag='DSIP_TRANSNEXUS')
        if license_status == 0:
            return render_template('license_required.html', msg=None)

        if license_status == 1:
            return render_template('license_required.html', msg='license is not valid, ensure your license is still active')

        if license_status == 2:
            return render_template('license_required.html', msg='license is associated with another machine, re-associate it with this machine first')

        form = stripDictVals(request.form.to_dict())

        # Update the TransNexus settings
        tn_settings = {}
        if 'authservice_enabled' in form:
            tn_settings['TRANSNEXUS_AUTHSERVICE_ENABLED'] = int(form['authservice_enabled'])
            tn_settings["TRANSNEXUS_AUTHSERVICE_HOST"] = form['authservice_host']
        else:
            # It was disabled so the form field was not sent over
            tn_settings['TRANSNEXUS_AUTHSERVICE_ENABLED'] = 0
        if 'verifyservice_enabled' in form:
            tn_settings['TRANSNEXUS_VERIFYSERVICE_ENABLED'] = int(form['verifyservice_enabled'])
            tn_settings["TRANSNEXUS_VERIFYSERVICE_HOST"] = form['verifyservice_host']
        else:
            # It was disabled so the form field was not sent over
            tn_settings['TRANSNEXUS_VERIFYSERVICE_ENABLED'] = 0

        if len(tn_settings) != 0:
            updateConfig(settings, tn_settings, hot_reload=True)
            getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True

        return displayTransNexus()

    except WoocommerceError as ex:
        return render_template('license_required.html', msg=str(ex))
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/outboundroutes')
def displayOutboundRoutes():
    """
    Displaying of dr_rules table (outbound routes only)\n
    Supports rule definitions for Kamailio Drouting module\n
    Documentation: `Drouting module <https://kamailio.org/docs/modules/4.4.x/modules/drouting.html>`_
    """

    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        rows = db.query(OutboundRoutes).filter(
            (OutboundRoutes.groupid == settings.FLT_OUTBOUND) |
            ((OutboundRoutes.groupid >= settings.FLT_LCR_MIN) &
             (OutboundRoutes.groupid < settings.FLT_FWD_MIN))).outerjoin(
            dSIPLCR, dSIPLCR.dr_groupid == OutboundRoutes.groupid).outerjoin(
            GatewayGroups, func.REPLACE(OutboundRoutes.gwlist, '#', '') == GatewayGroups.id).add_columns(
            dSIPLCR.from_prefix, dSIPLCR.cost, dSIPLCR.dr_groupid, OutboundRoutes.ruleid,
            OutboundRoutes.prefix, OutboundRoutes.routeid, func.REPLACE(OutboundRoutes.gwlist, '#', '').label('gwgroupid'),
            OutboundRoutes.timerec, OutboundRoutes.priority, OutboundRoutes.description,
            GatewayGroups.description.label('gwgroup_description'), GatewayGroups.gwlist)

        cgroups = db.query(GatewayGroups).filter(
            GatewayGroups.description.regexp_match(GatewayGroups.FILTER.CARRIER.value)
        ).all()

        # sort carrier groups by name
        cgroups.sort(key=lambda x: strFieldsToDict(x.description)['name'].lower())

        teleblock = {}
        teleblock["gw_enabled"] = settings.TELEBLOCK_GW_ENABLED
        teleblock["gw_ip"] = settings.TELEBLOCK_GW_IP
        teleblock["gw_port"] = settings.TELEBLOCK_GW_PORT
        teleblock["media_ip"] = settings.TELEBLOCK_MEDIA_IP
        teleblock["media_port"] = settings.TELEBLOCK_MEDIA_PORT

        return render_template('outboundroutes.html', rows=rows, cgroups=cgroups, teleblock=teleblock,
            custom_routes=getCustomRoutes())

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()


@app.route('/outboundroutes', methods=['POST'])
def addUpateOutboundRoutes():
    """
    Adding and Updating dr_rules table (outbound routes only)\n
    Supports rule definitions for Kamailio Drouting module\n
    Documentation: `Drouting module <https://kamailio.org/docs/modules/4.4.x/modules/drouting.html>`_
    """

    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        form = stripDictVals(request.form.to_dict())

        # get form data
        ruleid = form['ruleid'] if 'ruleid' in form and len(form['ruleid']) > 0 else None
        groupid = form['groupid'] if 'groupid' in form and len(form['groupid']) > 0 \
                                     and form['groupid'] != "None" else settings.FLT_OUTBOUND
        from_prefix = form['from_prefix'] if 'from_prefix' in form and len(form['from_prefix']) > 0 else None
        prefix = form['prefix'] if 'prefix' in form else ''
        timerec = form['timerec'] if 'timerec' in form else ''
        priority = int(form['priority']) if 'priority' in form and len(form['priority']) > 0 else 0
        routeid = form['routeid'] if 'routeid' in form else ''
        gwgroupid = form['gwgroupid'] if 'gwgroupid' in form and form['gwgroupid'] != "0" else ''
        description = 'name:{}'.format(form['name']) if 'name' in form else ''

        pattern = None
        gwlist = '#{}'.format(gwgroupid) if len(gwgroupid) > 0 else ''

        # Adding
        if not ruleid:
            # if len(from_prefix) > 0 and len(prefix) == 0 :
            #    return displayOutboundRoutes()
            if from_prefix is not None:
                print("from_prefix: {}".format(from_prefix))

                # Grab the lastest groupid and increment
                mlcr = db.query(dSIPLCR).filter((dSIPLCR.dr_groupid >= settings.FLT_LCR_MIN) &
                                                (dSIPLCR.dr_groupid < settings.FLT_FWD_MIN)).order_by(dSIPLCR.dr_groupid.desc()).first()
                db.commit()

                # Start LCR routes with a groupid in settings (default is 10000)
                if mlcr is None:
                    groupid = settings.FLT_LCR_MIN
                else:
                    groupid = int(mlcr.dr_groupid) + 1

                pattern = from_prefix + "-" + prefix

            OMap = OutboundRoutes(groupid=groupid, prefix=prefix, timerec=timerec, priority=priority,
                routeid=routeid, gwlist=gwlist, description=description)
            db.add(OMap)

            # Add the lcr map
            if pattern != None:
                OLCRMap = dSIPLCR(pattern, from_prefix, groupid)
                db.add(OLCRMap)

        # Updating
        else:
            # no from_prefix we can update outbound route and remove any LCR entries
            if from_prefix is None and prefix is not None:
                oldgroupid = groupid
                groupid = settings.FLT_OUTBOUND
                #if (groupid is None) or (groupid == "None"):
                #    groupid = settings.FLT_OUTBOUND

                # Convert the dr_rule back to a default carrier rule
                db.query(OutboundRoutes).filter(OutboundRoutes.ruleid == ruleid).update({
                    'prefix': prefix, 'groupid': groupid, 'timerec': timerec, 'priority': priority,
                    'routeid': routeid, 'gwlist': gwlist, 'description': description
                }, synchronize_session=False)

                # Delete from LCR table using the old group id
                d1 = db.query(dSIPLCR).filter(dSIPLCR.dr_groupid == oldgroupid)
                d1.delete(synchronize_session=False)

            # from_prefix given, we update outbound route and create/update LCR entry
            elif from_prefix is not None:

                # Setup pattern
                pattern = from_prefix + "-" + prefix

                # Check if pattern already exists
                exists = db.query(dSIPLCR).filter(dSIPLCR.pattern == pattern).scalar()
                if exists:
                    db.query(OutboundRoutes).filter(OutboundRoutes.ruleid == ruleid).update({
                        'prefix': prefix, 'groupid': groupid, 'timerec': timerec, 'priority': priority,
                        'routeid': routeid, 'gwlist': gwlist, 'description': description
                    }, synchronize_session=False)

                # Adding a From prefix to an existing To
                elif prefix is not None and groupid == settings.FLT_OUTBOUND:
                    # Create a new groupid
                    mlcr = db.query(dSIPLCR).filter((dSIPLCR.dr_groupid >= settings.FLT_LCR_MIN) &
                                                    (dSIPLCR.dr_groupid < settings.FLT_FWD_MIN)).order_by(dSIPLCR.dr_groupid.desc()).first()

                    # Start LCR routes with a groupid set in settings (default is 10000)
                    if mlcr is None:
                        groupid = settings.FLT_LCR_MIN
                    else:
                        groupid = int(mlcr.dr_groupid) + 1

                    # Setup new pattern
                    pattern = from_prefix + "-" + prefix

                    # Add the lcr map
                    if pattern != None:
                        OLCRMap = dSIPLCR(pattern, from_prefix, groupid)
                        db.add(OLCRMap)

                    db.query(OutboundRoutes).filter(OutboundRoutes.ruleid == ruleid).update({
                        'groupid': groupid, 'prefix': prefix, 'timerec': timerec, 'priority': priority,
                        'routeid': routeid, 'gwlist': gwlist, 'description': description
                    }, synchronize_session=False)

                # Update existing pattern
                elif (int(groupid) >= settings.FLT_LCR_MIN) and (int(groupid) < settings.FLT_FWD_MIN):
                    db.query(dSIPLCR).filter(dSIPLCR.dr_groupid == groupid).update({
                        'pattern': pattern, 'from_prefix': from_prefix})

                    # Update the dr_rules table
                    db.query(OutboundRoutes).filter(OutboundRoutes.ruleid == ruleid).update({
                        'prefix': prefix, 'groupid': groupid, 'timerec': timerec, 'priority': priority,
                        'routeid': routeid, 'gwlist': gwlist, 'description': description
                    }, synchronize_session=False)

            # no to/from_prefix remove any LCR entries and update outbound route
            # TODO: not sure how to correlate stale LCR entries without old from-prefix (ideally we match by id)
            else:
                # Update the dr_rules table
                db.query(OutboundRoutes).filter(OutboundRoutes.ruleid == ruleid).update({
                    'prefix': prefix, 'groupid': groupid, 'timerec': timerec, 'priority': priority,
                    'routeid': routeid, 'gwlist': gwlist, 'description': description
                }, synchronize_session=False)

        db.commit()
        getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True
        return displayOutboundRoutes()

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()


@app.route('/outboundroutesdelete', methods=['POST'])
def deleteOutboundRoute():
    """
    Deleting of dr_rules table (outbound routes only)\n
    Supports rule definitions for Kamailio Drouting module\n
    Documentation: `Drouting module <https://kamailio.org/docs/modules/4.4.x/modules/drouting.html>`_
    """

    db = DummySession()

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        db = startSession()

        form = stripDictVals(request.form.to_dict())

        ruleid = form['ruleid']

        OMap = db.query(OutboundRoutes).filter(OutboundRoutes.ruleid == ruleid).first()
        if OMap:
            d1 = db.query(dSIPLCR).filter(dSIPLCR.dr_groupid == OMap.groupid)
            d1.delete(synchronize_session=False)

        d = db.query(OutboundRoutes).filter(OutboundRoutes.ruleid == ruleid)
        d.delete(synchronize_session=False)

        db.commit()

        getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True
        return displayOutboundRoutes()

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        error = "db"
        db.rollback()
        db.flush()
        return showError(type=error)
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        db.rollback()
        db.flush()
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        db.rollback()
        db.flush()
        return showError(type=error)
    finally:
        db.close()


@app.route('/stirshaken')
def displayStirShaken(msg=None):
    """
    Display TransNexus settings in view
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        license_status = getLicenseStatus(license_tag='DSIP_STIRSHAKEN')
        if license_status == 0:
            return render_template('license_required.html', msg=None)

        if license_status == 1:
            return render_template('license_required.html', msg='license is not valid, ensure your license is still active')

        if license_status == 2:
            return render_template('license_required.html', msg='license is associated with another machine, re-associate it with this machine first')

        if settings.STIR_SHAKEN_ENABLED == 1:
            toggle_checked = 'checked'
            options_hidden = 'hidden'
        else:
            toggle_checked = ''
            options_hidden = ''

        return render_template(
            'stirshaken.html',
            msg=msg,
            toggle_checked=toggle_checked,
            options_hidden=options_hidden
        )

    except WoocommerceError as ex:
        return render_template('license_required.html', msg=str(ex))
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/stirshaken', methods=['POST'])
def addUpdateStirShaken():
    """
    Update STIR/SHAKEN config file settings
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        license_status = getLicenseStatus(license_tag='DSIP_STIRSHAKEN')
        if license_status == 0:
            return render_template('license_required.html', msg=None)

        if license_status == 1:
            return render_template('license_required.html', msg='license is not valid, ensure your license is still active')

        if license_status == 2:
            return render_template('license_required.html', msg='license is associated with another machine, re-associate it with this machine first')

        form = stripDictVals(request.form.to_dict())

        # Update the STIR/SHAKEN settings
        ss_settings = {}
        if 'stir_shaken_enabled' in form:
            tmp = form.get('stir_shaken_enabled', 0)
            ss_settings["STIR_SHAKEN_ENABLED"] = 1 if tmp == "1" else 0
        else:
            ss_settings["STIR_SHAKEN_ENABLED"] = 0

        if 'stir_shaken_prefix_a' in form:
            ss_settings["STIR_SHAKEN_PREFIX_A"] = form.get('stir_shaken_prefix_a', '')
        if 'stir_shaken_prefix_b' in form:
            ss_settings["STIR_SHAKEN_PREFIX_B"] = form.get('stir_shaken_prefix_b', '')
        if 'stir_shaken_prefix_c' in form:
            ss_settings["STIR_SHAKEN_PREFIX_C"] = form.get('stir_shaken_prefix_c', '')
        if 'stir_shaken_prefix_invalid' in form:
            ss_settings["STIR_SHAKEN_PREFIX_INVALID"] = form.get('stir_shaken_prefix_invalid', '')
        if 'stir_shaken_block_invalid' in form:
            tmp = form.get('stir_shaken_block_invalid', 0)
            ss_settings["STIR_SHAKEN_BLOCK_INVALID"] = 1 if tmp == "on" else 0
        if 'stir_shaken_cert_url' in form:
            ss_settings["STIR_SHAKEN_CERT_URL"] = form.get('stir_shaken_cert_url', '')
        if 'stir_shaken_key_path' in form:
            ss_settings["STIR_SHAKEN_KEY_PATH"] = form.get('stir_shaken_key_path', '')

        if len(ss_settings) != 0:
            updateConfig(settings, ss_settings, hot_reload=True)
            getSharedMemoryDict(STATE_SHMEM_NAME)['kam_reload_required'] = True

        return displayStirShaken()

    except WoocommerceError as ex:
        return render_template('license_required.html', msg=str(ex))
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud')
def displayOcnFraud(draft=None, draft_error=None, rmd_ocn_code=None, rmd_search_name=None, rmd_results=None):
    """
    Display OCN registry, cert URL mappings, open escalations, the enforced
    blocklist, analytics over every captured signed call, and any
    newly-flagged signers (known or not) not yet in the registry
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        # detection/analytics are best-effort on this page -- a query hiccup
        # here shouldn't block viewing/managing the registry and blocklist
        try:
            review = ocnfraud_detect.run()['review']
        except Exception as ex:
            debugException(ex)
            review = []

        try:
            signers = ocnfraud_detect.signer_stats()
        except Exception as ex:
            debugException(ex)
            signers = []

        try:
            call_summary = ocnfraud_analytics.summary()
            recent_calls = ocnfraud_analytics.recent_calls()
        except Exception as ex:
            debugException(ex)
            call_summary = None
            recent_calls = []

        try:
            signer_flips = ocnfraud_signer_flip.list_flips()
        except Exception as ex:
            debugException(ex)
            signer_flips = []

        try:
            tn_mismatches = ocnfraud_tn_mismatch.list_mismatches()
        except Exception as ex:
            debugException(ex)
            tn_mismatches = []

        return render_template(
            'ocnfraud.html',
            rule67_display=_nanp_display(ocnfraud_detect.RULE67_TN),
            registry=ocnfraud_registry.list_registry(),
            cert_map_count=ocnfraud_registry.count_cert_map(),
            escalations=ocnfraud_escalation.list_open(),
            blocklist=ocnfraud_registry.list_blocklist(),
            caller_blocklist=ocnfraud_caller_block.list_blocklist(),
            review=review,
            signers=signers,
            call_summary=call_summary,
            recent_calls=recent_calls,
            signer_flips=signer_flips,
            tn_mismatches=tn_mismatches,
            draft=draft,
            draft_error=draft_error,
            rmd_ocn_code=rmd_ocn_code,
            rmd_search_name=rmd_search_name,
            rmd_results=rmd_results,
        )

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/signer-calls')
def displayOcnFraudSignerCalls():
    """
    Drill-down: every captured call (time, caller #, callee #, attest,
    identity JWT) for one signer -- an OCN, or an unmapped cert's raw x5u --
    linked from the "All Signers" and "New OCNs Matching the Fraud
    Signature" tables on the main /ocnfraud page.
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        ocn_code = request.args.get('ocn_code', '').strip()
        x5u = request.args.get('x5u', '').strip()
        # Optional caller-ID scope, used by the links from the Caller ID Spam
        # List -- see analytics.calls_for_signer().
        orig_tn = request.args.get('orig_tn', '').strip()
        # Optional carrier-of-record filter (LRN dip, dsip_lrn_cache.lec_name),
        # e.g. from the carrier-search page's "Signed By" link -- narrows this
        # signer's calls to just the ones from a given caller-ID carrier.
        carrier_filter = request.args.get('carrier', '').strip()

        # No time bound: this page shows a signer's whole capture history, not
        # a "what's happening now" dashboard -- signer_limit below is the only
        # cap, same reasoning already applied to orig_tn/carrier-scoped views.
        calls = ocnfraud_analytics.calls_for_signer(
            ocn_code=ocn_code or None,
            x5u=x5u or None,
            orig_tn=orig_tn or None,
            carrier=carrier_filter or None,
            window_hours=None,
        )

        # Mark rows already flagged as escalation evidence (see call_flags.py)
        # -- only meaningful once the signer resolves to an OCN, since
        # ocn_flagged_calls/report.py's evidence generation are OCN-keyed
        flags = ocnfraud_call_flags.flags_for_ocn(ocn_code) if ocn_code else {}
        for row in calls:
            row['flag_reason'] = flags.get(row['callid'])

        # Carrier name + registry status, for the "Add to OCN Registry" button
        # below -- registry name if it's already registered, otherwise a
        # best-effort name decoded from the signing cert (cache-only lookup,
        # no live HTTPS fetch on this page-render path -- see
        # cert_spc.get_cached_subject_name()).
        registry_row = ocnfraud_registry.get_registry(ocn_code) if ocn_code else None
        if registry_row:
            carrier_name = registry_row['carrier_name']
        else:
            lookup_x5u = x5u or (calls[0]['x5u'] if calls else '')
            carrier_name = ocnfraud_cert_spc.get_cached_subject_name(lookup_x5u) if lookup_x5u else ''

        return render_template(
            'ocnfraud_signer.html',
            rule67_display=_nanp_display(ocnfraud_detect.RULE67_TN),
            ocn_code=ocn_code,
            x5u=x5u,
            orig_tn=orig_tn,
            carrier_filter=carrier_filter,
            calls=calls,
            carrier_name=carrier_name,
            is_registered=registry_row is not None,
            signer_limit=ocnfraud_analytics.SIGNER_LIMIT,
        )

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/flag-call', methods=['POST'])
def flagOcnCall():
    """
    Manually flags a call that reached a real inbound route as citable
    escalation evidence anyway, with a human-supplied reason (e.g. "Invalid
    phone number") -- see call_flags.py/report.py's EVIDENCE_SQL docstring
    for why a real-route call is normally excluded and what makes this a
    deliberate exception. Redirects back to the same signer's call list.
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocnfraud_call_flags.flag_call(
            callid=form['callid'],
            ocn_code=form['ocn_code'],
            reason=form['reason'],
            flagged_by=session.get('username', 'unknown'),
        )
        return redirect(_signerCallsUrl(form))

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/unflag-call', methods=['POST'])
def unflagOcnCall():
    """Reverses a call flag (e.g. flagged in error). Redirects back to the same signer's call list."""

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocnfraud_call_flags.unflag_call(form['callid'])
        return redirect(_signerCallsUrl(form))

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


def _signerCallsUrl(form):
    # keep the page's carrier/caller filters across a no-JS flag/unflag round trip
    if form.get('return_to') == 'carrier-search':
        return url_for('displayOcnFraudCarrierSearch', carrier=form.get('carrier', ''))
    params = {'ocn_code': form.get('ocn_code', '')}
    for key in ('carrier', 'orig_tn'):
        if form.get(key):
            params[key] = form[key]
    return url_for('displayOcnFraudSignerCalls', **params)


@app.route('/ocnfraud/flag-calls', methods=['POST'])
def flagOcnCallsBulk():
    """
    Bulk, no-reload form of /ocnfraud/flag-call for the signer-calls page:
    one reason applied to every checked callid. Returns JSON.
    """
    if not session.get('logged_in'):
        return Response(json.dumps({'error': 'not logged in'}), status=401, mimetype='application/json')
    try:
        # ocn_code is optional: the signer-calls page sends it to restrict to
        # that signer; carrier search spans many signers and omits it, and
        # each call is then filed under its own signing OCN server-side
        ocn_code = request.form.get('ocn_code', '').strip() or None
        reason = request.form.get('reason', '').strip()
        callids = [c.strip() for c in request.form.getlist('callid')]
        if not reason or not callids:
            return Response(json.dumps({'error': 'a reason and at least one call are required'}),
                            status=400, mimetype='application/json')
        flagged = ocnfraud_call_flags.flag_calls(
            callids=callids, ocn_code=ocn_code, reason=reason[:255],
            flagged_by=session.get('username', 'unknown'),
        )
        return Response(json.dumps({'flagged': flagged, 'reason': reason[:255]}), mimetype='application/json')
    except Exception as ex:
        debugException(ex)
        return Response(json.dumps({'error': 'server error'}), status=500, mimetype='application/json')


@app.route('/ocnfraud/unflag-calls', methods=['POST'])
def unflagOcnCallsBulk():
    """Bulk, no-reload form of /ocnfraud/unflag-call. Returns JSON."""
    if not session.get('logged_in'):
        return Response(json.dumps({'error': 'not logged in'}), status=401, mimetype='application/json')
    try:
        callids = [c.strip() for c in request.form.getlist('callid')]
        if not callids:
            return Response(json.dumps({'error': 'at least one call is required'}), status=400, mimetype='application/json')
        removed = ocnfraud_call_flags.unflag_calls(callids)
        return Response(json.dumps({'unflagged': callids, 'removed': removed}), mimetype='application/json')
    except Exception as ex:
        debugException(ex)
        return Response(json.dumps({'error': 'server error'}), status=500, mimetype='application/json')


@app.route('/ocnfraud/carrier-search')
def displayOcnFraudCarrierSearch():
    """
    Search captured calls by the calling number's carrier of record (LRN
    dip, dsip_lrn_cache.lec_name) -- e.g. "Qwest" -- and show how each was
    attested. A different axis from /ocnfraud/signer-calls: that page is
    scoped to one signer, this one spans every signer that has ever
    presented a number belonging to the searched carrier as caller ID.
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        carrier = request.args.get('carrier', '').strip()
        calls = ocnfraud_analytics.calls_by_carrier(carrier) if carrier else []
        flags = ocnfraud_call_flags.flags_for_callids([row['callid'] for row in calls])
        for row in calls:
            row['flag_reason'] = flags.get(row['callid'])

        return render_template(
            'ocnfraud_carrier_search.html',
            rule67_display=_nanp_display(ocnfraud_detect.RULE67_TN),
            carrier=carrier,
            calls=calls,
            search_limit=ocnfraud_analytics.CARRIER_SEARCH_LIMIT,
        )

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/spam')
def displayOcnFraudSpam():
    """
    Manage the two-tier, attestation-aware caller-ID spam list
    (dsip_tn_spam_list). Shows both tiers, what the list has actually done
    (dsip_tn_spam_event), and a candidate panel of callers that match the
    spam profile but are not on the list yet -- see tn_spam.candidates() for
    exactly what qualifies and, more importantly, what is excluded.
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        entries = ocnfraud_tn_spam.list_entries()
        candidates = ocnfraud_tn_spam.candidates()
        # Who signed for each caller ID, one query per table rather than per row.
        # This is our own capture history, not a third-party opinion like the
        # reputation column -- it is the strongest thing on this page, because it
        # names the carrier that actually vouched for the traffic.
        ocnfraud_tn_spam.attach_signers(entries)
        ocnfraud_tn_spam.attach_signers(candidates)
        # The reputation columns come from the LEFT JOIN in tn_spam's queries --
        # cache reads only. This page must never trigger a lookup: it renders up
        # to ~80 numbers, and at 1 CallerAPI credit each that would be a bill per
        # refresh, per operator. Warming is the cron job's business; the manual
        # page is where a human spends a credit on purpose.
        return render_template(
            'ocnfraud_spam.html',
            confirmed=[r for r in entries if r['tier'] == 'confirmed'],
            potential=[r for r in entries if r['tier'] == 'potential'],
            events=ocnfraud_tn_spam.recent_events(hours=24),
            candidates=candidates,
            reputation_configured=ocnfraud_did_reputation.configured(),
        )

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/spam/add', methods=['POST'])
def addOcnFraudSpam():
    """
    Add a caller ID to the spam list, or move an existing one between tiers.
    Also the promote/demote path -- those are the same write with a different
    tier, so they share one endpoint rather than three near-identical ones.

    A reload failure is surfaced but never loses the write: the row is the
    durable record and the htable picks it up on the next reload or restart.
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        try:
            ocnfraud_tn_spam.add(
                tn=form['orig_tn'],
                tier=form.get('tier', 'potential'),
                reason=form.get('reason', ''),
                added_by=session.get('username', 'gui'),
            )
        except ValueError as ex:
            # a non-NANP number or bad tier -- the operator's input is wrong, not
            # the server, so say so rather than rendering a 500
            return showError(type='http', code=400, msg=str(ex))

        return redirect(url_for('displayOcnFraudSpam'))

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/spam/remove', methods=['POST'])
def removeOcnFraudSpam():
    """Remove a caller ID from the spam list entirely and reload the htable."""

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        try:
            ocnfraud_tn_spam.remove(tn=form['orig_tn'])
        except ValueError as ex:
            return showError(type='http', code=400, msg=str(ex))

        return redirect(url_for('displayOcnFraudSpam'))

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ai-screening/outcomes')
def displayAiScreeningOutcomes():
    """
    AI screening verdicts (ai_screening_result, written by the GPU
    orchestrator) next to what Kamailio did with each call afterwards --
    see modules/ai_screening/outcomes.py.
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        verdict = request.args.get('verdict', '').strip() or None
        try:
            limit = max(10, min(5000, int(request.args.get('limit') or ai_screening_outcomes.DEFAULT_LIMIT)))
        except ValueError:
            raise http_exceptions.BadRequest("limit must be a number")

        rows, summary = ai_screening_outcomes.list_outcomes(limit=limit, verdict=verdict)
        return render_template('ai_screening_outcomes.html', rows=rows, summary=summary,
                               verdict=verdict, limit=limit,
                               rule67_display=_nanp_display(ocnfraud_detect.RULE67_TN))

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/did-lookup', methods=['GET', 'POST'])
def lookupDidReputation():
    """
    Manual, one-number DID reputation lookup against CallerAPI.

    GET renders an empty form and spends nothing. POST is the only path in the
    GUI that deliberately buys a lookup (1 credit), which is why it is a
    separate page rather than a button on /ocnfraud/spam: a lookup is an action
    an operator takes, not a side effect of viewing a table.

    "Use cached if recent" is the default. Unticking it forces a re-buy, for the
    case that actually matters here -- re-checking a number after reporting it,
    where the whole point is to see whether the answer has changed.

    Nothing here writes to the spam list. If the operator decides the number
    belongs on it, the result panel posts to the existing /ocnfraud/spam/add
    with the reputation summary pre-filled as the reason, so the evidence and
    the decision stay in one place.
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        if request.method == 'GET':
            return render_template(
                'ocnfraud_did_lookup.html',
                configured=ocnfraud_did_reputation.configured(),
            )

        form = stripDictVals(request.form.to_dict())
        phone = form.get('phone', '').strip()
        use_cache = form.get('use_cache') == 'on'
        want_hlr = form.get('hlr') == 'on'

        # Reject a non-NANP number before spending anything on it, and say so as
        # a 400 -- the operator's input is wrong, not the server. Same split
        # addOcnFraudSpam() makes.
        if ocnfraud_did_reputation.normalize_tn(phone) is None:
            return showError(type='http', code=400,
                             msg=f'{phone!r} is not a NANP number')

        if not ocnfraud_did_reputation.configured():
            return render_template(
                'ocnfraud_did_lookup.html',
                configured=False,
                phone=phone,
            )

        row = ocnfraud_did_reputation.lookup(phone, force=not use_cache, hlr=want_hlr)
        return render_template(
            'ocnfraud_did_lookup.html',
            configured=True,
            phone=phone,
            row=row,
            payload=ocnfraud_did_reputation.parsed_payload(row),
            history=ocnfraud_did_reputation.get_history(phone),
            used_cache=use_cache,
        )

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/registry', methods=['POST'])
def addOcnRegistry():
    """
    Add or update an OCN's registry entry (carrier name, robocall mitigation contact, notes)
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocnfraud_registry.add_or_update_registry(
            ocn_code=form['ocn_code'],
            carrier_name=form['carrier_name'],
            contact_name=form.get('contact_name', ''),
            contact_email=form.get('contact_email', ''),
            notes=form.get('notes', ''),
        )
        return displayOcnFraud()

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/rmd-lookup', methods=['POST'])
def lookupOcnRmdContact():
    """
    Search the cached FCC RMD by business name for a given OCN's registered
    carrier -- or an override name, since a carrier's RMD legal name often
    doesn't match how we know them (e.g. "carrier.example" vs "Example Carrier Inc"). Renders
    candidates for a human to review; nothing here writes to ocn_registry.
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocn_code = form['ocn_code']
        search_name = form.get('search_name', '').strip()

        if not search_name:
            existing = ocnfraud_registry.get_registry(ocn_code)
            search_name = existing['carrier_name'] if existing else ''

        results = ocnfraud_rmd.search_by_business_name(search_name)
        return displayOcnFraud(rmd_ocn_code=ocn_code, rmd_search_name=search_name, rmd_results=results)

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/registry/apply-rmd', methods=['POST'])
def applyOcnRmdContact():
    """
    Applies one chosen RMD candidate's business name/contact name/email/phone/
    address to an OCN's registry entry. A deliberate separate action from the
    basic add/update form -- the human picked this specific candidate after
    seeing the full record, not just the top search hit.
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocn_code = form['ocn_code']
        existing = ocnfraud_registry.get_registry(ocn_code)
        if existing is None:
            raise http_exceptions.BadRequest(f"{ocn_code} is not in ocn_registry yet")

        ocnfraud_registry.add_or_update_registry(
            ocn_code=ocn_code,
            # the RMD's legal business name replaces whatever informal/working
            # name was on file -- that's the whole point of applying an RMD
            # match. Still falls back to the existing name if this candidate
            # somehow has none, rather than blanking it.
            carrier_name=form.get('business_name', '') or existing['carrier_name'],
            contact_name=form.get('contact_name', ''),
            # this candidate's RMD record may itself have no email set -- don't
            # let an empty value here wipe out an email from an earlier source
            contact_email=form.get('contact_email', '') or existing['robocall_mitigation_contact_email'],
            contact_phone=form.get('contact_phone', ''),
            contact_address=form.get('contact_address', ''),
            registered_agent_email=existing['registered_agent_email'],
            notes=existing['notes'],
        )
        return displayOcnFraud()

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/certmap', methods=['POST'])
def addOcnCertMap():
    """
    Add or update an x5u (cert URL) -> OCN mapping, and reload the live
    ocncertmap htable so it takes effect on the next call immediately
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocnfraud_registry.add_cert_map(x5u=form['x5u'], ocn_code=form['ocn_code'])
        ocnfraud_registry.reload_cert_map_htable()
        return displayOcnFraud()

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/certmap/remove', methods=['POST'])
def removeOcnCertMap():
    """Remove an x5u -> OCN mapping and reload the live ocncertmap htable"""

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        wants_json = request.headers.get('Accept') == 'application/json'
        ocnfraud_registry.remove_cert_map(x5u=form['x5u'])
        try:
            ocnfraud_registry.reload_cert_map_htable()
        except RuntimeError as ex:
            if wants_json:
                return Response(json.dumps({'removed': form['x5u'], 'warning': str(ex)}), mimetype='application/json')
            raise
        if wants_json:
            return Response(json.dumps({'removed': form['x5u']}), mimetype='application/json')
        return displayOcnFraud()

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        if request.headers.get('Accept') == 'application/json':
            return Response(json.dumps({'error': 'server error'}), status=500, mimetype='application/json')
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/certmap/list')
def listOcnCertMap():
    """
    The Cert URL Mappings table as an HTML fragment, fetched by /ocnfraud only
    when that section is expanded -- 2,000+ rows (and their last-seen lookup)
    were most of the main page's size and part of its load time.
    """
    if not session.get('logged_in'):
        return Response('not logged in', status=401)
    try:
        return render_template('ocnfraud_certmap_list.html', cert_map=ocnfraud_registry.list_cert_map())
    except Exception as ex:
        debugException(ex)
        return Response('Could not load cert mappings', status=500)


@app.route('/ocnfraud/draft', methods=['GET'])
def displayOcnDraft():
    """
    Generate (but never send) an escalation email draft for an OCN, on its
    own page so the OCN is in the URL (bookmarkable/shareable) and the
    draft doesn't wait on the main /ocnfraud page's analytics queries.

    ?ocn_code=<OCN>[&kind=mismatch][&limit=N] -- kind=mismatch uses the
    attested-vs-actual caller ID mismatch template (tn_mismatch.py /
    email_template.render_mismatch_email) instead of the unsolicited-calls one.
    `limit` caps only the automatic evidence; every manually flagged call is
    always included (see report.generate()).
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        ocn_code = request.args.get('ocn_code', '').strip()
        kind = 'mismatch' if request.args.get('kind') == 'mismatch' else 'unsolicited'
        if not ocn_code:
            raise http_exceptions.BadRequest("ocn_code is required, e.g. /ocnfraud/draft?ocn_code=892K")
        try:
            limit = int(request.args.get('limit') or 10)
        except ValueError:
            raise http_exceptions.BadRequest("limit must be a number")

        draft = draft_error = None
        try:
            if kind == 'mismatch':
                draft = ocnfraud_report.generate_mismatch_report(ocn_code, limit=limit)
            else:
                draft = ocnfraud_report.generate(ocn_code, limit=limit)
        except ValueError as ex:
            draft_error = f"Could not generate draft: {ex}"

        return render_template('ocnfraud_draft.html', ocn_code=ocn_code, kind=kind,
                               draft=draft, draft_error=draft_error)

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


# Old POST endpoints, kept so any bookmarked/in-flight form still lands on the new page.
@app.route('/ocnfraud/draft', methods=['POST'])
def generateOcnDraft():
    if not session.get('logged_in'):
        return redirect(url_for('index'))
    return redirect(url_for('displayOcnDraft', ocn_code=request.form.get('ocn_code', '').strip()))


@app.route('/ocnfraud/draft/mismatch', methods=['POST'])
def generateOcnMismatchDraft():
    if not session.get('logged_in'):
        return redirect(url_for('index'))
    return redirect(url_for('displayOcnDraft', ocn_code=request.form.get('ocn_code', '').strip(), kind='mismatch'))


@app.route('/ocnfraud/escalation/open', methods=['POST'])
def openOcnEscalation():
    """
    Start (or renew) the 8-day escalation clock for an OCN. Only meant to be
    clicked after the drafted notice email has actually been sent by hand.
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        try:
            ocnfraud_escalation.open_escalation(form['ocn_code'])
            return displayOcnFraud()
        except ValueError as ex:
            return displayOcnFraud(draft_error=f"Could not open escalation: {ex}")

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/escalation/resolve', methods=['POST'])
def resolveOcnEscalation():
    """Mark an open escalation resolved (carrier responded satisfactorily, no block needed)"""

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocnfraud_escalation.resolve(form['ocn_code'], status='RESOLVED')
        return displayOcnFraud()

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/block', methods=['POST'])
def blockOcnRoute():
    """
    The only GUI action that enforces a block on live traffic -- writes
    ocn_blocklist and reloads the live ocnblock htable immediately. Requires
    a reason and is confirmed client-side before submit (see ocnfraud.html).
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocnfraud_block.block(
            ocn_code=form['ocn_code'],
            blocked_by=session.get('username', 'unknown'),
            reason=form['reason'],
        )
        return displayOcnFraud()

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/unblock', methods=['POST'])
def unblockOcnRoute():
    """Reverses a block (e.g. blocked in error, or the carrier resolved things after the fact)"""

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocnfraud_block.unblock(form['ocn_code'])
        return displayOcnFraud()

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/caller-block', methods=['POST'])
def blockCallerRoute():
    """
    Enforces a block on a specific caller ID -- writes ocn_caller_blocklist
    and reloads the live tnblock htable immediately. Requires a
    classification/reason and is confirmed client-side before submit (see
    ocnfraud.html).
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocnfraud_caller_block.block(
            caller_tn=form['caller_tn'],
            blocked_by=session.get('username', 'unknown'),
            reason_code=form['reason_code'],
        )
        return displayOcnFraud()

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/ocnfraud/caller-unblock', methods=['POST'])
def unblockCallerRoute():
    """Reverses a caller ID block (e.g. blocked in error, or the number was reassigned/reclaimed since)"""

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        form = stripDictVals(request.form.to_dict())
        ocnfraud_caller_block.unblock(form['caller_tn'])
        return displayOcnFraud()

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/upgrade')
@require_permissions(['dsip_admin'])
def displayUpgrade(msg=None):
    """
    Display Upgrade settings in view
    """

    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))

        if (settings.DEBUG):
            debugEndpoint()

        license_status = getLicenseStatus(license_tag='DSIP_CORE')
        if license_status == 0:
            return render_template('license_required.html', msg=None)
        if license_status == 1:
            return render_template('license_required.html', msg='license is not valid, ensure your license is still active')
        if license_status == 2:
            return render_template('license_required.html', msg='license is associated with another machine, re-associate it with this machine first')

        # make sure we remove offset file when navigating to top level page
        if os.path.exists(UPGRADE_OFFSET):
            os.remove(UPGRADE_OFFSET)

        latest = UpdateUtils.get_latest_version()

        upgrade_settings = {
            "current_version": settings.VERSION,
            "latest_version": latest['ver_num'],
            "upgrade_available": 1 if latest['ver_num'] > float(settings.VERSION) else 0
        }
        return render_template('upgrade.html', upgrade_settings=upgrade_settings, msg=msg)

    except WoocommerceError as ex:
        return render_template('license_required.html', msg=str(ex))
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


@app.route('/upgrade/start', methods=['POST'])
def startUpgrade():
    try:
        if not session.get('logged_in'):
            return redirect(url_for('index'))
        if not has_permissions(['dsip_admin']):
            raise http_exceptions.Forbidden('You do not have permission to upgrade dSIPRouter')

        if (settings.DEBUG):
            debugEndpoint()

        if getLicenseStatus(license_tag='DSIP_CORE') != 3:
            raise WoocommerceError('invalid license')

        if isRequestOngoing('upgrade'):
            raise http_exceptions.Conflict('an upgrade is already in progress')

        # the release is not taken from the form, the latest release is requested
        latest = UpdateUtils.get_latest_version()
        if latest['ver_num'] <= float(settings.VERSION):
            raise http_exceptions.BadRequest('no upgrade is available')
        # releases are tagged v<version>-rel
        release = 'v{}-rel'.format(latest['tag_name'].lstrip('v').split('-')[0])

        IO.loginfo("requesting upgrade to {}".format(release))

        fileRequest('upgrade', release)

        IO.loginfo("upgrade requested")

        return Response(), StatusCodes.HTTP_OK

    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


# format a message as a server sent event
# idea from: https://maxhalford.github.io/blog/flask-sse-no-deps/
# TODO: separate into SSE specific file
def formatSSE(data: str, event: str = None) -> str:
    msg = f'data: {data}\n\n'
    if event is not None:
        msg = f'event: {event}\n{msg}'
    return msg


# inspired by: https://gist.github.com/kapb14/87255efffa173bb76cf5c1ed9db1d047
# TODO: move to file handling
# TODO: figure out why the SSE are not being sent every 1 second as expected
def readLogChunk(log_file):
    while isRequestOngoing('upgrade'):
        try:
            lines = Pygtail(log_file, offset_file=UPGRADE_OFFSET).read()
            yield formatSSE(
                ansi_converter.convert(
                    lines,
                    full=False
                ).replace('\n', '<br>')
            )
        except:
            pass
        time.sleep(1)
    # process the reset of the lines
    try:
        lines = Pygtail(log_file, offset_file=UPGRADE_OFFSET).read()
        yield formatSSE(
            ansi_converter.convert(
                lines,
                full=False
            ).replace('\n', '<br>')
        )
    except:
        pass

def checkUpgradeStatus():
    while isRequestOngoing('upgrade'):
        yield formatSSE('1')
        time.sleep(30)
    if getUpgradeExitCode() == 0:
        # kamailio will be reloaded when dsiprouter is reloaded
        getSharedMemoryDict(STATE_SHMEM_NAME)['dsip_reload_required'] = True
    yield formatSSE('0')


@app.route('/upgrade/status')
def getUpgradeStatus():
    try:
        if not session.get('logged_in'):
            return 'Unauthorized', 401
        if not has_permissions(['dsip_admin']):
            return 'Forbidden', StatusCodes.HTTP_FORBIDDEN

        if (settings.DEBUG):
            debugEndpoint()

        return Response(
            checkUpgradeStatus(),
            mimetype="text/event-stream",
            headers={
                'X-Accel-Buffering': 'no',
                'Cache-Control': 'no-cache',
                'Connection': 'keep-alive'
            },
        )

    except Exception as ex:
        debugException(ex)
        return 'Failed Checking Status', StatusCodes.HTTP_INTERNAL_SERVER_ERROR

@app.route('/upgrade/log')
def getUpgradeLog():
    try:
        if not session.get('logged_in'):
            return 'Unauthorized', 401
        if not has_permissions(['dsip_admin']):
            return 'Forbidden', StatusCodes.HTTP_FORBIDDEN

        if (settings.DEBUG):
            debugEndpoint()

        accept = request.headers.get('Accept', '').lower()
        if accept == 'text/event-stream':
            return Response(
                readLogChunk(UPGRADE_LOG),
                mimetype="text/event-stream",
                headers={
                    'X-Accel-Buffering': 'no',
                    'Cache-Control': 'no-cache',
                    'Connection': 'keep-alive'
                },
            )
        else:
            with open(UPGRADE_LOG, 'r') as f:
                return Response(
                    ansi_converter.convert(f.read(), full=False).replace('\n', '<br>'),
                    mimetype="text/html",
                )
    except FileNotFoundError:
        return 'File not found', 404
    except http_exceptions.HTTPException as ex:
        debugException(ex)
        return showError(type='http', code=ex.code, msg=ex.description)
    except Exception as ex:
        debugException(ex)
        error = "server"
        return showError(type=error)


# custom jinja filters
def yesOrNoFilter(list, field):
    if list == 1:
        return "Yes"
    else:
        return "No"


def noneFilter(list):
    if list is None:
        return ""
    else:
        return list


def tn10Filter(tn):
    """NANP number as bare 10 digits -- see ocnfraud tn_mismatch.format_tn10()."""
    return ocnfraud_tn_mismatch.format_tn10(tn)


def attrFilter(s, attr, delims=(',', ':')):
    if s is None:
        return ''
    try:
        return dict(
            item.split(delims[1], maxsplit=1) for item in s.split(delims[0])
        )[attr]
    except:
        return ''


def domainTypeFilter(list):
    if list is None:
        return "Unknown"
    elif list == "0":
        return "Static"
    elif list == "1":
        return "Dynamic"
    elif list == "2":
        return "Static using Dispatcher"
    elif list == "3":
        return "MSTeams"
    else:
        return "Other"


def imgFilter(name):
    images_url = urllib.parse.urljoin(app.static_url_path, 'images')
    search_path = os.path.join(app.static_folder, 'images', name)
    filenames = glob.glob(search_path + '.*')
    if len(filenames) > 0:
        return urllib.parse.urljoin(images_url, filenames[0])
    else:
        return ""

# custom jinja context processors
@app.context_processor
def injectGlobals():
    state = getSharedMemoryDict(STATE_SHMEM_NAME)
    return {
        'settings': settings,
        'state': state,
        'licenseValid': lambda tag: getLicenseStatusFromStateDict(state['dsip_license_store'], tag),
        'user_groups': session.get('user_groups') or []
    }


# DEPRECATED: now done by dsiprouter.sh (CLI commands run by dsip-init.service), marked for removal in v0.80
# def getDynamicNetworkSettings():
#     """
#     Get the network settings depending on the state of NETWORK_MODE when called
#
#     :return:    network settings or empty dict
#     :rtype:     dict
#     """
#
#     if settings.NETWORK_MODE == 1:
#         return {}
#     elif settings.NETWORK_MODE == 2:
#         raise NotImplementedError()
#
#     int_ip = getInternalIP('4')
#     int_ip6 = getInternalIP('6')
#     int_net = getInternalCIDR('4')
#     int_net6 = getInternalCIDR('6')
#     int_fqdn = socket.getfqdn()
#     ext_ip = getExternalIP('4')
#     ext_ip6 = getExternalIP('6')
#     ext_fqdn = ipToHost(ext_ip)
#     if os.path.exists('/proc/net/if_inet6'):
#         try:
#             with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
#                 s.connect((int_ip6, 0))
#             ipv6_enabled = True
#         except:
#             ipv6_enabled = False
#     else:
#         ipv6_enabled = False
#
#     return {
#         'IPV6_ENABLED': ipv6_enabled,
#         'INTERNAL_IP_ADDR': int_ip if int_ip is not None else '',
#         'INTERNAL_IP_NET': int_net if int_net is not None else '',
#         'INTERNAL_IP6_ADDR': int_ip6 if int_ip6 is not None else '',
#         'INTERNAL_IP6_NET': int_net6 if int_net6 is not None else '',
#         'EXTERNAL_IP_ADDR': ext_ip if ext_ip is not None else int_ip if int_ip is not None else '',
#         'EXTERNAL_IP6_ADDR': ext_ip6 if ext_ip6 is not None else int_ip6 if int_ip6 is not None else '',
#         'EXTERNAL_FQDN': ext_fqdn if ext_fqdn is not None else int_fqdn if int_fqdn is not None else ''
#     }

# DEPRECATED: updating network settings portion of this function has moved to the CLI
#             marked for refactoring in v0.80 as shown below
#               def syncSettings(new_fields={}):
def syncSettings(new_fields={}, update_net=False):
    """
    Synchronize settings.py with shared mem / db

    :param new_fields:      fields to override when syncing
    :type new_fields:       dict
    :return:                None
    :rtype:                 None
    """

    try:
        # sync settings from settings.py
        if settings.LOAD_SETTINGS_FROM == 'file' or settings.DSIP_ID is None:
            # need to grab any changes on disk b4 merging
            reload(settings)

        # if DSIP_ID is not set, generate it
        if settings.DSIP_ID is None:
            with open('/etc/machine-id', 'r') as f:
                settings.DSIP_ID = Credentials.hashCreds(f.read().rstrip())

        # if HOMER_ID is not set, generate it
        if settings.HOMER_ID is None:
            with open('/etc/machine-id', 'r') as f:
                settings.HOMER_ID = int(Credentials.hashCreds(f.read().rstrip(), dklen=4)[0:8], 16)

        # sync settings from settings.py
        if settings.LOAD_SETTINGS_FROM == 'file':

            # format fields for DB
            fields = settingsToTableFormat(settings, updates=new_fields)

            # update the table
            updateDsipSettingsTable(fields)

            # revert db formatting
            fields = settingsTableToDict(fields)

        # sync settings from dsip_settings table
        elif settings.LOAD_SETTINGS_FROM == 'db':
            fields = getDsipSettingsTableAsDict(settings.DSIP_ID, updates=new_fields)

        # no configured storage device to sync settings to/from
        else:
            raise ValueError('invalid value for LOAD_SETTINGS_FROM, acceptable values: "file" or "db"')

        # update and reload settings file
        if len(fields) > 0:
            updateConfig(settings, fields, hot_reload=True)

    except sql_exceptions.SQLAlchemyError as ex:
        debugException(ex)
        IO.printerr('Could Not Update dsip_settings Database Table')
        raise


def sigHandler(signum=None, frame=None):
    """ Logic for trapped signals """
    # ignore SIGHUP
    if signum == signal.SIGHUP.value:
        IO.printwarn("Received SIGHUP.. ignoring signal")
        IO.logwarn("Received SIGHUP.. ignoring signal")
    # sync settings from db or file
    elif signum == signal.SIGUSR1.value:
        IO.printdbg("Received SIGUSR1 syncing settings from {}".format(settings.LOAD_SETTINGS_FROM))
        IO.logdbg("Received SIGUSR1 syncing settings from {}".format(settings.LOAD_SETTINGS_FROM))
        syncSettings()
    # sync settings from shared memory
    elif signum == signal.SIGUSR2.value:
        IO.printdbg("Received SIGUSR2 syncing settings from shared memory")
        IO.logdbg("Received SIGUSR2 syncing settings from shared memory")
        shared_settings = dict(getSharedMemoryDict(SETTINGS_SHMEM_NAME).items())
        syncSettings(shared_settings)
    # run teardown logic before exiting
    elif signum == signal.SIGINT.value:
        IO.printdbg("Received SIGINT tearing down services")
        IO.logdbg("Received SIGINT tearing down services")
        teardown()
        sys.exit(0)
    # run teardown logic before exiting
    elif signum == signal.SIGTERM.value:
        IO.printdbg("Received SIGTERM tearing down services")
        IO.logdbg("Received SIGTERM tearing down services")
        teardown()
        sys.exit(0)


def replaceAppLoggers(log_handler):
    """ Handle configuration of web server loggers """

    # close current log handlers
    for handler in copy(logging.getLogger('werkzeug').handlers):
        logging.getLogger('werkzeug').removeHandler(handler)
        handler.close()
    for handler in copy(logging.getLogger('sqlalchemy').handlers):
        logging.getLogger('sqlalchemy').removeHandler(handler)
        handler.close()

    # DSIP_LOG_LEVEL (e.g. 3) is dsiprouter's own numeric scale, used elsewhere
    # as a raw arg to shared.py's CRITICAL/ERROR/INFO/WARNING/DEBUG print/log
    # helpers -- it is NOT one of stdlib logging's DEBUG=10/INFO=20/WARNING=30/
    # etc. constants. Passing it straight into setLevel() here means "3" sits
    # below even DEBUG, so every one of these loggers' internal messages passes
    # the threshold and gets fully formatted and emitted -- including
    # SQLAlchemy's own per-ROW echo logging. That's invisible at small table
    # sizes, but is a genuine multi-second-per-request cost once a query
    # returns tens/hundreds of thousands of rows (confirmed: a single
    # 455k-row fetch cost ~20s of pure logging overhead, nothing to do with
    # the query itself). Floor just the SQLAlchemy loggers at WARNING so their
    # internal per-row chatter can never regress request latency like this;
    # werkzeug's request-line logging (much cheaper, one line per request, and
    # useful for access logs) keeps using DSIP_LOG_LEVEL as before.
    _sqlalchemy_log_level = max(settings.DSIP_LOG_LEVEL, logging.WARNING)

    # replace vanilla werkzeug and sqlalchemy log handler
    logging.getLogger('werkzeug').addHandler(log_handler)
    logging.getLogger('werkzeug').setLevel(settings.DSIP_LOG_LEVEL)
    logging.getLogger('sqlalchemy.engine').addHandler(log_handler)
    logging.getLogger('sqlalchemy.engine').setLevel(_sqlalchemy_log_level)
    logging.getLogger('sqlalchemy.dialects').addHandler(log_handler)
    logging.getLogger('sqlalchemy.dialects').setLevel(_sqlalchemy_log_level)
    logging.getLogger('sqlalchemy.pool').addHandler(log_handler)
    logging.getLogger('sqlalchemy.pool').setLevel(_sqlalchemy_log_level)
    logging.getLogger('sqlalchemy.orm').addHandler(log_handler)
    logging.getLogger('sqlalchemy.orm').setLevel(_sqlalchemy_log_level)


def intializeGlobalSettings():
    """
    Initialize global settings and make it accessible in shared memory

    :return:    None
    :rtype:     None
    """

    syncSettings()

    updated_settings = objToDict(settings)
    createSharedMemoryDict(updated_settings, name=SETTINGS_SHMEM_NAME)

    if settings.DEBUG:
        IO.printinfo(f'global settings initialized: {updated_settings}')


def intializeGlobalState():
    """
    Initialize global state and make it accessible in shared memory

    :return:    None
    :rtype:     None
    """

    # create/update the shared state file
    # if the state got corrupted throw it away and start fresh
    try:
        state = updatePersistentState({
            'dsip_reload_ongoing': False,
            'dsip_reload_required': False,
        })
    except json.JSONDecodeError:
        state = {}

    # license checks are always performed on startup, not loaded from state file
    state['dsip_license_store'] = licenseDictToStateDict(settings.DSIP_LICENSE_STORE)
    state['kam_reload_required'] = state.get('kam_reload_required', False)
    state['dsip_reload_required'] = state.get('dsip_reload_required', False)
    state['dsip_reload_ongoing'] = state.get('dsip_reload_ongoing', False)

    createSharedMemoryDict(state, name=STATE_SHMEM_NAME)

    if settings.DEBUG:
        IO.printinfo(f'global state initialized: {state}')

def intializeAuthModules():
    global auth_modules

    for modname in settings.AUTH_MODULES.keys():
        # Use the Base Dir to specify the location of the plugin required for this domain
        spec = importlib.util.spec_from_file_location(
            f'auth.{modname}',
            f'{settings.DSIP_PROJECT_DIR}/gui/modules/api/auth/{modname}/interface.py'
        )
        auth_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(auth_mod)
        auth_mod.initialize()
        auth_modules.append(auth_mod)

def guiLicenseCheck(tag):
    global state
    return getLicenseStatusFromStateDict(state['dsip_license_store'], tag)


class NoBjoernFileWrapper:
    """WSGI middleware: strip wsgi.file_wrapper so bjoern never takes its sendfile() path (see initApp)."""

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        environ.pop('wsgi.file_wrapper', None)
        return self.wsgi_app(environ, start_response)


def initApp(flask_app):
    # trap signals we handle as soon as possible.
    # we do not want any allocated shared memory / DB connections / socket files hanging around on startup failure
    signal.signal(signal.SIGHUP, sigHandler)
    signal.signal(signal.SIGUSR1, sigHandler)
    signal.signal(signal.SIGUSR2, sigHandler)
    signal.signal(signal.SIGINT, sigHandler)
    signal.signal(signal.SIGTERM, sigHandler)

    # load the DB objects into memory
    global global_db_engine, global_session_loader
    global_db_engine, global_session_loader = createSessionObjects()
    # make sure we did not break the global naming contract with the database module
    assert DB_ENGINE_NAME in globals() and SESSION_LOADER_NAME in globals()

    # Setup the Flask session manager with a random secret key
    if settings.DSIP_SESSION_KEY is None:
        flask_app.secret_key = os.urandom(32)
    else:
        flask_app.secret_key = AES_CTR.decrypt(settings.DSIP_SESSION_KEY, decode=False)

    # Setup Flask timed url serializer
    flask_app.config['EMAIL_SALT'] = urandomChars()
    flask_app.config['TIMED_SERIALIZER'] = URLSafeTimedSerializer(flask_app.config["SECRET_KEY"])

    # Add jinja2 filters
    flask_app.jinja_env.filters["attrFilter"] = attrFilter
    flask_app.jinja_env.filters["yesOrNoFilter"] = yesOrNoFilter
    flask_app.jinja_env.filters["noneFilter"] = noneFilter
    flask_app.jinja_env.filters["imgFilter"] = imgFilter
    flask_app.jinja_env.filters["domainTypeFilter"] = domainTypeFilter
    flask_app.jinja_env.filters["tn10"] = tn10Filter

    # Add jinja2 functions (these must be independent from the context processor)
    flask_app.jinja_env.globals.update(zip=zip)
    flask_app.jinja_env.globals.update(jsonLoads=json.loads)

    # cache-busting query string for static assets (upstream's helper):
    # the file's mtime, so a changed asset gets a new URL without a VERSION bump
    _static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
    def staticAssetVersion(relpath):
        try:
            return str(int(os.path.getmtime(os.path.join(_static_dir, relpath))))
        except OSError:
            return settings.VERSION
    flask_app.jinja_env.globals.update(staticAssetVersion=staticAssetVersion)

    # Dynamically update settings
    intializeGlobalSettings()

    # Reload Kamailio with the settings from dSIPRouter settings config
    try:
        reloadKamailio()
    except Exception as ex:
        IO.printwarn(f'Startup reloadKamailio() failed (continuing GUI startup): {ex}')
        IO.logwarn(f'Startup reloadKamailio() failed (continuing GUI startup): {ex}')

    # configs depending on updated settings go here
    # DEPRECATED: flask_app.env is deprecated and only flask_app.debug will be used in the future, marked for removal in v0.80
    flask_app.env = "development" if settings.DEBUG else "production"
    flask_app.debug = settings.DEBUG

    # DEPRECATED: class interface changed and will be removed in Flask 2.3, marked for review in v0.80
    #             customize 'app.json_provider_class' or 'app.json' instead
    # Set flask JSON encoder
    flask_app.json_encoder = CreateEncoder()

    # Set session / cookie options
    flask_app.config.update(
        SESSION_PROTECTION='strong',
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        REMEMBER_COOKIE_SECURE=True,
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_DURATION=datetime.timedelta(minutes=settings.GUI_INACTIVE_TIMEOUT),
        PERMANENT_SESSION_LIFETIME=datetime.timedelta(minutes=settings.GUI_INACTIVE_TIMEOUT),
    )

    # Setup ProxyFix middleware
    flask_app = ProxyFix(flask_app, 1, 1, 1, 1, 1)

    # Never hand bjoern a wsgi.file_wrapper: bjoern 3.2.2's sendfile() path
    # loops forever on EPIPE when the client goes away (reproduced: ~700k
    # "Client N hit errno 32" lines in 3 s for one abandoned favicon). That
    # flooded the log and aborted the GUI on 2026-10-19 23:26 (browser
    # navigated away while /favicon.ico was in flight) and is the likely cause
    # of the 2026-08-26 disk-full incident. Without the wrapper, Flask's
    # send_file falls back to Werkzeug's own chunked FileWrapper, which bjoern
    # writes on its normal path -- one log line on a disconnect, no loop.
    flask_app = NoBjoernFileWrapper(flask_app)

    # change umask to 660 before creating sockets
    # this allows members of the dsiprouter group access
    os.umask(~0o660 & 0o777)

    # remove sockets / PID file from previous runs (only possible on SIGKILL or system halt)
    if os.path.exists(settings.DSIP_UNIX_SOCK):
        os.remove(settings.DSIP_UNIX_SOCK)

    # Initialize global variables based on persistent state
    intializeGlobalState()

    # Initialize authentication modules
    intializeAuthModules()

    # write out the main proc's PID
    with open(settings.DSIP_PID_FILE, 'w') as pidfd:
        pidfd.write(str(os.getpid()))

    # start the Flask App server
    bjoern.run(flask_app, 'unix:{}'.format(settings.DSIP_UNIX_SOCK), reuse_port=True)


def teardown():
    global global_db_engine

    try:
        setPersistentState(objToDict(globals))
    except:
        pass
    try:
        for auth_mod in auth_modules:
            auth_mod.teardown()
    except:
        pass
    try:
        getSharedMemoryDict(SETTINGS_SHMEM_NAME).unlink()
    except:
        pass
    try:
        getSharedMemoryDict(STATE_SHMEM_NAME).unlink()
    except:
        pass
    try:
        close_all_sessions()
    except:
        pass
    try:
        global_db_engine.dispose(close=True)
    except:
        pass
    try:
        os.remove(settings.DSIP_PID_FILE)
    except:
        pass


def main():
    try:
        # start the main proc here
        # from this point on shutdown is handled by signalling to the main proc
        initApp(app)
        # should not be reachable, we always exit with an exception or signal handler
        IO.printerr('a fatal logic error occurred, bypassing the signal handler')
        IO.logerr('a fatal logic error occurred, bypassing the signal handler')
        sys.exit(1)
    except SystemExit as ex:
        # normal exit, call underlying C-API with exit code
        if ex.code == 0:
            IO.printinfo('exited successfully')
            IO.loginfo('exited successfully')
            os._exit(0)
        # an exception bubbled up, allow caller to handler it
        raise


if __name__ == "__main__":
    main()
