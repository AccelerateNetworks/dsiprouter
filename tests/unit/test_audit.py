"""resources/audit and gui/util/audit.py: the row-change audit triggers and
the GUI request audit.

The trigger SQL runs as DB root from information_schema replies, so names
are checked, secrets never reach the audit table and a failed audit insert
never fails the original write. The GUI hook logs who changed what, never
request bodies, query values or the Authorization header, and never breaks
a request."""
import importlib.util
import json
import os
import re
import types
import unittest

from _helpers import GUI, REPO, load_functions

AUDIT_DIR = os.path.join(REPO, 'resources', 'audit')
DSIPROUTER = os.path.join(GUI, 'dsiprouter.py')


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# own module names: test_fork_schema imports resources/schema/generate.py as "generate"
asql = _load('dsip_audit_sql', os.path.join(AUDIT_DIR, 'audit_sql.py'))
gaudit = _load('dsip_gui_audit', os.path.join(GUI, 'util', 'audit.py'))

try:
    import flask
except ImportError:  # pragma: no cover - only the live venv has Flask
    flask = None


def read(path):
    with open(path) as fh:
        return fh.read()


class SensitiveColumns(unittest.TestCase):

    def test_secrets_are_redacted(self):
        for name in ('password', 'PASSWORD', 'auth_password', 'passwd', 'passphrase', 'secret',
                     'client_secret', 'token', 'api_token', 'key', 'api_key', 'apikey', 'API_KEY',
                     'privkey', 'priv_key', 'private_key', 'secret_key', 'key_pem', 'ha1', 'ha1b',
                     'auth_ha1', 'cert_data', 'pem', 'cert_pem', 'license_key'):
            with self.subTest(name=name):
                self.assertTrue(asql.is_sensitive(name))

    def test_ordinary_columns_are_kept(self):
        for name in ('keepalive', 'setting_key', 'template_key', 'record_key', 'lookup_key',
                     'key_type', 'keyword', 'bypass', 'bypass_lcr', 'rtp_passthrough', 'passive',
                     'alpha1', 'privilege', 'privileges', 'private_ip', 'private_address',
                     'description', 'address', 'username', 'gwid', 'attrs', 'cert', 'domain'):
            with self.subTest(name=name):
                self.assertFalse(asql.is_sensitive(name))


def cols(*spec):
    return [asql.Column(*s) for s in spec]


SAMPLE = cols(('gwid', 'int', 1), ('address', 'varchar', 0), ('auth_password', 'varchar', 0),
              ('cert_blob', 'blob', 0), ('enabled', 'bit', 0))


def triggers_by_event(sql):
    out = {}
    for block in sql.split('END;;'):
        m = re.search(r'TRIGGER `(audit_\w+)`\nAFTER (INSERT|UPDATE|DELETE) ON `(\w+)`', block)
        if m:
            out[m.group(2)] = block
    return out


class TriggerSql(unittest.TestCase):

    def setUp(self):
        self.sql = asql.trigger_sql('dr_gateways', SAMPLE)
        self.trig = triggers_by_event(self.sql)

    def test_three_named_after_triggers(self):
        self.assertEqual(set(self.trig), {'INSERT', 'UPDATE', 'DELETE'})
        for event, suffix in (('INSERT', 'ins'), ('UPDATE', 'upd'), ('DELETE', 'del')):
            self.assertIn(f'CREATE OR REPLACE DEFINER = CURRENT_USER TRIGGER `audit_dr_gateways_{suffix}`\n'
                          f'AFTER {event} ON `dr_gateways` FOR EACH ROW', self.sql)

    def test_audit_failure_never_fails_the_write(self):
        for event, body in self.trig.items():
            with self.subTest(event=event):
                self.assertIn('DECLARE CONTINUE HANDLER FOR SQLEXCEPTION BEGIN END;', body)

    def test_insert(self):
        body = self.trig['INSERT']
        self.assertIn("VALUES ('dr_gateways', 'INSERT', LEFT(CONCAT_WS(',', NEW.`gwid`), 255),\n        NULL,", body)
        self.assertIn("'address', NEW.`address`", body)
        self.assertIn("'auth_password', '<redacted>'", body)
        self.assertNotIn('NEW.`auth_password`', body)
        self.assertNotIn('OLD.', body)
        self.assertIn("CONCAT('<', OCTET_LENGTH(NEW.`cert_blob`), ' bytes>')", body)
        self.assertIn("'enabled', CAST(NEW.`enabled` AS UNSIGNED)", body)

    def test_delete(self):
        body = self.trig['DELETE']
        self.assertIn("'DELETE', LEFT(CONCAT_WS(',', OLD.`gwid`), 255)", body)
        self.assertIn("'auth_password', '<redacted>'", body)
        self.assertNotIn('NEW.', body)
        self.assertRegex(body, r"JSON_OBJECT\(.*\),\n        NULL,\n")

    def test_update_logs_only_changes_and_marks_changed_secrets(self):
        body = self.trig['UPDATE']
        cond = re.search(r'IF NOT \((.*)\) THEN', body).group(1)
        self.assertEqual(cond.split(' AND '), [f'OLD.`{c.name}` <=> NEW.`{c.name}`' for c in SAMPLE])
        self.assertEqual(body.count("IF(OLD.`auth_password` <=> NEW.`auth_password`, '<redacted>', '<changed>')"), 2)
        self.assertIn("'address', OLD.`address`", body)
        self.assertIn("'address', NEW.`address`", body)
        self.assertIn('END IF;', body)

    def test_actor_and_db_user(self):
        for body in self.trig.values():
            # CURRENT_USER() in a trigger is its definer (root): USER() is the client
            self.assertIn('LEFT(COALESCE(@dsip_actor, USER()), 255), LEFT(USER(), 255)', body)
            self.assertIn('INSERT INTO `dsip_audit`.`row_changes`', body)

    def test_composite_primary_key_in_key_order(self):
        sql = asql.trigger_sql('dr_rules', cols(('b', 'int', 2), ('a', 'varchar', 1), ('note', 'text', 0)))
        self.assertIn("LEFT(CONCAT_WS(',', NEW.`a`, NEW.`b`), 255)", sql)
        self.assertIn("LEFT(CONCAT_WS(',', OLD.`a`, OLD.`b`), 255)", sql)

    def test_no_primary_key(self):
        sql = asql.trigger_sql('dsip_lcr_settings', cols(('setting_key', 'varchar', 0), ('value', 'text', 0)))
        for event in ('INSERT', 'UPDATE', 'DELETE'):
            self.assertIn(f"'dsip_lcr_settings', '{event}', NULL,", sql)
        self.assertIn("'setting_key', NEW.`setting_key`", sql)

    def test_names_from_the_server_are_checked(self):
        for bad in ('a`b', 'a b', "x');DROP", '', 'x' * 65):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                asql.Column(bad, 'int', 0)
        with self.assertRaises(ValueError):
            asql.Column('ok', 'int; DROP', 0)
        with self.assertRaises(ValueError):
            asql.trigger_sql('acc', cols(('id', 'int', 1)))
        with self.assertRaises(ValueError):
            asql.parse_columns(['acc\tid\tint\t1\n'])
        with self.assertRaises(ValueError):
            asql.parse_columns(['dr_rules\tid\tint\n'])
        with self.assertRaises(ValueError):
            asql.parse_names(['audit_x_ins`; DROP TABLE y\n'])

    def test_parse_and_build_all(self):
        reply = ['dr_rules\truleid\tint\t1\n', 'dr_rules\tprefix\tvarchar\t0\n',
                 'subscriber\tid\tint\t1\n', 'subscriber\tha1\tvarchar\t0\n']
        tables = asql.parse_columns(reply)
        self.assertEqual([c.name for c in tables['dr_rules']], ['ruleid', 'prefix'])
        sql = asql.triggers_sql(tables, existing=['audit_dr_rules_ins', 'audit_old_table_upd'])
        self.assertTrue(sql.startswith('DELIMITER ;;\n'))
        self.assertEqual(sql.count('CREATE OR REPLACE'), 6)
        self.assertIn('DELIMITER ;\nDROP TRIGGER IF EXISTS `audit_old_table_upd`;', sql)
        self.assertNotIn('DROP TRIGGER IF EXISTS `audit_dr_rules_ins`', sql)
        self.assertIn("'ha1', '<redacted>'", sql)

    def test_remove_drops_every_audit_trigger_only(self):
        sql = asql.remove_sql(['audit_gone_del'])
        drops = re.findall(r'^DROP TRIGGER IF EXISTS `(\w+)`;$', sql, re.M)
        self.assertEqual(len(drops), 3 * len(asql.AUDITED_TABLES) + 1)
        self.assertTrue(all(d.startswith('audit_') for d in drops))
        self.assertEqual(sql.count('\n'), len(drops))

    def test_trigger_names_fit(self):
        for t in asql.AUDITED_TABLES:
            self.assertRegex(asql.trigger_name(t, 'ins'), asql.TRIGGER)
            self.assertLessEqual(len(asql.trigger_name(t, 'upd')), 64)

    def test_bulk_tables_not_audited(self):
        for t in ('acc', 'cdrs', 'missed_calls', 'htable', 'dsip_lcr_ratedeck', 'dsip_lcr_ocn_routing',
                  'dsip_lcr_rateinfo', 'dsip_npanxx_carrier', 'dsip_endpoint_lease', 'dsip_gw2gwgroup',
                  'dsip_gwgroup2lb'):
            self.assertNotIn(t, asql.AUDITED_TABLES)
        self.assertEqual(len(set(asql.AUDITED_TABLES)), len(asql.AUDITED_TABLES))


class SchemaAndGrants(unittest.TestCase):

    def test_schema(self):
        sql = asql.schema_sql('lcr1')
        self.assertIn('CREATE DATABASE IF NOT EXISTS `dsip_audit`', sql)
        for t in ('row_changes', 'gui_requests'):
            self.assertIn(f'CREATE TABLE IF NOT EXISTS `dsip_audit`.`{t}`', sql)
        self.assertIn("`action` ENUM('INSERT','UPDATE','DELETE') NOT NULL", sql)
        self.assertIn('`ts` DATETIME(3) NOT NULL DEFAULT NOW(3)', sql)
        self.assertEqual(sql.count("`dsip_node` VARCHAR(64) NOT NULL DEFAULT 'lcr1'"), 2)
        self.assertNotRegex(sql.replace("ENUM('INSERT','UPDATE','DELETE')", ''), r'\b(DROP|DELETE|UPDATE|TRUNCATE)\b')
        with self.assertRaises(ValueError):
            asql.schema_sql("x'; DROP DATABASE y; --")

    def test_grants_only_select_insert_on_dsip_audit(self):
        sql = asql.grants_sql('kamailio', ['kamailio\tlocalhost\n', 'kamailio\t%\n'])
        self.assertEqual(sql, "GRANT SELECT ON `dsip\\_audit`.* TO 'kamailio'@'localhost';\n"
                              "GRANT INSERT ON `dsip_audit`.`gui_requests` TO 'kamailio'@'localhost';\n"
                              "GRANT SELECT ON `dsip\\_audit`.* TO 'kamailio'@'%';\n"
                              "GRANT INSERT ON `dsip_audit`.`gui_requests` TO 'kamailio'@'%';\n")
        for bad in (["kamailio\tlocalhost'; DROP\n"], ['root\tlocalhost\n'], ['kamailio\n'], []):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                asql.grants_sql('kamailio', bad)

    def test_main_rejects_bad_input(self):
        import contextlib
        import io
        import sys
        old = sys.stdin
        try:
            sys.stdin = io.StringIO('acc\tid\tint\t1\n')
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(asql.main(['triggers']), 1)
            self.assertEqual(out.getvalue(), '')
        finally:
            sys.stdin = old


class ApplyScript(unittest.TestCase):
    APPLY = read(os.path.join(AUDIT_DIR, 'apply.sh'))

    def test_like_the_schema_script(self):
        for s in ('SET SESSION sql_log_bin = 0; SET SESSION lock_wait_timeout = ${LOCK_WAIT};',
                  '--local-infile=0', '--defaults-extra-file=<(', '-dryrun|--dry-run) DRYRUN=1',
                  '-remove|--remove) REMOVE=1', "*[$'\\n\\r']*", 'python3 -I "${AUDIT_DIR}/audit_sql.py"'):
            self.assertIn(s, self.APPLY)

    def test_server_replies_go_through_the_generator(self):
        self.assertIn('gen triggers --stale "${TMP}/existing" <"${TMP}/columns"', self.APPLY)
        self.assertIn('gen grants --user "$KAM_DB_USER" <"${TMP}/accounts"', self.APPLY)
        self.assertIn('gen remove <"${TMP}/existing"', self.APPLY)
        self.assertIn('[[ "$KAM_DB_USER" =~ ^[A-Za-z0-9_.-]{1,80}$', self.APPLY)

    def test_config_files(self):
        cnf = read(os.path.join(AUDIT_DIR, 'mariadb-server-audit.cnf'))
        self.assertRegex(cnf, r'(?m)^server_audit_events\s*=\s*CONNECT,QUERY_DDL,QUERY_DCL$')
        self.assertRegex(cnf, r'(?m)^server_audit_excl_users\s*=\s*kamailio$')
        self.assertRegex(cnf, r'(?m)^server_audit_output_type\s*=\s*syslog$')
        rules = read(os.path.join(AUDIT_DIR, 'auditd.rules'))
        rules_only = '\n'.join(l for l in rules.splitlines() if not l.startswith('#'))
        keys = re.findall(r'(?:-k |key=)(\S+)', rules_only)
        self.assertTrue(keys and all(k.startswith('dsip_') for k in keys), keys)
        for path in ('/etc/dsiprouter', '/etc/kamailio', '/opt/dsiprouter', '/usr/bin/mysql', '/usr/bin/mariadb'):
            self.assertIn(path, rules)
        # exclusions before the rule they carve out of
        self.assertLess(rules.index('never,exit -F dir=/opt/dsiprouter/venv'),
                        rules.index('always,exit -F dir=/opt/dsiprouter '))


# ------------------------------------------------------------------ GUI side

class FakeRequest:
    def __init__(self, method='POST', path='/carriergroups', endpoint='addUpdateCarrierGroups',
                 args=None, headers=None, form=None, remote_addr='192.0.2.10'):
        self.method, self.path, self.endpoint = method, path, endpoint
        self.args = args or {}
        self.headers = headers or {}
        self.form = form or {}
        self.remote_addr = remote_addr
        # Flask's matched route: the template, here the same as the path
        self.url_rule = type('Rule', (), {'rule': path})()


class RouteTemplate(unittest.TestCase):

    def test_path_token_not_logged(self):
        req = FakeRequest(path='/api/v1/lease/s3cr3t-token-value')
        req.url_rule = type('Rule', (), {'rule': '/api/v1/lease/<token>'})()
        self.assertEqual(gaudit.routeOf(req), '/api/v1/lease/<token>')
        req.url_rule = None
        self.assertEqual(gaudit.routeOf(req), '<no route>')

    def test_more_secret_names_redacted(self):
        for name in ('pwd', 'db_pw', 'wifi_psk', 'credentials', 'otp', 'session_cookie', 'jwt', 'salt', 'pw_hash'):
            self.assertTrue(asql.SENSITIVE_COLUMN.search(name), name)


class CaptureLog:
    def __init__(self):
        self.lines = []

    def info(self, msg):
        self.lines.append(msg)


SECRET = 'example-password-value'
TOKEN = 'Bearer example-api-token-value'
WRITE_PREFIXES = ('/api/v1/lease', '/lcr/lrn_lookup')


class RequestAudit(unittest.TestCase):

    def setUp(self):
        self.log = CaptureLog()
        self.rows = []
        self.auditor = gaudit.RequestAuditor(WRITE_PREFIXES, db_insert=self.rows.append, syslog=self.log)
        self.session = {'logged_in': True, 'username': 'alice', 'user_groups': ['dsip_engineer'],
                        'auth_source': 'dsip_user'}

    def run_request(self, req, session=None, status=200):
        session = self.session if session is None else session
        before = self.auditor.before(req, session)
        self.auditor.after(req, session, types.SimpleNamespace(status_code=status), before)

    def test_post_is_logged_without_secrets(self):
        req = FakeRequest(args={'gwid': '7', 'password': SECRET},
                          headers={'Authorization': TOKEN, 'Cookie': 'session=' + SECRET},
                          form={'password': SECRET, 'name': 'carrier'})
        self.run_request(req, status=201)
        self.assertEqual(len(self.log.lines), 1)
        rec = json.loads(self.log.lines[0])
        self.assertEqual(rec, {'user': 'alice', 'roles': ['dsip_engineer'], 'auth': 'session:dsip_user',
                               'endpoint': 'addUpdateCarrierGroups', 'method': 'POST',
                               'path': '/carriergroups?gwid&password', 'ip': '192.0.2.10', 'status': 201})
        self.assertEqual(self.rows, [{'username': 'alice', 'roles': 'dsip_engineer',
                                      'auth_source': 'session:dsip_user', 'endpoint': 'addUpdateCarrierGroups',
                                      'method': 'POST', 'path': '/carriergroups?gwid&password',
                                      'client_ip': '192.0.2.10', 'status': 201}])
        dumped = self.log.lines[0] + repr(self.rows)
        for leak in (SECRET, TOKEN, 'password-value', 'api-token-value', 'Bearer'):
            self.assertNotIn(leak, dumped)

    def test_get_outside_write_prefixes_not_logged(self):
        for method, path in (('GET', '/carriergroups'), ('GET', '/api/v1/leases'), ('HEAD', '/'),
                             ('OPTIONS', '/api/v1/lease')):
            with self.subTest(method=method, path=path):
                self.run_request(FakeRequest(method=method, path=path))
        self.assertEqual((self.log.lines, self.rows), ([], []))

    def test_get_under_write_prefixes_logged(self):
        self.run_request(FakeRequest(method='GET', path='/api/v1/lease/endpoint', args={'ttl': '60'}))
        self.run_request(FakeRequest(method='HEAD', path='/lcr/lrn_lookup'))
        self.assertEqual([r['path'] for r in self.rows], ['/api/v1/lease/endpoint?ttl', '/lcr/lrn_lookup'])

    def test_api_token_caller(self):
        self.run_request(FakeRequest(method='DELETE', headers={'Authorization': TOKEN}), session={})
        rec = json.loads(self.log.lines[0])
        self.assertEqual((rec['user'], rec['auth'], rec['roles']), ('api-token', 'api_token', []))
        self.assertNotIn(TOKEN, self.log.lines[0])

    def test_logout_keeps_the_user_from_before(self):
        session = dict(self.session)
        req = FakeRequest(method='POST', path='/logout', endpoint='logout')
        before = self.auditor.before(req, session)
        session.clear()
        self.auditor.after(req, session, types.SimpleNamespace(status_code=302), before)
        self.assertEqual(self.rows[0]['username'], 'alice')

    def test_failures_never_raise(self):
        class Boom:
            def info(self, msg):
                raise OSError('syslog down')

        def insert(params):
            raise RuntimeError('db down')

        auditor = gaudit.RequestAuditor(WRITE_PREFIXES, db_insert=insert, syslog=Boom())
        with self.assertLogs('dsiprouter.audit', 'WARNING'):
            auditor.after(FakeRequest(), self.session, types.SimpleNamespace(status_code=200))

        class BadRequest:
            method = 'POST'

            @property
            def path(self):
                raise RuntimeError('broken request')
        with self.assertLogs('dsiprouter.audit', 'WARNING'):
            auditor.after(BadRequest(), self.session, None)
            auditor.before(types.SimpleNamespace(), None)

    def test_missing_audit_table_warns_once_then_skips(self):
        calls = []

        class DBError(Exception):
            pass

        def insert(params):
            calls.append(params)
            ex = Exception('wrapped')
            ex.orig = DBError(1146, "Table 'dsip_audit.gui_requests' doesn't exist")
            raise ex

        auditor = gaudit.RequestAuditor(WRITE_PREFIXES, db_insert=insert, syslog=self.log)
        with self.assertLogs('dsiprouter.audit', 'WARNING') as cm:
            for _ in range(3):
                auditor.after(FakeRequest(), self.session, types.SimpleNamespace(status_code=200))
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(cm.records), 1)
        self.assertEqual(len(self.log.lines), 3)  # syslog still gets every request

    def test_path_keeps_names_only(self):
        self.assertEqual(gaudit.auditPath('/x', {'a': '1', 'b': SECRET}), '/x?a&b')
        self.assertEqual(gaudit.auditPath('/x', None), '/x')
        self.assertLessEqual(len(gaudit.auditPath('/' + 'p' * 5000)), gaudit.MAX_PATH)


class DbActor(unittest.TestCase):

    class Cursor:
        def __init__(self, log, fail=False):
            self.log, self.fail = log, fail

        def execute(self, sql, params=None):
            if self.fail:
                raise RuntimeError('gone')
            self.log.append((sql, params))

        def close(self):
            pass

    def setUp(self):
        self.sent = []
        self.conn = types.SimpleNamespace(info={})
        gaudit.clearActor()

    def tearDown(self):
        gaudit.clearActor()

    def stmt(self):
        gaudit.syncActor(self.conn, self.Cursor(self.sent), 'SELECT 1', (), None, False)

    def test_set_once_per_change_parameterized(self):
        self.stmt()
        self.assertEqual(self.sent, [])  # nothing set, nothing to reset
        gaudit.setActor(gaudit.actorFor('alice'))
        self.stmt()
        self.stmt()
        self.assertEqual(self.sent, [('SET @dsip_actor = %s', ('alice@gui',))])
        gaudit.clearActor()
        self.stmt()
        self.assertEqual(self.sent[-1], ('SET @dsip_actor = %s', (None,)))
        self.assertEqual(self.conn.info, {})

    def test_reset_on_checkin(self):
        gaudit.setActor('bob@gui')
        self.stmt()
        dbapi = types.SimpleNamespace(cursor=lambda: self.Cursor(self.sent))
        record = types.SimpleNamespace(info=self.conn.info)
        gaudit.resetActorOnCheckin(dbapi, record)
        self.assertEqual(self.sent[-1], ('SET @dsip_actor = NULL', None))
        self.assertEqual(record.info, {})
        n = len(self.sent)
        gaudit.resetActorOnCheckin(dbapi, record)  # nothing set: no round trip
        self.assertEqual(len(self.sent), n)

    def test_failed_reset_is_retried_on_next_statement(self):
        gaudit.setActor('bob@gui')
        self.stmt()
        dbapi = types.SimpleNamespace(cursor=lambda: self.Cursor(self.sent, fail=True))
        with self.assertLogs('dsiprouter.audit', 'WARNING'):
            gaudit.resetActorOnCheckin(dbapi, types.SimpleNamespace(info=self.conn.info))
        gaudit.clearActor()
        self.stmt()
        self.assertEqual(self.sent[-1], ('SET @dsip_actor = %s', (None,)))

    def test_failed_set_does_not_raise(self):
        gaudit.setActor('carol@gui')
        with self.assertLogs('dsiprouter.audit', 'WARNING'):
            gaudit.syncActor(self.conn, self.Cursor(self.sent, fail=True), 'UPDATE x', (), None, False)

    def test_before_sets_the_actor(self):
        auditor = gaudit.RequestAuditor(())
        auditor.before(FakeRequest(), {'logged_in': True, 'username': 'dave', 'user_groups': []})
        self.assertEqual(gaudit.currentActor(), 'dave@gui')
        auditor.before(FakeRequest(headers={'Authorization': TOKEN}), {})
        self.assertEqual(gaudit.currentActor(), 'api-token@gui')
        auditor.before(FakeRequest(), {})
        self.assertIsNone(gaudit.currentActor())


class AppWiring(unittest.TestCase):
    SRC = read(DSIPROUTER)

    def test_hooks_registered(self):
        before = self.SRC[self.SRC.index('def before_request():'):self.SRC.index('# dsip_admin only, any method')]
        self.assertLess(before.index('request_auditor.before(request, session)'), before.index('forkRoleCheck('))
        self.assertLess(before.index('_refreshSessionRoles()'), before.index('request_auditor.before('))
        self.assertIn('RequestAuditor(GUI_WRITE_PREFIXES,', self.SRC)
        self.assertRegex(self.SRC, r'@app\.teardown_request\ndef audit_teardown_request\(exc=None\):\n(\s+#.*\n)*\s+clearActor\(\)')
        db = read(os.path.join(GUI, 'database', '__init__.py'))
        self.assertIn('installActorHooks(db_engine)', db)

    def test_after_request_hook_never_breaks_the_response(self):
        class Raising:
            def after(self, *a):
                raise RuntimeError('audit broken')
        app = types.SimpleNamespace(after_request=lambda f: f)
        resp = object()
        for g in (types.SimpleNamespace(get=lambda k: None), None):
            ns = load_functions(DSIPROUTER, ['audit_after_request'], {
                'app': app, 'request_auditor': Raising(), 'request': FakeRequest(), 'session': {}, 'g': g})
            self.assertIs(ns.audit_after_request(resp), resp)

    def test_raw_connections_carry_actor(self):
        for mod in ('ocnfraud', 'ai_screening'):
            src = read(os.path.join(GUI, 'modules', mod, 'db.py'))
            self.assertIn("cur.execute('SET @dsip_actor = %s', (actor,))", src)
            self.assertIn('from util.audit import currentActor', src)


@unittest.skipIf(flask is None, 'Flask not installed')
class FlaskRequestAudit(unittest.TestCase):

    def test_real_request_objects(self):
        app = flask.Flask(__name__)
        app.secret_key = 'test'
        log, rows = CaptureLog(), []
        auditor = gaudit.RequestAuditor(WRITE_PREFIXES, db_insert=rows.append, syslog=log)
        with app.test_request_context('/carriergroups?gwid=7&password=' + SECRET, method='POST',
                                      data={'password': SECRET}, headers={'Authorization': TOKEN},
                                      environ_base={'REMOTE_ADDR': '198.51.100.7'}):
            flask.session.update({'logged_in': True, 'username': 'alice', 'user_groups': ['dsip_admin'],
                                  'auth_source': 'settings'})
            before = auditor.before(flask.request, flask.session)
            auditor.after(flask.request, flask.session, flask.Response(status=200), before)
        rec = json.loads(log.lines[0])
        self.assertEqual((rec['path'], rec['ip'], rec['status'], rec['user']),
                         ('/carriergroups?gwid&password', '198.51.100.7', 200, 'alice'))
        self.assertNotIn(SECRET, log.lines[0] + repr(rows))
        self.assertNotIn(TOKEN, log.lines[0] + repr(rows))
        gaudit.clearActor()


if __name__ == '__main__':
    unittest.main()
