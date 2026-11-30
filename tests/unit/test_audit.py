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
import time
import types
import unittest
from unittest import mock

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
                     'auth_ha1', 'cert_data', 'pem', 'cert_pem', 'license_key',
                     'smtp-pwd', 'api.jwt', 'webhook-psk', 'db.salt', 'x-ha1', 'user-hash-id'):
            with self.subTest(name=name):
                self.assertTrue(asql.is_sensitive(name))

    def test_sql_regex_matches_python_rule(self):
        self.assertEqual(asql.SENSITIVE_SQL_REGEX, '(?i)' + asql.SENSITIVE_COLUMN.pattern)
        self.assertIn('[_.-]', asql.SENSITIVE_SQL_REGEX)

    def test_ordinary_columns_are_kept(self):
        for name in ('keepalive', 'setting_key', 'template_key', 'record_key', 'lookup_key',
                     'key_type', 'keyword', 'bypass', 'bypass_lcr', 'rtp_passthrough', 'passive',
                     'alpha1', 'privilege', 'privileges', 'private_ip', 'private_address',
                     'description', 'address', 'username', 'gwid', 'attrs', 'cert', 'domain',
                     'hashtag', 'power', 'smtp-host', 'api.version', 'pwdx', 'a.hashing'):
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
        self.assertEqual(cond.split(' AND '), [
            'OLD.`gwid` <=> NEW.`gwid`',
            'CAST(OLD.`address` AS BINARY) <=> CAST(NEW.`address` AS BINARY)',
            'CAST(OLD.`auth_password` AS BINARY) <=> CAST(NEW.`auth_password` AS BINARY)',
            'OLD.`cert_blob` <=> NEW.`cert_blob`',
            'OLD.`enabled` <=> NEW.`enabled`'])
        self.assertEqual(body.count("IF(CAST(OLD.`auth_password` AS BINARY) <=> CAST(NEW.`auth_password` AS BINARY), "
                                    "'<redacted>', '<changed>')"), 2)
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

    def test_string_types_compared_as_bytes(self):
        for t in ('char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext', 'enum', 'set'):
            with self.subTest(t=t):
                sql = asql.trigger_sql('dr_gateways', cols(('x', t, 0), ('n', 'int', 0)))
                self.assertIn('CAST(OLD.`x` AS BINARY) <=> CAST(NEW.`x` AS BINARY)', sql)
                self.assertIn('OLD.`n` <=> NEW.`n`', sql)
                self.assertNotIn('CAST(OLD.`n`', sql)

    def test_primary_key_secret_and_binary(self):
        sql = asql.trigger_sql('dsip_complaint_portal_links',
                               cols(('token', 'varchar', 1), ('uid', 'binary', 2), ('b', 'bit', 3), ('id', 'int', 4)))
        self.assertIn("LEFT(CONCAT_WS(',', '<redacted>', HEX(NEW.`uid`), CAST(NEW.`b` AS UNSIGNED), NEW.`id`), 255)", sql)
        self.assertIn("HEX(OLD.`uid`)", sql)
        self.assertNotIn("CONCAT_WS(',', NEW.`token`", sql)
        self.assertNotIn("CONCAT_WS(',', OLD.`token`", sql)

    def test_failfwd_and_portal_links(self):
        schema = read(os.path.join(REPO, 'resources', 'schema', 'fork_schema.sql'))
        self.assertIn('dsip_failfwd', asql.AUDITED_TABLES)
        self.assertIn('dsip_complaint_portal_links', asql.AUDITED_TABLES)
        m = re.search(r'CREATE TABLE[^`]*`dsip_complaint_portal_links`\s*\((.*?)\n\)', schema, re.S)
        self.assertIn('`token`', m.group(1))
        self.assertTrue(asql.is_sensitive('token'))
        sql = asql.trigger_sql('dsip_complaint_portal_links', cols(('id', 'int', 1), ('token', 'varchar', 0),
                                                                    ('label', 'varchar', 0)))
        trig = triggers_by_event(sql)
        self.assertIn("'token', '<redacted>'", trig['INSERT'])
        self.assertNotIn('`token`', trig['INSERT'].replace("'token', '<redacted>'", '').replace('(`table_name`', ''))
        self.assertNotIn('`token`', trig['DELETE'].replace("'token', '<redacted>'", ''))
        # an UPDATE only compares it
        self.assertEqual(trig['UPDATE'].count("'token', IF(CAST(OLD.`token` AS BINARY)"), 2)
        self.assertNotIn("'token', NEW.`token`", trig['UPDATE'])
        self.assertNotIn("'token', OLD.`token`", trig['UPDATE'])

    def test_key_value_tables(self):
        self.assertEqual(set(asql.KV_TABLES), {'dsip_lcr_settings', 'ai_screening_settings'})
        # the key column itself is not hidden, the value is by the key's name
        self.assertFalse(asql.is_sensitive('setting_key'))
        self.assertFalse(asql.is_sensitive('setting_value'))
        kv = cols(('setting_key', 'varchar', 1), ('setting_value', 'text', 0))
        rx = asql.sql_str(asql.SENSITIVE_SQL_REGEX)
        for table in asql.KV_TABLES:
            trig = triggers_by_event(asql.trigger_sql(table, kv))
            ins = trig['INSERT']
            self.assertIn("'setting_key', NEW.`setting_key`", ins)
            self.assertIn(f"'setting_value', IF(IFNULL(NEW.`setting_key` REGEXP {rx}, 1), '<redacted>', NEW.`setting_value`)", ins)
            self.assertIn(f"IF(IFNULL(OLD.`setting_key` REGEXP {rx}, 1), '<redacted>', OLD.`setting_value`)", trig['DELETE'])
            upd = trig['UPDATE']
            self.assertEqual(upd.count("IF(CAST(OLD.`setting_value` AS BINARY) <=> CAST(NEW.`setting_value` AS BINARY), "
                                       "'<redacted>', '<changed>')"), 2)
            self.assertIn(f"IF(IFNULL(OLD.`setting_key` REGEXP {rx}, 1) OR IFNULL(NEW.`setting_key` REGEXP {rx}, 1), ", upd)
        # other tables with a setting_value column are not touched
        sql = asql.trigger_sql('dr_gateways', kv)
        self.assertNotIn('REGEXP', sql)
        # a value column whose key column is gone is hidden
        sql = asql.trigger_sql('dsip_lcr_settings', cols(('id', 'int', 1), ('setting_value', 'text', 0)))
        self.assertIn("'setting_value', '<redacted>'", sql)
        self.assertNotIn("'setting_value', NEW.`setting_value`", sql)
        self.assertNotIn("'setting_value', OLD.`setting_value`", sql)

    def test_sql_regex_is_the_python_rule(self):
        self.assertTrue(asql.SENSITIVE_SQL_REGEX.startswith('(?i)'))
        self.assertEqual(asql.SENSITIVE_SQL_REGEX[4:], asql.SENSITIVE_COLUMN.pattern)
        self.assertNotIn("'", asql.SENSITIVE_SQL_REGEX)
        self.assertNotIn('\\\\', asql.SENSITIVE_SQL_REGEX)
        rx = re.compile(asql.SENSITIVE_SQL_REGEX[4:], re.I)
        for key in ('lrn_api_key', 'LRN_API_KEY', 'api_secret', 'gpu_token', 'admin_password'):
            self.assertTrue(rx.search(key), key)
        for key in ('gpu_target_host', 'default_carrier', 'keepalive'):
            self.assertFalse(rx.search(key), key)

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

    def test_revokes_refuse_decoded_trailing_newline(self):
        for row in ("schema\t'kamailio'@'%'\tkamailio\\n\t",
                    "table\t'kamailio'@'%'\tkamailio\tdr_rules\\n",
                    "schema\t'kamailio'@'localhost\\n'\tkamailio\t",
                    "schema\t'kamailio'@'localhost'\\n\tkamailio\t"):
            with self.subTest(row=row), self.assertRaises(ValueError):
                asql.revokes_sql('kamailio', [row + '\n'])

    def test_revokes(self):
        def run(*rows):
            return asql.revokes_sql('kamailio', [r + '\n' for r in rows])
        # batch mode doubled the backslash of an escaped-underscore grant
        self.assertEqual(run("schema\t'kamailio'@'%'\tkamailio\\\\_prod\t"),
                         "REVOKE TRIGGER ON `kamailio\\_prod`.* FROM 'kamailio'@'%';\n")
        self.assertEqual(run("schema\t'kamailio'@'localhost'\tkam%\t"),
                         "REVOKE TRIGGER ON `kam%`.* FROM 'kamailio'@'localhost';\n")
        self.assertEqual(run("table\t'kamailio'@'10.0.0.%'\tkamailio\tdr_rules"),
                         "REVOKE TRIGGER ON `kamailio`.`dr_rules` FROM 'kamailio'@'10.0.0.%';\n")
        self.assertEqual(run(), '')
        bad = ("table\t'kamailio'@'%'\tkamailio\t",            # empty table
               "schema\t'kamailio'@'%'\tkamailio\tdr_rules",    # table on a schema grant
               "global\t'kamailio'@'%'\t*\t*", "view\t'kamailio'@'%'\tkamailio\t",
               "schema\t'root'@'%'\tkamailio\t", "schema\t'kamailiox'@'%'\tkamailio\t",
               "schema\t'kamailio'@'%'\tkamailio\\_prod\t",     # lone backslash (not batch-escaped)
               "schema\t'kamailio'@'%'\tkam\\xprod\t",
               "schema\t'kamailio'@'%'\tkam`; DROP DATABASE x; --\t",
               "schema\t'kamailio'@'%'\tkam\\tx\t", "schema\t'kamailio'@'%'\tkam\\0x\t",
               "schema\t'kamailio'@'%'\t\t", "schema\t'kamailio'@'h'; DROP'\tkamailio\t",
               "schema\t'kamailio'@'%'\tkamailio\t\textra", "schema\t'kamailio'@'%'",
               "table\t'kamailio'@'%'\tkamailio\tdr`rules", "table\t'kamailio'@'%'\tkamailio\tdr_rules\\\\")
        for row in bad:
            with self.subTest(row=row), self.assertRaises(ValueError):
                run(row)
        # the user is compared as a string, not a regex
        with self.assertRaises(ValueError):
            asql.revokes_sql('kam.lio', ["schema\t'kamxlio'@'%'\tkamailio\t\n"])
        self.assertTrue(asql.revokes_sql('kam.lio', ["schema\t'kam.lio'@'%'\tkamailio\t\n"]))
        with self.assertRaises(ValueError):
            asql.revokes_sql("x'; DROP", [])

    def test_main_revokes(self):
        import contextlib
        import io
        import sys
        old = sys.stdin
        try:
            sys.stdin = io.StringIO("schema\t'kamailio'@'%'\tkamailio\\\\_prod\t\n")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(asql.main(['revokes', '--user', 'kamailio']), 0)
            self.assertEqual(out.getvalue(), "REVOKE TRIGGER ON `kamailio\\_prod`.* FROM 'kamailio'@'%';\n")
            sys.stdin = io.StringIO("schema\t'x'@'%'\tkamailio\t\n")
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(asql.main(['revokes', '--user', 'kamailio']), 1)
            self.assertEqual(out.getvalue(), '')
        finally:
            sys.stdin = old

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
        self.assertNotIn('GRANTEE_RE', self.APPLY)
        self.assertNotIn('REVOKE TRIGGER', self.APPLY)
        self.assertIn('[[ "$KAM_DB_USER" =~ ^[A-Za-z0-9_.-]{1,80}$', self.APPLY)

    def test_privilege_checks_fail_closed(self):
        a = self.APPLY
        for s in ("is_role = 'N'", '--default-character-set=utf8mb4', 'if ! STILL=$(trigger_grants)',
                  'if ! EXTRA=$(query', 'if ! CUR=$(query', 'if ! HAVE=$(query', 'if ! GRANTS=$(trigger_grants)',
                  "'${KAM_DB_NAME}' LIKE TABLE_SCHEMA", 'information_schema.TABLE_PRIVILEGES',
                  'mysql.roles_mapping', 'gen revokes --user "$KAM_DB_USER"', '(( WANT == 0 ))',
                  '-dbname|--dbname|-dbuser|--dbuser'):
            self.assertIn(s, a)
        self.assertNotIn('-z "$ROOT_DB_USER"', a)
        self.assertNotIn('getConfigAttrib', a)
        self.assertNotIn('dsip_lib.sh', a)
        self.assertIn('KAM_DB_NAME=${KAM_DB_NAME:-kamailio}', a)
        self.assertIn('KAM_DB_USER=${KAM_DB_USER:-kamailio}', a)
        self.assertIn('can still DROP or CREATE a table', a)

    def test_config_files(self):
        cnf = read(os.path.join(AUDIT_DIR, 'mariadb-server-audit.cnf'))
        self.assertRegex(cnf, r'(?m)^loose_server_audit_events\s*=\s*CONNECT,QUERY_DDL,QUERY_DCL$')
        self.assertRegex(cnf, r'(?m)^loose_server_audit_excl_users\s*=\s*kamailio$')
        self.assertRegex(cnf, r'(?m)^loose_server_audit_output_type\s*=\s*syslog$')
        self.assertRegex(cnf, r'(?m)^plugin_load_add\s*=\s*server_audit$')
        # every option of the plugin is loose_: the server starts without server_audit.so
        opts = re.findall(r'(?m)^(\w*server_audit\w*)\s*=', cnf)
        self.assertTrue(opts and all(o.startswith('loose_server_audit') for o in opts), opts)
        self.assertEqual(len(opts), 9)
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
        # the real logout route is a GET
        req = FakeRequest(method='GET', path='/logout', endpoint='logout')
        auditor = gaudit.RequestAuditor(WRITE_PREFIXES, db_insert=self.rows.append, syslog=self.log,
                                        extra_prefixes=('/logout', '/api/v1/backupandrestore/backup'))
        before = auditor.before(req, session)
        session.clear()
        auditor.after(req, session, types.SimpleNamespace(status_code=302), before)
        self.assertEqual(self.rows[0]['username'], 'alice')
        self.assertEqual(self.rows[0]['method'], 'GET')
        # not audited without the extra prefix
        self.auditor.after(req, session, types.SimpleNamespace(status_code=302), before)
        self.assertEqual(len(self.rows), 1)

    def test_extra_get_prefixes(self):
        auditor = gaudit.RequestAuditor(WRITE_PREFIXES, db_insert=self.rows.append, syslog=self.log,
                                        extra_prefixes=('/logout', '/api/v1/backupandrestore/backup'))
        auditor.after(FakeRequest(method='GET', path='/api/v1/backupandrestore/backup'), self.session,
                      types.SimpleNamespace(status_code=200))
        auditor.after(FakeRequest(method='GET', path='/carriergroups'), self.session,
                      types.SimpleNamespace(status_code=200))
        self.assertEqual([r['path'] for r in self.rows], ['/api/v1/backupandrestore/backup'])
        src = read(DSIPROUTER)
        self.assertIn("GUI_AUDIT_GET_PREFIXES = ('/logout', '/api/v1/backupandrestore/backup')", src)
        self.assertIn('extra_prefixes=GUI_AUDIT_GET_PREFIXES', src)
        # the role check's list is untouched: a guest can still log out
        m = re.search(r'GUI_WRITE_PREFIXES = \((.*?)\)', src, re.S)
        self.assertNotIn('logout', m.group(1))

    def test_user_cut_to_column_width(self):
        long = 'x' * 400
        _, _, src = gaudit.authContext({'complaint_username': long})
        user = gaudit.authContext({'complaint_username': long})[0]
        self.assertEqual((len(user), src), (gaudit.MAX_FIELD, 'complaint_portal'))
        self.assertTrue(user.startswith('portal:'))
        self.run_request(FakeRequest(), session={'logged_in': True, 'username': long, 'user_groups': []})
        self.assertEqual(len(self.rows[0]['username']), gaudit.MAX_FIELD)

    def test_slow_failure_still_backs_off(self):
        calls = []

        def insert(params):
            calls.append(1)
            time.sleep(0.15)  # longer than the retry interval
            raise RuntimeError('timeout')

        auditor = gaudit.RequestAuditor(WRITE_PREFIXES, db_insert=insert, syslog=self.log)
        with mock.patch.object(gaudit, 'DB_ERROR_RETRY', 0.1), self.assertLogs('dsiprouter.audit', 'WARNING'):
            auditor.after(FakeRequest(), self.session, types.SimpleNamespace(status_code=200))
            auditor.after(FakeRequest(), self.session, types.SimpleNamespace(status_code=200))
        self.assertEqual(len(calls), 1)  # the back-off counts from the failure, not the start

    def test_syslog_retried_after_backoff_warned_once(self):
        attempts = []

        def fake_logger():
            attempts.append(1)
            if len(attempts) < 3:
                raise OSError('no /dev/log')
            return self.log

        auditor = gaudit.RequestAuditor(WRITE_PREFIXES, db_insert=None)
        with mock.patch.object(gaudit, '_syslogLogger', fake_logger):
            with self.assertLogs('dsiprouter.audit', 'WARNING') as cm:
                auditor._toSyslog({'a': 1})
                auditor._toSyslog({'a': 2})  # inside the back-off: not tried
                self.assertEqual(len(attempts), 1)
                auditor._syslog_off_until = 0
                auditor._toSyslog({'a': 3})  # fails again: no second warning
                self.assertEqual(len(attempts), 2)
                self.assertEqual(len(cm.records), 1)
                auditor._syslog_off_until = 0
                auditor._toSyslog({'a': 4})
            self.assertEqual(self.log.lines, ['{"a":4}'])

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
