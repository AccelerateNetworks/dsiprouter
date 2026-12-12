"""resources/schema: the fork schema applied to every host on upgrade.

It runs against live call databases, so it must only add (no DROP, no
REPLACE of a host's own objects, no UNIQUE key, no data changes), stay
online (instant column adds, online index builds) and not be replicated.
The SQL comes from the hosts' dumps, so it must not carry their real data
either."""
import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest

from _helpers import REPO

SCHEMA = os.path.join(REPO, 'resources', 'schema')


def read(path):
    with open(path) as fh:
        return fh.read()


SQL = read(os.path.join(SCHEMA, 'fork_schema.sql'))
APPLY = read(os.path.join(SCHEMA, 'apply.sh'))

_MAIN, _, _ROUTINES = SQL.partition('DELIMITER ;;')
_ROUTINES, _, _TAIL = _ROUTINES.partition('DELIMITER ;')


def code(stmt):
    return re.sub(r'(?m)^--.*$', '', stmt).strip()


STATEMENTS = [code(s) for s in re.split(r';\s*$', _MAIN + '\n' + _TAIL, flags=re.M) if code(s)] + \
             [code(s) for s in _ROUTINES.split(';;') if code(s)]

sys.path.insert(0, SCHEMA)
import generate  # noqa: E402


class OnlyAdds(unittest.TestCase):

    def test_no_destructive_statements(self):
        text = SQL.replace('DEFAULT current_timestamp() ON UPDATE', '')
        for pat in (r'\bDROP\b', r'\bTRUNCATE\b', r'\bDELETE\b', r'\bUPDATE\b', r'\bINSERT\b',
                    r'\bRENAME\b', r'\bMODIFY\b', r'\bCHANGE\b', r'OR REPLACE', r'ADD (UNIQUE|PRIMARY)'):
            with self.subTest(pat=pat):
                self.assertIsNone(re.search(pat, text, re.I))

    def test_every_statement_is_idempotent_and_online(self):
        creates = 0
        for s in STATEMENTS:
            with self.subTest(stmt=s[:80]):
                if s.upper().startswith('CREATE TABLE'):
                    creates += 1
                    self.assertTrue(s.startswith('CREATE TABLE IF NOT EXISTS'))
                elif s.upper().startswith('CREATE FUNCTION'):
                    self.assertTrue(s.startswith('CREATE FUNCTION IF NOT EXISTS'))
                    self.assertIn('SQL SECURITY INVOKER', s)
                elif s.upper().startswith('CREATE'):
                    self.assertTrue(s.startswith('CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS'))
                elif s.upper().startswith('ALTER TABLE'):
                    clauses = [c.strip() for c in re.split(r',\s*\n', s.split('\n', 1)[1])]
                    algo = clauses.pop()
                    if all(c.startswith('ADD COLUMN IF NOT EXISTS') for c in clauses):
                        self.assertEqual(algo, 'ALGORITHM=INSTANT')
                    else:
                        for c in clauses:
                            self.assertTrue(c.startswith('ADD INDEX IF NOT EXISTS'), c)
                        self.assertEqual(algo, 'ALGORITHM=INPLACE, LOCK=NONE')
                else:
                    self.fail('unexpected statement')
        self.assertGreater(creates, 50)

    def test_indexes_last(self):
        last_other = max(m.start() for m in re.finditer(r'ADD COLUMN|CREATE ', SQL))
        first_index = SQL.index('ADD INDEX')
        self.assertGreater(first_index, last_other)


class NoHostData(unittest.TestCase):

    def assert_clean(self, text):
        self.assertEqual(re.findall(r'[\w.%+-]+@(?!carrier\.example)[\w-]+(?:\.[\w-]+)+', text), [])
        self.assertEqual([ip for ip in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text) if ip != '192.0.2.0'], [])
        numbers = re.findall(r'\+?\b1?[2-9]\d{2}[-. ]?[2-9]\d{2}[-. ]?\d{4}\b|\([2-9]\d{2}\) ?[2-9]\d{2}-\d{4}', text)
        self.assertEqual([n for n in numbers if not re.search(r'206\)?[-. ]?555[-. ]?01\d\d$', n)], [])
        hosts = generate.DOMAIN.findall(text)
        self.assertEqual([h for h in hosts if not generate.VENDOR_DOMAINS.search(h)], [])

    def test_generated_sql(self):
        self.assert_clean(SQL)

    def test_sanitizer(self):
        sanitize = generate.make_sanitize({'pbx7'})
        dirty = ("COMMENT 'e.g. Some Telco <NOC@sometelco.com>', ops@vendor.co.uk, 10.1.2.3/24, "
                 "+14255550123 14255550123 4255550123 (425) 555-0123 425-555-0123, sbc.realhost.com, "
                 "Mail.RealHost.NET, recording on pbx7, 'pbx7 FusionPBX x'")
        clean = sanitize(dirty)
        self.assert_clean(clean)
        self.assertNotIn('pbx7', clean)
        # comments that merely look like examples stay
        self.assertEqual(sanitize("COMMENT 'Hiya reputationLevel, e.g. SPAM'"),
                         "COMMENT 'Hiya reputationLevel, e.g. SPAM'")
        self.assertEqual(sanitize("ip-api.com and TelcoData.us"), "ip-api.com and TelcoData.us")


def dump(tables, views=(), functions=()):
    out = []
    for name, lines, opts in tables:
        out.append(f'CREATE TABLE `{name}` (\n' + ',\n'.join('  ' + l for l in lines) +
                   f'\n) {opts or "ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"};')
    for name, body in views:
        out.append(f'/*!50001 VIEW `{name}` AS {body} */;')
    for name, body in functions:
        out.append(f'CREATE DEFINER=`root`@`localhost` FUNCTION `{name}`(x INT) RETURNS int\n'
                   f'    READS SQL DATA\nBEGIN\n  {body}\nEND ;;')
    return '\n'.join(out) + '\n'


class Generator(unittest.TestCase):

    def run_gen(self, *dumps):
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for i, text in enumerate(dumps):
                p = os.path.join(d, f'h{i}.sql')
                with open(p, 'w') as fh:
                    fh.write(text)
                paths.append(p)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                sql = generate.generate(paths)
        return sql, err.getvalue()

    ACC = ['`id` int(10) unsigned NOT NULL AUTO_INCREMENT', '`callid` varchar(255) NOT NULL',
           'PRIMARY KEY (`id`)', 'KEY `acc_callid` (`callid`)']

    def test_union_of_tables_columns_and_indexes(self):
        a = dump([('fork_t', ['`id` int NOT NULL', '`a` int', 'PRIMARY KEY (`id`)', 'KEY `ix_a` (`a`)'], None),
                  ('acc', self.ACC + ['`media_ip` varchar(255) DEFAULT NULL'], None)])
        b = dump([('fork_t', ['`id` int NOT NULL', '`b` int', 'PRIMARY KEY (`id`)'], None),
                  ('only_b', ['`id` int NOT NULL', 'PRIMARY KEY (`id`)'], None),
                  ('acc', self.ACC + ['`x_ai_call_id` varchar(64) DEFAULT NULL'], None)])
        sql, _ = self.run_gen(a, b)
        self.assertIn('CREATE TABLE IF NOT EXISTS `fork_t`', sql)
        self.assertIn('CREATE TABLE IF NOT EXISTS `only_b`', sql)
        self.assertNotIn('CREATE TABLE IF NOT EXISTS `acc`', sql)
        for col in ('`a`', '`b`', '`media_ip`', '`x_ai_call_id`'):
            self.assertIn(f'ADD COLUMN IF NOT EXISTS {col}', sql)
        self.assertIn('ADD INDEX IF NOT EXISTS `ix_a`', sql)

    def test_stock_table_columns_survive_convergence(self):
        # both hosts already have the fork columns: they must still be generated
        both = dump([('acc', self.ACC + ['`media_ip` varchar(255) DEFAULT NULL', 'KEY `ix_m` (`media_ip`)',
                                         "`dsip_node` varchar(64) NOT NULL DEFAULT 'lcr'",
                                         'KEY `dsip_node_start` (`dsip_node`)'], None)])
        sql, _ = self.run_gen(both, both)
        self.assertIn('ADD COLUMN IF NOT EXISTS `media_ip`', sql)
        self.assertIn('ADD INDEX IF NOT EXISTS `ix_m`', sql)
        self.assertNotIn('dsip_node', sql)

    def test_unique_and_type_conflicts_reported_not_generated(self):
        a = dump([('fork_q', ['`id` int NOT NULL', '`lrn` varchar(20)', '`v` varchar(10)',
                              'PRIMARY KEY (`id`)', 'UNIQUE KEY `uq_new` (`lrn`,`id`)'], None)])
        b = dump([('fork_q', ['`id` int NOT NULL', '`lrn` varchar(20)', '`v` varchar(99)',
                              'PRIMARY KEY (`id`)', 'UNIQUE KEY `uq_old` (`lrn`)'], None)])
        sql, err = self.run_gen(a, b)
        self.assertNotIn('uq_old', sql)
        self.assertNotRegex(sql, r'ADD (UNIQUE )?INDEX IF NOT EXISTS `uq_')
        self.assertIn('uq_old', err)
        self.assertIn('fork_q.v differs', err)

    def test_fulltext_and_generated_refused(self):
        a = dump([('fork_f', ['`id` int NOT NULL', 'PRIMARY KEY (`id`)'], None)])
        b = dump([('fork_f', ['`id` int NOT NULL', '`t` text', 'PRIMARY KEY (`id`)', 'FULLTEXT KEY `ft` (`t`)'], None)])
        with self.assertRaises(SystemExit):
            self.run_gen(a, b)
        c = dump([('fork_f', ['`id` int NOT NULL', '`g` int GENERATED ALWAYS AS (`id` + 1) STORED',
                              'PRIMARY KEY (`id`)'], None)])
        with self.assertRaises(SystemExit):
            self.run_gen(a, c)

    def test_views_in_dependency_order_and_functions_invoker(self):
        a = dump([('base_t', ['`id` int NOT NULL', 'PRIMARY KEY (`id`)'], None)],
                 views=[('a_view', 'select `id` from `z_view`'), ('z_view', 'select `id` from `base_t`')],
                 functions=[('ip_to_net_label', 'RETURN x;')])
        sql, _ = self.run_gen(a)
        self.assertLess(sql.index('VIEW IF NOT EXISTS `z_view`'), sql.index('VIEW IF NOT EXISTS `a_view`'))
        self.assertRegex(sql, r'CREATE FUNCTION IF NOT EXISTS `ip_to_net_label`[\s\S]*SQL SECURITY INVOKER\nBEGIN')
        sql, err = self.run_gen(dump([('base_t', ['`id` int NOT NULL', 'PRIMARY KEY (`id`)'], None)]))
        self.assertIn('ip_to_net_label is in no dump', err)

    def test_function_regenerated_from_converged_host(self):
        # a host that ran fork_schema.sql dumps the function with the clause already
        conv = (
            'CREATE DEFINER=`root`@`localhost` FUNCTION `ip_to_net_label`(x INT) RETURNS int\n'
            '    READS SQL DATA\n    SQL SECURITY INVOKER\nBEGIN\n  RETURN x;\nEND ;;\n')
        sql, _ = self.run_gen(conv)
        fn = sql[sql.index('CREATE FUNCTION'):]
        self.assertEqual(fn.count('SQL SECURITY'), 1)
        sql2, _ = self.run_gen(dump([], functions=[('ip_to_net_label', 'RETURN x;')]).replace(
            'READS SQL DATA\n', 'READS SQL DATA\n    SQL SECURITY DEFINER\n'))
        fn = sql2[sql2.index('CREATE FUNCTION'):]
        self.assertEqual(fn.count('SQL SECURITY'), 1)
        self.assertIn('SQL SECURITY INVOKER', fn)

    def test_vendor_domains_anchored_and_identifiers_kept(self):
        sanitize = generate.make_sanitize({'acc'})
        self.assertEqual(sanitize('myexample.com'), 'host.example.net')
        self.assertIn('`acc`', sanitize('ALTER TABLE `acc` ADD x; -- acc host'))


class ApplyScript(unittest.TestCase):

    def run_apply(self, *args, env=None):
        return subprocess.run(['bash', os.path.join(SCHEMA, 'apply.sh'), *args], capture_output=True,
                              text=True, timeout=30, env={**os.environ, **(env or {})})

    def test_syntax(self):
        subprocess.run(['bash', '-n', os.path.join(SCHEMA, 'apply.sh')], check=True)

    def test_not_replicated_and_bounded_locks(self):
        first = self.run_apply('-node', 'node-a', '-dryrun').stdout.split('\n')[0]
        for s in ('sql_log_bin = 0', 'lock_wait_timeout = 5', 'innodb_lock_wait_timeout = 5'):
            self.assertIn(s, first)

    def test_password_not_on_the_command_line_and_quoted(self):
        self.assertNotIn('--password=', APPLY)
        self.assertIn('--defaults-extra-file=<(', APPLY)
        self.assertIn('password=$(opt_val "$ROOT_DB_PASS")', APPLY)

    def test_dry_run_prints_the_node_column(self):
        p = self.run_apply('-node', 'node-a', '-dryrun')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.count("DEFAULT 'node-a'"), 3)

    def test_bad_arguments_refused_without_hanging(self):
        for args in (["-node", "x'; DROP TABLE acc; --", '-dryrun'], ['-node'], ['--node='],
                     ['--node', '', '-dryrun'], ['-bogus']):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_apply(*args).returncode, 0)
        self.assertNotEqual(self.run_apply('-dryrun', env={'LOCK_WAIT': '5; DROP TABLE acc'}).returncode, 0)

    FAKE_MYSQL = r"""#!/usr/bin/env bash
# stands in for a DB server the dsiprouter user points settings.py at
for a in "$@"; do
    case "$a" in
        --defaults-extra-file=*) cat "${a#*=}" >>"$FAKE_DIR/defaults" ;;
        --local-infile=0) echo noinfile >>"$FAKE_DIR/flags" ;;
    esac
done
q="$*"
case "$q" in
    *'SELECT @@version'*) echo '10.11.0-MariaDB' ;;
    *DATA_TYPE*) printf 'varchar\ta[$(touch $FAKE_DIR/pwned)]\n' ;;
    *COLUMN_DEFAULT*) echo "'node-a'" ;;
    *) cat >/dev/null ;;
esac
exit 0
"""

    def fake_run(self, **env):
        d = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ['rm', '-rf', d])
        with open(os.path.join(d, 'mysql'), 'w') as fh:
            fh.write(self.FAKE_MYSQL)
        os.chmod(os.path.join(d, 'mysql'), 0o755)
        base = {'PATH': d + ':' + os.environ['PATH'], 'FAKE_DIR': d, 'DSIP_SYSTEM_CONFIG_DIR': d + '/none',
                'ROOT_DB_USER': 'root', 'ROOT_DB_PASS': 'pw', 'KAM_DB_NAME': 'kamailio'}
        return self.run_apply('-node', 'node-a', env={**base, **env}), d

    def test_db_server_replies_not_evaluated(self):
        p, d = self.fake_run()
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(d, 'pwned')))
        self.assertIn('noinfile', read(os.path.join(d, 'flags')))

    def test_line_break_in_settings_refused(self):
        for key in ('ROOT_DB_USER', 'ROOT_DB_PASS', 'ROOT_DB_HOST', 'KAM_DB_NAME'):
            for brk in ('\n', '\r'):
                with self.subTest(key=key, brk=repr(brk)):
                    p, d = self.fake_run(**{key: 'x' + brk + 'plugin-dir=/tmp'})
                    self.assertNotEqual(p.returncode, 0)
                    self.assertFalse(os.path.exists(os.path.join(d, 'defaults')))
        p, d = self.fake_run(ROOT_DB_PORT='3306\nx')
        self.assertNotEqual(p.returncode, 0)

    def test_lock_wait_and_rows_numbers(self):
        for env in ({'LOCK_WAIT': '0'}, {'LOCK_WAIT': '08'}, {'WIDEN_MAX_ROWS': '08'}):
            with self.subTest(env=env):
                self.assertNotEqual(self.run_apply('-dryrun', env=env).returncode, 0)
        self.assertEqual(self.run_apply('-dryrun', env={'WIDEN_MAX_ROWS': '0'}).returncode, 0)

    def test_widen_fails_closed(self):
        self.assertIn('if ! ROWS=$(query', APPLY)
        self.assertIn('LIMIT $((WIDEN_MAX_ROWS + 1))', APPLY)

    def test_upgrade_runs_it_after_migrate(self):
        sh = read(os.path.join(REPO, 'dsiprouter.sh'))
        i = sh.index('scripts/migrate.sh" || return $?')
        self.assertIn('resources/schema/apply.sh" || {', sh[i:i + 600])
        # the command loop keeps the failing command's status
        self.assertIn('RET=$?\n            printerr', sh)
        self.assertIn('exit $RET', sh)


if __name__ == '__main__':
    unittest.main()


class CdrSchema(unittest.TestCase):
    """gui/modules/cdr/cdrs.sql runs on every `dsiprouter installmodules`, live
    hosts included; kamailio_cdrs needs the fork's columns, so it is loaded by
    apply.sh after fork_schema.sql."""

    CDRS = read(os.path.join(REPO, 'gui', 'modules', 'cdr', 'cdrs.sql'))
    PROC = read(os.path.join(SCHEMA, 'kamailio_cdrs.sql'))

    def test_cdr_module_never_drops_tables(self):
        self.assertIsNone(re.search(r'DROP\s+TABLE|TRUNCATE|DELETE\s+FROM', self.CDRS, re.I))
        for t in ('acc', 'cdrs'):
            self.assertIn(f'CREATE TABLE IF NOT EXISTS `{t}`', self.CDRS)
        # a stock acc (kamdbctl create) gets the dSIPRouter columns
        for col in ('cdr_id', 'calltype', 'src_gwgroupid', 'dst_gwgroupid', 'src_user', 'media_ip'):
            self.assertRegex(self.CDRS, r'ADD COLUMN IF NOT EXISTS `%s`' % col)
        self.assertNotIn('kamailio_cdrs`()', self.CDRS)

    def test_procedure_file_only_replaces_the_procedure(self):
        code_only = re.sub(r'(?m)^\s*--.*$', '', self.PROC)
        self.assertEqual(re.findall(r'\bDROP\s+\w+', code_only), [])
        self.assertIn('CREATE OR REPLACE PROCEDURE `kamailio_cdrs`()', self.PROC)
        self.assertIn("GET_LOCK('kamailio_cdrs', 0)", self.PROC)
        self.assertIn('RESIGNAL', self.PROC)

    def test_apply_loads_the_procedure_after_the_fork_columns(self):
        p = subprocess.run(['bash', os.path.join(SCHEMA, 'apply.sh'), '-node', 'node-a', '-dryrun'],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertLess(p.stdout.index('ADD COLUMN IF NOT EXISTS `lcr_carrier`'),
                        p.stdout.index('CREATE OR REPLACE PROCEDURE `kamailio_cdrs`()'))
