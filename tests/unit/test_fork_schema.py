"""resources/schema: the fork schema applied to every host on upgrade.

It runs against live call databases, so it must only add (no DROP, no
REPLACE of a host's own objects, no data changes), stay online (instant
column adds, online index builds) and not be replicated. The SQL comes from
the hosts' dumps, so it must not carry their real data either."""
import os
import re
import subprocess
import unittest

from _helpers import REPO

SCHEMA = os.path.join(REPO, 'resources', 'schema')
SQL = open(os.path.join(SCHEMA, 'fork_schema.sql')).read()
APPLY = open(os.path.join(SCHEMA, 'apply.sh')).read()
_MAIN, _, _ROUTINES = SQL.partition('DELIMITER ;;')
_ROUTINES = _ROUTINES.partition('DELIMITER ;')[0]
STATEMENTS = [s.strip() for s in re.split(r';\s*$', _MAIN, flags=re.M)] + \
             [s.strip() for s in _ROUTINES.split(';;')]


def code(stmt):
    return re.sub(r'(?m)^--.*$', '', stmt).strip()


STATEMENTS = [code(s) for s in STATEMENTS if code(s)]


class OnlyAdds(unittest.TestCase):

    def test_no_destructive_statements(self):
        for pat in (r'\bDROP\b', r'\bTRUNCATE\b', r'\bDELETE\b', r'\bUPDATE\b', r'\bINSERT\b',
                    r'\bRENAME\b', r'\bMODIFY\b', r'\bCHANGE\b', r'OR REPLACE'):
            with self.subTest(pat=pat):
                self.assertIsNone(re.search(pat, SQL.replace('DEFAULT current_timestamp() ON UPDATE', '')))

    def test_every_statement_is_idempotent_and_online(self):
        kinds = {}
        for s in STATEMENTS:
            first = ' '.join(s.split()[:2])
            kinds[first] = kinds.get(first, 0) + 1
            with self.subTest(stmt=s[:80]):
                if s.startswith('CREATE TABLE'):
                    self.assertTrue(s.startswith('CREATE TABLE IF NOT EXISTS'))
                elif s.startswith('CREATE FUNCTION'):
                    self.assertTrue(s.startswith('CREATE FUNCTION IF NOT EXISTS'))
                elif s.startswith('CREATE SQL SECURITY INVOKER VIEW'):
                    self.assertIn('VIEW IF NOT EXISTS', s)
                elif 'ADD COLUMN' in s:
                    self.assertIn('ADD COLUMN IF NOT EXISTS', s)
                    self.assertTrue(s.endswith('ALGORITHM=INSTANT'))
                elif 'INDEX' in s:
                    self.assertRegex(s, r'ADD (UNIQUE )?INDEX IF NOT EXISTS')
                    self.assertTrue(s.endswith('ALGORITHM=INPLACE, LOCK=NONE'))
                else:
                    self.fail('unexpected statement')
        self.assertGreater(kinds.get('CREATE TABLE', 0), 50)


class NoHostData(unittest.TestCase):

    def test_no_real_addresses_numbers_or_hosts(self):
        text = SQL
        self.assertEqual(re.findall(r'[\w.%+-]+@(?!carrier\.example)[\w-]+\.[\w.]+', text), [])
        self.assertEqual([ip for ip in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text) if ip != '192.0.2.0'], [])
        self.assertEqual([n for n in re.findall(r'\+?1\d{10}\b', text) if not re.search(r'20655501\d\d$', n)], [])
        hosts = re.findall(r'\b[a-z0-9-]+\.[a-z0-9-]+\.(?:com|net|org|io)\b', text)
        self.assertEqual([h for h in hosts if 'example' not in h], [])


class ApplyScript(unittest.TestCase):

    def test_syntax(self):
        subprocess.run(['bash', '-n', os.path.join(SCHEMA, 'apply.sh')], check=True)

    def test_not_replicated_and_bounded_locks(self):
        self.assertIn('SET SESSION sql_log_bin = 0;', APPLY)
        self.assertIn('SET SESSION lock_wait_timeout = ${LOCK_WAIT};', APPLY)

    def test_password_not_on_the_command_line(self):
        self.assertNotIn('--password=', APPLY)
        self.assertIn('--defaults-extra-file=<(', APPLY)

    def test_node_column_is_per_host_and_instant(self):
        self.assertIn('NODE_TABLES=(acc cdrs missed_calls)', APPLY)
        self.assertRegex(APPLY, r"ADD COLUMN IF NOT EXISTS \\`dsip_node\\` VARCHAR\(64\) NOT NULL DEFAULT \$\(sql_str \"\$NODE\"\)")
        self.assertIn("^[a-z0-9][a-z0-9.-]{0,63}$", APPLY)

    def test_dry_run_prints_the_node_column(self):
        p = subprocess.run(['bash', os.path.join(SCHEMA, 'apply.sh'), '-node', 'node-a', '-dryrun'],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("DEFAULT 'node-a'", p.stdout)
        self.assertIn('SET SESSION sql_log_bin = 0;', p.stdout.split('\n')[0])

    def test_bad_node_name_refused(self):
        p = subprocess.run(['bash', os.path.join(SCHEMA, 'apply.sh'), '-node', "x'; DROP TABLE acc; --", '-dryrun'],
                           capture_output=True, text=True, timeout=60)
        self.assertNotEqual(p.returncode, 0)

    def test_upgrade_runs_it_after_migrate(self):
        sh = open(os.path.join(REPO, 'dsiprouter.sh')).read()
        i = sh.index('scripts/migrate.sh" || return $?')
        self.assertIn('resources/schema/apply.sh" || {', sh[i:i + 600])


if __name__ == '__main__':
    unittest.main()
