"""scripts/check-sensitive.sh section 4: our .md notes and the lines of
patches kept out of tree never reach a commit."""
import os
import subprocess
import tempfile
import unittest

from _helpers import REPO

SCRIPT = os.path.join(REPO, 'scripts', 'check-sensitive.sh')


class OutOfTree(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = os.path.join(self.tmp.name, 'r')
        self.patches = os.path.join(self.tmp.name, 'p')
        os.makedirs(self.patches)
        self.git('init', '-q', self.repo, cwd=self.tmp.name)
        self.git('config', 'user.email', 't@t')
        self.git('config', 'user.name', 't')
        # first file has no newline at its end: its last line must not merge with the next file
        self.write(os.path.join(self.patches, 'a.patch'),
                   '--- a/x.py\n+++ b/x.py\n@@ -1 +1,2 @@\n+    override_line_one = True\n'
                   '+\tsplit\tby tabs here')
        self.write(os.path.join(self.patches, 'b.patch'),
                   '--- a/y.py\n+++ b/y.py\n@@ -1 +1 @@\n+override_line_two = 1\n')

    def git(self, *args, cwd=None):
        subprocess.run(['git', *args], cwd=cwd or self.repo, check=True, capture_output=True)

    def write(self, path, text):
        with open(path, 'w') as fh:
            fh.write(text)

    def check(self, *files, env=None):
        for name, text in files:
            self.write(os.path.join(self.repo, name), text)
            self.git('add', name)
        e = {**os.environ, 'CHECK_SENSITIVE_PATCH_DIR': self.patches, 'CHECK_SENSITIVE_DENYLIST': '/nonexistent'}
        e.update(env or {})
        return subprocess.run(['bash', SCRIPT], cwd=self.repo, capture_output=True, text=True, env=e)

    def test_patch_lines_blocked_and_named_by_file_only(self):
        p = self.check(('m.py', 'override_line_one = True\n'), ('t.py', '\tsplit\tby tabs here\n'),
                       ('c.py', 'override_line_two = 1\n'))
        self.assertEqual(p.returncode, 1)
        for name in ('m.py', 't.py', 'c.py'):
            self.assertIn(name, p.stderr)
        self.assertNotIn('override_line', p.stderr)

    def test_clean_commit_passes_without_home(self):
        e = {k: v for k, v in os.environ.items() if k != 'HOME'}
        e.update(CHECK_SENSITIVE_PATCH_DIR=self.patches, CHECK_SENSITIVE_DENYLIST='/nonexistent')
        self.write(os.path.join(self.repo, 'f.py'), 'fine = 1\n')
        self.git('add', 'f.py')
        p = subprocess.run(['bash', SCRIPT], cwd=self.repo, capture_output=True, text=True, env=e)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_md_any_case_and_renames_blocked(self):
        self.assertEqual(self.check(('notes.MD', 'x\n')).returncode, 1)
        self.git('reset', '-q')
        os.remove(os.path.join(self.repo, 'notes.MD'))
        self.check(('f.txt', 'x\n'))
        self.git('commit', '-qm', 'a')
        self.git('mv', 'f.txt', 'f.md')
        p = subprocess.run(['bash', SCRIPT], cwd=self.repo, capture_output=True, text=True,
                           env={**os.environ, 'CHECK_SENSITIVE_PATCH_DIR': self.patches})
        self.assertEqual(p.returncode, 1)
        self.assertIn('f.md', p.stderr)

    @unittest.skipIf(os.geteuid() == 0, 'root reads any file')
    def test_unreadable_patch_fails_closed(self):
        os.chmod(os.path.join(self.patches, 'b.patch'), 0)
        self.addCleanup(os.chmod, os.path.join(self.patches, 'b.patch'), 0o644)
        p = self.check(('f.py', 'fine = 1\n'))
        self.assertEqual(p.returncode, 1)
        self.assertIn('can not read the out-of-tree patch', p.stderr)


    PIN = '0123456789abcdef' * 2 + '01234567'   # 40 hex, made up; built so this file has no literal

    def test_commit_pin_allowed(self):
        p = self.check(('i.sh', f"    local LIB_COMMIT='{self.PIN}'\n"),
                       ('t.py', f'        self.assertIn("LIB_COMMIT=\'{self.PIN}\'", src)\n'))
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_other_long_hex_still_blocked(self):
        cases = [
            f"API_KEY='{self.PIN}'\n",                                   # not a *_COMMIT name
            f"LIB_COMMIT={self.PIN}\n",                                  # unquoted: not the pin form
            f"LIB_COMMIT='{self.PIN.upper()}'\n",                         # git ids are lower case
            f"LIB_COMMIT='{self.PIN}' token='{'ab' * 16}'\n",           # pin plus another secret
            f"LIB_COMMIT='{self.PIN}ff'\n",                              # 42 hex is not a commit id
        ]
        for i, text in enumerate(cases):
            with self.subTest(text=text):
                p = self.check((f'k{i}.sh', text))
                self.assertEqual(p.returncode, 1, text)
                self.assertIn('long hex literal', p.stderr)
                self.git('reset', '-q')
                os.remove(os.path.join(self.repo, f'k{i}.sh'))


if __name__ == '__main__':
    unittest.main()
