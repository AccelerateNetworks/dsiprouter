"""ocnfraud and ai_screening both have db.py and htable_reload.py. Their
submodules must import siblings package-relative: bare imports (from db
import connection) resolved to whichever package was imported first, so in
the GUI ai_screening got ocnfraud's db and htable_reload (no set_htable_key)."""
import ast
import os
import subprocess
import sys
import unittest

from _helpers import GUI

PKGS = ('ocnfraud', 'ai_screening')


def package_files(pkg):
    d = os.path.join(GUI, 'modules', pkg)
    return d, sorted(f for f in os.listdir(d) if f.endswith('.py'))


class SiblingImports(unittest.TestCase):

    def test_no_bare_sibling_imports(self):
        for pkg in PKGS:
            d, files = package_files(pkg)
            sibs = {f[:-3] for f in files if f != '__init__.py'}
            for f in files:
                with open(os.path.join(d, f)) as fh:
                    tree = ast.parse(fh.read(), f)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        names = {a.name.split('.')[0] for a in node.names}
                    elif isinstance(node, ast.ImportFrom) and node.level == 0:
                        names = {(node.module or '').split('.')[0]}
                    else:
                        continue
                    with self.subTest(pkg=pkg, file=f, line=node.lineno):
                        self.assertFalse(names & sibs, f'bare import of {names & sibs}')

    def test_package_dir_not_put_on_sys_path(self):
        for pkg in PKGS:
            d, files = package_files(pkg)
            for f in files:
                with open(os.path.join(d, f)) as fh:
                    src = fh.read()
                with self.subTest(pkg=pkg, file=f):
                    self.assertNotRegex(
                        src, r'sys\.path\.(insert|append)\([^)]*(dirname\(__file__\)|_pkg_dir)')


class ImportOrder(unittest.TestCase):
    """Import ocnfraud first, as dsiprouter.py does, then ai_screening."""

    CODE = '''
import importlib, os, sys
sys.path.insert(0, os.getcwd())
for pkg in ("ocnfraud", "ai_screening"):
    for f in sorted(os.listdir("modules/" + pkg)):
        if f.endswith(".py") and f != "__init__.py":
            importlib.import_module("modules.%s.%s" % (pkg, f[:-3]))
import modules.ai_screening.slots_poller as sp, modules.ai_screening.config as c
import modules.ocnfraud.registry as r
print(sp.set_htable_key.__module__, c.connection.__module__,
      r.connection.__module__, r.reload_htable.__module__,
      "db" in sys.modules, "htable_reload" in sys.modules,
      any(p.rstrip("/").endswith(("modules/ocnfraud", "modules/ai_screening")) for p in sys.path))
'''

    def test_each_package_gets_its_own_db_and_htable_reload(self):
        p = subprocess.run([sys.executable, '-B', '-c', self.CODE], cwd=GUI,
                           capture_output=True, text=True, timeout=120)
        if p.returncode and 'ModuleNotFoundError' in p.stderr and "'modules" not in p.stderr:
            self.skipTest('GUI dependencies not installed: ' + p.stderr.strip().splitlines()[-1])
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        self.assertEqual(p.stdout.split(), [
            'modules.ai_screening.htable_reload', 'modules.ai_screening.db',
            'modules.ocnfraud.db', 'modules.ocnfraud.htable_reload', 'False', 'False', 'False'])


if __name__ == '__main__':
    unittest.main()
