"""Ensure commercial dSIPRouter license checks (DSIP_CORE, etc.) are never
entangled with custom modules, routes, templates, or scripts built atop the
upstream Apache 2.0 repository."""
import ast
import glob
import os
import re
import unittest

from _helpers import GUI, REPO

FORK_MODULES = (
    'ai_screening',
    'carrier_email',
    'complaint_portal',
    'enhanced_cdr',
    'lcr',
    'ocnfraud',
    'redress',
)

FORK_GUI_FILES = (
    'didrep_service.py',
    'ai_screening_cli.py',
    'ai_screening_slots_poller.py',
)

FORK_DSIPROUTER_PREFIXES = ('/ocnfraud', '/ai-screening')

FORK_TEMPLATES = (
    'ai_screening_outcomes.html',
    'carrier_stats.html',
    'complaint_portal.html',
    'complaint_portal_login.html',
    'decline_log.html',
    'enhanced_cdrs.html',
    'fas_report.html',
    'lcr.html',
    'redress.html',
)

FORK_JS = (
    'enhanced_cdrs.js',
    'fas_email.js',
    'lcr.js',
)

FORBIDDEN_LICENSE_RE = re.compile(
    r'\b(DSIP_CORE|DSIP_STIRSHAKEN|DSIP_TRANSNEXUS|DSIP_MSTEAMS'
    r'|getLicenseStatus|getLicenseStatusFromStateDict|licenseValid'
    r'|licensemanager|WoocommerceError)\b|license_required\.html'
)

FORBIDDEN_SCRIPT_RE = re.compile(
    r'\b(DSIP_CORE|DSIP_STIRSHAKEN|DSIP_TRANSNEXUS|DSIP_MSTEAMS'
    r'|getLicenseStatus|licensemanager|WoocommerceError)\b|/api/v1/'
)


def _iter_py_files(directory):
    for root, _dirs, files in os.walk(directory):
        for fname in sorted(files):
            if fname.endswith('.py'):
                yield os.path.join(root, fname)


class NoLicenseGates(unittest.TestCase):

    def test_fork_modules_have_no_license_gates(self):
        paths = []
        for mod in FORK_MODULES:
            paths.extend(_iter_py_files(os.path.join(GUI, 'modules', mod)))
        for fname in FORK_GUI_FILES:
            p = os.path.join(GUI, fname)
            if os.path.exists(p):
                paths.append(p)
        self.assertTrue(paths, 'expected fork module files to inspect')
        for path in paths:
            with open(path) as f:
                src = f.read()
            m = FORBIDDEN_LICENSE_RE.search(src)
            self.assertIsNone(
                m,
                f'{os.path.relpath(path, REPO)} contains forbidden license reference: {m and m.group(0)}',
            )

    def test_fork_dsiprouter_routes_have_no_license_gates(self):
        dsip_path = os.path.join(GUI, 'dsiprouter.py')
        with open(dsip_path) as f:
            src = f.read()
        tree = ast.parse(src)
        checked = 0
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            routes = []
            for d in node.decorator_list:
                if isinstance(d, ast.Call) and getattr(d.func, 'attr', '') == 'route' and d.args:
                    routes.append(ast.literal_eval(d.args[0]))
            if any(r.startswith(FORK_DSIPROUTER_PREFIXES) for r in routes):
                checked += 1
                body_src = ast.unparse(node)
                m = FORBIDDEN_LICENSE_RE.search(body_src)
                self.assertIsNone(
                    m,
                    f'dsiprouter.py:{node.name} ({routes}) contains forbidden license reference: {m and m.group(0)}',
                )
        self.assertGreater(checked, 0, 'expected fork routes in gui/dsiprouter.py')

    def test_fork_templates_and_js_have_no_license_gates(self):
        paths = [os.path.join(GUI, 'templates', t) for t in FORK_TEMPLATES]
        paths.extend(sorted(glob.glob(os.path.join(GUI, 'templates', 'ocnfraud*.html'))))
        paths.extend(os.path.join(GUI, 'static', 'js', j) for j in FORK_JS)
        for path in paths:
            self.assertTrue(os.path.exists(path), f'missing expected file {path}')
            with open(path) as f:
                src = f.read()
            m = FORBIDDEN_LICENSE_RE.search(src)
            self.assertIsNone(
                m,
                f'{os.path.relpath(path, REPO)} contains forbidden license reference: {m and m.group(0)}',
            )

    def test_fork_scripts_have_no_license_gates(self):
        scripts_dir = os.path.join(REPO, 'scripts')
        for root, _dirs, files in os.walk(scripts_dir):
            for fname in sorted(files):
                if not fname.endswith(('.py', '.sh')):
                    continue
                path = os.path.join(root, fname)
                with open(path) as f:
                    src = f.read()
                m = FORBIDDEN_SCRIPT_RE.search(src)
                self.assertIsNone(
                    m,
                    f'{os.path.relpath(path, REPO)} contains forbidden license/API reference: {m and m.group(0)}',
                )


if __name__ == '__main__':
    unittest.main()
