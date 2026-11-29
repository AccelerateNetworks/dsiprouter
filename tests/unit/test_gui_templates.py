"""The GUI runs on Bootstrap 5.3, Tabler icons, bootstrap5-toggle and
DataTables 2. Bootstrap 3 markup no longer works (no glyphicons, no
data-toggle="modal", no panels), and a few patterns fail silently."""
import glob
import os
import re
import unittest

from _helpers import GUI

TEMPLATES = sorted(glob.glob(os.path.join(GUI, 'templates', '*.html')))
VENDOR = re.compile(r'(\.min\.js|bootstrap|datatables|jquery|chart|highlight)', re.I)
SCRIPTS = sorted(f for f in glob.glob(os.path.join(GUI, 'static', 'js', '*.js'))
                 if not VENDOR.search(os.path.basename(f)))


def read(path):
    with open(path) as fh:
        return fh.read()


def code_only(text):
    """Drop HTML and JS comments, so explanations of old markup don't count."""
    text = re.sub(r'<!--.*?-->|\{#.*?#\}', '', text, flags=re.S)
    text = re.sub(r'/\*.*?\*/', '', text, flags=re.S)
    return re.sub(r'(?m)(^|\s)//.*$', r'\1', text)


BS3 = {
    'Bootstrap 3 data attribute': re.compile(
        r'data-toggle="(modal|tab|pill|tooltip|popover|collapse|dropdown|buttons?)"'
        r'|data-(target|dismiss|parent|placement)="'),
    'glyphicon': re.compile(r'glyphicon'),
    'Font Awesome (never loaded)': re.compile(r'\bfa fa-'),
    'Bootstrap 3 class': re.compile(
        r'class=["\'][^"\']*\b(panel-(heading|body|footer|default|title)|btn-default|btn-xs|col-xs-\d+'
        r'|pull-(left|right)|input-group-addon|input-group-btn|help-block|img-responsive'
        r'|table-condensed|label label-[a-z]+'
        r'|badge-(info|danger|success|warning|primary|secondary|default))\b'),
}


class NoBootstrap3(unittest.TestCase):

    def test_templates(self):
        self.assertGreater(len(TEMPLATES), 40)
        for path in TEMPLATES:
            text = code_only(read(path))
            for what, pat in BS3.items():
                with self.subTest(file=os.path.basename(path), what=what):
                    self.assertIsNone(pat.search(text))

    def test_page_scripts(self):
        for path in SCRIPTS:
            text = code_only(read(path))
            for what, pat in BS3.items():
                with self.subTest(file=os.path.basename(path), what=what):
                    self.assertIsNone(pat.search(text))


class Bootstrap5Pitfalls(unittest.TestCase):

    def test_bootstrap_toggle_is_not_a_jquery_plugin(self):
        # bootstrap5-toggle (ECMAScript build) only adds
        # HTMLInputElement.prototype.bootstrapToggle: $(x).bootstrapToggle() throws
        # allowed: this.bootstrapToggle(...) in a DOM callback, and indexed
        # element access such as $(x)[0].bootstrapToggle(...)
        call = re.compile(r'(\S{0,40})\.bootstrapToggle\(')
        for path in SCRIPTS + TEMPLATES:
            text = code_only(read(path))
            for m in call.finditer(text):
                before = m.group(1)
                with self.subTest(file=os.path.basename(path), call=m.group(0)):
                    self.assertTrue(re.search(r'(\bthis|\])$', before), before)

    def test_static_assets_are_cache_busted(self):
        util = read(os.path.join(GUI, 'templates', 'util.jinja2.html'))
        self.assertEqual(util.count("?v={{ staticAssetVersion("), 2)
        self.assertIn('jinja_env.globals.update(staticAssetVersion=',
                      read(os.path.join(GUI, 'dsiprouter.py')))
        for path in TEMPLATES:
            for m in re.finditer(r'(src|href)="(/static/(js|css)/[^"]+|\{\{ url_for\(\'static\', filename=\'(js|css)/[^"]+)"', read(path)):
                with self.subTest(file=os.path.basename(path), url=m.group(2)):
                    self.assertIn('?v=', m.group(2))

    def test_reload_dropdown_not_swallowed(self):
        # the Bootstrap 3 split button is gone; a click handler on #reload that
        # stops propagation keeps Bootstrap 5's dropdown from opening
        for path in SCRIPTS:
            with self.subTest(file=os.path.basename(path)):
                self.assertNotIn("$('#reload-split').trigger", code_only(read(path)))

    def test_hidden_toggles_match_markup(self):
        # an element that starts with d-none must be shown with removeClass('d-none')
        d_none_ids = set()
        for path in TEMPLATES:
            for m in re.finditer(r'<[^>]*\bid="([\w-]+)"[^>]*>', read(path)):
                if re.search(r'class="[^"]*\bd-none\b', m.group(0)):
                    d_none_ids.add(m.group(1))
        self.assertIn('plugin_creds', d_none_ids)
        toggle = re.compile(r'(?:\$|find)\([\'"]#([\w-]+)[\'"]\)\s*\.(?:add|remove|toggle)Class\([\'"]hidden[\'"]')
        for path in SCRIPTS:
            for m in toggle.finditer(code_only(read(path))):
                with self.subTest(file=os.path.basename(path), id=m.group(1)):
                    self.assertNotIn(m.group(1), d_none_ids)

    def test_btn_close_icon_not_cleared(self):
        # the `background` shorthand also clears .btn-close's background-image
        css = read(os.path.join(GUI, 'static', 'css', 'main.css'))
        for m in re.finditer(r'([^{}]*\.btn-close[^{}]*)\{([^}]*)\}', css):
            with self.subTest(selector=m.group(1).strip()):
                self.assertNotRegex(m.group(2), r'(?m)^\s*background\s*:')


if __name__ == '__main__':
    unittest.main()
