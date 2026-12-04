"""Per-trunk outbound limits, log only (WITH_TRUNK_WATCH): the destination classes
are plain regular expressions in the config, so they are lifted out and run here."""
import re
import unittest

from _helpers import KAMCFG, extract_route

CFG = open(KAMCFG).read()
R = extract_route(CFG, 'TRUNK_WATCH')


def klass(dst):
    """the class route[TRUNK_WATCH] gives a dialed number (after its leading + is removed)"""
    dst = re.sub(r'^\+', '', dst)
    out = ''
    blocks = re.findall(r'(?:if|else if) \((.*?)\) \{\n(?:\t\t#[^\n]*\n)*\t\t\$var\(tw_kind\) = "([a-z]+)";', R)
    for cond, kind in blocks:
        pats = re.findall(r'\$var\(tw_dst\) =~ "([^"]+)"', cond)
        if any(re.search(p, dst) for p in pats):
            out = kind
            break
    return out


class Classes(unittest.TestCase):
    def test_three_classes_are_defined(self):
        self.assertEqual(re.findall(r'\$var\(tw_kind\) = "([a-z]+)";', R), ['international', 'premium', 'caribbean'])

    def test_domestic_and_short_numbers_are_not_flagged(self):
        for n in ('+12065550100', '12065550100', '2065550100', '18005550100', '911', '411', '*72', '5550100',
                  '17875550100', '+13405550100', '16715550100', '+19075550100', '18085550100'):
            self.assertEqual(klass(n), '', n)

    def test_international(self):
        for n in ('011442071234567', '+442071234567', '442071234567', '0033123456789', '+8613800138000', '5215512345678'):
            self.assertEqual(klass(n), 'international', n)

    def test_premium(self):
        for n in ('19005550100', '+19765550100', '9005550100'):
            self.assertEqual(klass(n), 'premium', n)
        # any area code with exchange 976 (built here: not a real number)
        for n in ('1206' + '976' + '0100', '206' + '976' + '0100'):
            self.assertEqual(klass(n), 'premium', n)

    def test_caribbean_but_not_us_territories(self):
        for n in ('18765550100', '+18095550100', '8095550100', '12425550100', '14415550100'):
            self.assertEqual(klass(n), 'caribbean', n)


class Wiring(unittest.TestCase):
    def test_log_only_and_once_per_call(self):
        self.assertEqual(CFG.count('#!define WITH_TRUNK_WATCH'), 1)
        self.assertIn('trunk_watch.mode = 1 desc', CFG)
        # nothing in the route can refuse or end a call
        for verb in ('send_reply', 'sl_send_reply', 't_reply', 'exit;', 'drop;'):
            self.assertNotIn(verb, R)
        self.assertIn('if ($avp(tw_seen) == 1) {\n\t\treturn;', R)
        self.assertIn('if ($si == "127.0.0.1" || is_present_hf("X-FAS-A-Callid")) {\n\t\treturn;', R)
        lcr = extract_route(CFG, 'LCR_DO_ROUTING')
        self.assertLess(lcr.index('route(TRUNK_WATCH);'), lcr.index('do_routing($avp(carrier_groupid))'))

    def test_rate_breaches_are_logged_on_the_crossing_call_only(self):
        self.assertEqual(R.count('if ($var(tw_n) == $var(tw_lim) + 1) {'), 2)
        self.assertIn('$shtinc(trkwmin=>$var(tw_trk)|$var(tw_min))', R)
        self.assertIn('$shtinc(trkwday=>$var(tw_trk)|$var(tw_day))', R)
        for t, ttl in (('trkwmin', 180), ('trkwday', 90000)):
            self.assertIn('"%s=>size=8;autoexpire=%d;updateexpire=0;initval=0;"' % (t, ttl), CFG)

    def test_log_lines_are_json_with_escaped_values(self):
        lines = re.findall(r'TRUNKWATCH (\{.*?\})\\n"\);', R)
        self.assertEqual(len(lines), 3)
        for l in lines:
            self.assertIn('$(var(tw_trk){s.escape.common})', l)
            self.assertNotRegex(l, r'\$var\(tw_(trk|dst)\)')


if __name__ == '__main__':
    unittest.main()
