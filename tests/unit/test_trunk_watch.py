"""Per-trunk outbound limits, log only (WITH_TRUNK_WATCH). route[TRUNK_WATCH] counts calls
per trunk; route[TRUNK_WATCH_RATE] judges what the call costs from the carrier's rate in
the LCR rate deck. The rate parsing and the number classes are plain regular
expressions in the config, so they are lifted out and run here. Numbers are built from
parts (placeholders)."""
import re
import unittest

from _helpers import KAMCFG, extract_route

CFG = open(KAMCFG).read()
R = extract_route(CFG, 'TRUNK_WATCH')
RR = extract_route(CFG, 'TRUNK_WATCH_RATE')
LCR = extract_route(CFG, 'LCR_DO_ROUTING')
FAIL = extract_route(CFG, 'MANAGE_FAILURE')


def rate_micro(rate, car='x'):
    """$var(twr_u) for a rate string, following route[TRUNK_WATCH_RATE]'s branches in order"""
    if not car:
        return -1
    pats = re.findall(r'else if \(\$var\(twr_rate\) =~ "([^"]+)"\) \{\n\t\t\$var\(twr_[uf]\) = ([^;]+);', RR)
    assert len(pats) == 4, pats
    # in order: negative, 4+ digit whole part, whole number, decimal
    assert [e for _, e in pats][:2] == ['0', '999999999'], pats
    assert pats[2][1] == '$(var(twr_rate){s.int}) * 1000000', pats
    for i, (pat, _) in enumerate(pats):
        if re.search(pat, rate):
            if i < 2:
                return int(pats[i][1])
            if i == 2:
                return int(rate) * 1000000
            whole, frac = rate.split('.')
            return int(whole) * 1000000 + int((frac + '000000')[:6])
    return -1


SUSPECT = ('international', 'premium', 'caribbean', 'canada_north')


def kind(rate, car='x', stage='route', max_rate=60000, unrated=1, cls='nanp'):
    """route[TRUNK_WATCH_RATE]'s kind, mirrored (the branch order is asserted below)"""
    u = rate_micro(rate, car)
    if max_rate > 0 and u > max_rate:
        return 'high_rate'
    if cls in SUSPECT:
        return 'rate_suspect'
    if u < 0:
        return ('unrated_failover' if stage == 'failover' else 'unrated') if unrated else ''
    return ''


def klass(dst):
    """the "class" info field route[TRUNK_WATCH_RATE] writes for a dialed number (no +)"""
    blocks = re.findall(r'if \((.*?)\) \{\n(?:\t\t#[^\n]*\n)*\t\t\$var\(twr_class\) = "([a-z_]+)";', RR)
    for cond, k in blocks:
        if any(re.search(p, dst) for p in re.findall(r'\$var\(twr_dst\) =~ "([^"]+)"', cond)):
            return k
    return 'nanp'


class RateParsing(unittest.TestCase):
    def test_deck_decimals(self):
        self.assertEqual(rate_micro('0.004020'), 4020)
        self.assertEqual(rate_micro('0.250000'), 250000)
        self.assertEqual(rate_micro('1.250000'), 1250000)
        self.assertEqual(rate_micro('0.000000'), 0)
        self.assertEqual(rate_micro('0.5'), 500000)
        self.assertEqual(rate_micro('2'), 2000000)
        self.assertEqual(rate_micro('1234.000000'), 999999999)

    def test_negative_is_zero_and_nothing_is_unrated(self):
        # toll-free: the carrier pays us (the 2026-12-05 incident's rate)
        self.assertEqual(rate_micro('-0.001200'), 0)
        self.assertEqual(rate_micro(''), -1)
        self.assertEqual(rate_micro('garbage'), -1)
        self.assertEqual(rate_micro('0.004020', car=''), -1)

    def test_kinds(self):
        self.assertEqual(kind('-0.001200'), '')
        self.assertEqual(kind('0.045218'), '')
        self.assertEqual(kind('0.060000'), '')
        self.assertEqual(kind('0.060001'), 'high_rate')
        self.assertEqual(kind('0.251700'), 'high_rate')
        self.assertEqual(kind('0.251700', max_rate=0), '')
        self.assertEqual(kind(''), 'unrated')
        self.assertEqual(kind('', stage='failover'), 'unrated_failover')
        self.assertEqual(kind('', unrated=0), '')

    def test_suspect_classes_are_not_cleared_by_a_low_or_missing_rate(self):
        # a catch-all "1" row prices Jamaica like Seattle: still logged
        for cls in ('caribbean', 'premium', 'international', 'canada_north'):
            self.assertEqual(kind('0.002000', cls=cls), 'rate_suspect', cls)
            self.assertEqual(kind('', cls=cls), 'rate_suspect', cls)
            self.assertEqual(kind('', cls=cls, stage='failover'), 'rate_suspect', cls)
            self.assertEqual(kind('0.060000', cls=cls), 'rate_suspect', cls)
            # above the limit: high_rate, one line
            self.assertEqual(kind('0.251700', cls=cls), 'high_rate', cls)
        self.assertEqual(kind('-0.001200', cls='tollfree'), '')
        self.assertEqual(kind('0.002000', cls='nanp'), '')

    def test_kind_branch_order(self):
        i = [RR.index(x) for x in ('$var(twr_kind) = "high_rate";', '$var(twr_kind) = "rate_suspect";',
                                    '$var(twr_kind) = "unrated";')]
        self.assertEqual(i, sorted(i))
        self.assertIn('else if ($var(twr_suspect) == 1) {', RR)
        self.assertEqual(re.findall(r'\$var\(twr_class\) == "([a-z_]+)"', RR), list(SUSPECT))

    def test_null_rate_is_read_from_the_xavp_not_a_var(self):
        # a NULL column copied into a $var becomes 0 ("free"): unrated must come from the xavp
        self.assertIn('if ($xavp(pci_init=>rate) != $null) {\n\t\t\t\t\t$var(twr_rate) = $xavp(pci_init=>rate);', LCR)
        self.assertIn('if ($xavp(fo_carrier=>rate) != $null) {\n\t\t\t\t\t\t$var(twr_rate) = $xavp(fo_carrier=>rate);',
                      FAIL)
        self.assertIn('$xavp(fo_carrier) = $null;', FAIL)


class Classes(unittest.TestCase):
    def test_classes_are_info_only(self):
        self.assertEqual(re.findall(r'\$var\(twr_class\) = "([a-z_]+)";', RR),
                         ['nanp', 'international', 'tollfree', 'premium', 'caribbean', 'canada_north'])

    def test_toll_free_976_is_toll_free(self):
        for n in ('1866' + '976' + '0100', '866' + '976' + '0100', '1800' + '976' + '0100', '1833' + '976' + '0100'):
            self.assertEqual(klass(n), 'tollfree', n)

    def test_other_classes(self):
        self.assertEqual(klass('1206' + '555' + '0100'), 'nanp')
        self.assertEqual(klass('1206' + '976' + '0100'), 'premium')
        self.assertEqual(klass('206' + '976' + '0100'), 'premium')
        self.assertEqual(klass('1900' + '555' + '0100'), 'premium')
        self.assertEqual(klass('1867' + '555' + '0100'), 'canada_north')
        self.assertEqual(klass('1876' + '555' + '0100'), 'caribbean')
        self.assertEqual(klass('1787' + '555' + '0100'), 'nanp')
        self.assertEqual(klass('011' + '4420' + '79460000'), 'international')
        self.assertEqual(klass('44' + '20' + '79460000'), 'international')

    def test_short_numbers_are_not_judged(self):
        gate = re.search(r'if \(!\(\$var\(twr_dst\) =~ "([^"]+)"\)\) \{\n\t\treturn;', RR).group(1)
        for n in ('911', '933', '411', '*72', '5550100'):
            self.assertIsNone(re.search(gate, n), n)
        for n in ('1206' + '555' + '0100', '011' + '4420' + '79460000'):
            self.assertIsNotNone(re.search(gate, n), n)


class Wiring(unittest.TestCase):
    def test_log_only_and_once_per_call(self):
        self.assertEqual(CFG.count('#!define WITH_TRUNK_WATCH'), 1)
        self.assertIn('trunk_watch.mode = 1 desc', CFG)
        self.assertIn('trunk_watch.max_rate = 60000 desc', CFG)
        self.assertIn('trunk_watch.unrated = 1 desc', CFG)
        # nothing in either route can refuse or end a call
        for route in (R, RR):
            for verb in ('send_reply', 'sl_send_reply', 't_reply', 'exit;', 'drop;'):
                self.assertNotIn(verb, route)
        self.assertIn('if ($avp(tw_seen) == 1) {\n\t\treturn;', R)
        self.assertIn('if ($si == "127.0.0.1" || is_present_hf("X-FAS-A-Callid")) {\n\t\treturn;', R)
        self.assertLess(LCR.index('route(TRUNK_WATCH);'), LCR.index('do_routing($avp(carrier_groupid))'))

    def test_no_destination_patterns_in_the_counting_route(self):
        self.assertNotIn('tw_kind', R)
        self.assertNotIn('976', R)

    def test_rate_judged_after_the_carrier_is_known(self):
        # after the P-Charge-Info lookup (the carrier really chosen), once per carrier
        self.assertLess(LCR.index('"pci_init") == 1'), LCR.index('route(TRUNK_WATCH_RATE);'))
        self.assertLess(LCR.index('route(FAS_B2BUA_HAIRPIN);'), LCR.index('route(TRUNK_WATCH_RATE);'))
        self.assertIn('$var(twr_stage) = "route";\n\t\troute(TRUNK_WATCH_RATE);', LCR)
        self.assertLess(FAIL.index('"fo_carrier") == 1'), FAIL.index('route(TRUNK_WATCH_RATE);'))
        self.assertIn('$var(twr_stage) = "failover";\n\t\t\t\troute(TRUNK_WATCH_RATE);', FAIL)
        self.assertIn('if ($avp(twr_last) != $null && $avp(twr_last) == $var(twr_key)) {\n\t\treturn;', RR)
        self.assertIn('if ($var(twr_stage) == "failover" && $avp(twr_last) == $null) {\n\t\treturn;', RR)
        # the B2BUA's legs report the PBX's address, not the loopback
        self.assertIn('$var(twr_src) = $avp(fas_src_ip);', RR)

    def test_rate_breaches_are_logged_on_the_crossing_call_only(self):
        self.assertEqual(R.count('if ($var(tw_n) == $var(tw_lim) + 1) {'), 2)
        self.assertIn('$shtinc(trkwmin=>$var(tw_trk)|$var(tw_min))', R)
        self.assertIn('$shtinc(trkwday=>$var(tw_trk)|$var(tw_day))', R)
        for t, ttl in (('trkwmin', 180), ('trkwday', 90000)):
            self.assertIn('"%s=>size=8;autoexpire=%d;updateexpire=0;initval=0;"' % (t, ttl), CFG)

    def test_log_lines_are_json_with_escaped_values(self):
        lines = re.findall(r'TRUNKWATCH (\{.*?\})\\n"\);', R) + re.findall(r'TRUNKWATCH (\{.*?\})\\n"\);', RR)
        self.assertEqual(len(lines), 3)
        for l in lines[:2]:
            self.assertIn('$(var(tw_trk){s.escape.common})', l)
            self.assertNotRegex(l, r'\$var\(tw_(trk|dst)\)')
        rl = lines[2]
        for v in ('twr_trk', 'twr_src', 'twr_dst', 'twr_car'):
            self.assertIn('$(var(%s){s.escape.common})' % v, rl)
            self.assertNotIn('$var(%s)' % v, rl)
        for field in ('kind', 'trunk', 'src_ip', 'dst', 'carrier', 'gw', 'rate', 'rate_micro', 'limit', 'stage',
                      'class', 'action'):
            self.assertIn('\\"%s\\":' % field, rl)
        # rate is a JSON number or null: only a value that passed the numeric patterns
        self.assertIn('$var(twr_rj) = "null";\n\tif ($var(twr_u) >= 0) {\n\t\t$var(twr_rj) = $var(twr_rate);', RR)


if __name__ == '__main__':
    unittest.main()
