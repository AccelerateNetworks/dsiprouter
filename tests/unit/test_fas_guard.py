"""FAS guard: an attempt that a rule's trigger fetcher looked up and its required
fetcher did not, or whose early media comes from a rule's media-IP label, is
cancelled before answer and sent again to the same gateway. Rules and labels are
site data: nothing in the code names a vendor."""
import importlib.util
import os
import unittest

from _helpers import KAMCFG, STIRCFG, REPO, preprocess_roles, extract_route

with open(KAMCFG) as f:
    CFG = f.read()
with open(STIRCFG) as f:
    STIR = f.read()
LCR = preprocess_roles(CFG, 'LCR')

spec = importlib.util.spec_from_file_location('fas_guard_feed', os.path.join(REPO, 'scripts', 'fas_guard_feed.py'))
feed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feed)


class Feed(unittest.TestCase):
    # ip \t code \t trig, as dsip_asn_overrides JOIN dsip_lcr_fas_guard_labels returns them
    LABELS = feed.labels_from_rows("198.51.100.7\t111\t1\n192.0.2.9\t222\t0\n192.0.2.9\t333\t1\nbad\tline\n")

    def line(self, ip, path='/0423b62995', status='200'):
        return (f'{ip} - - [02/Dec/2026:23:47:40 -0800] "GET {path} HTTP/1.1" {status} 2262 "-" '
                f'"Go-http-client/1.1" msec=1796284060.124 rt=0.000')

    def test_labels_from_the_rules_view(self):
        self.assertEqual(self.LABELS, {'198.51.100.7': [('111', True)], '192.0.2.9': [('222', False), ('333', True)]})
        self.assertIn('JOIN dsip_lcr_fas_guard_labels', feed.LABELS_SQL)

    def test_labelled_fetch_of_a_token(self):
        self.assertEqual(feed.parse(self.line('198.51.100.7'), self.LABELS), ('0423b62995', [('111', True)]))

    def test_ignored(self):
        self.assertIsNone(feed.parse(self.line('203.0.113.1'), self.LABELS))         # no rule names it
        self.assertIsNone(feed.parse(self.line('198.51.100.7', '/'), self.LABELS))   # not a token
        self.assertIsNone(feed.parse(self.line('198.51.100.7', status='404'), self.LABELS))

    def test_no_vendor_in_the_code(self):
        with open(os.path.join(REPO, 'scripts', 'fas_guard_feed.py')) as f:
            src = f.read()
        self.assertNotRegex(src, r'(?i)t-mobile|verizon|at&t')


class RtpengineMedia(unittest.TestCase):
    MEDIA = {'203.0.113.77': 'Lab A', '198.51.100.': 'Lab B', '192.0.': 'Lab C'}

    def test_bencode_round_trip(self):
        v = {'command': 'query', 'call-id': 'abc@x', 'n': 3, 'l': ['a', 1]}
        self.assertEqual(feed.bdecode(feed.bencode(v))[0], v)

    def test_media_label_exact_24_16(self):
        self.assertEqual(feed.media_label('203.0.113.77', self.MEDIA), 'Lab A')
        self.assertEqual(feed.media_label('198.51.100.9', self.MEDIA), 'Lab B')
        self.assertEqual(feed.media_label('192.0.2.1', self.MEDIA), 'Lab C')
        self.assertIsNone(feed.media_label('203.0.113.78', self.MEDIA))
        self.assertIsNone(feed.media_label('', self.MEDIA))

    def test_labelled_endpoints_use_the_received_address(self):
        resp = {'result': 'ok', 'tags': {
            'pbx-tag': {'medias': [{'streams': [{'endpoint': {'address': '10.0.0.5'},
                                                 'advertised endpoint': {'address': '10.0.0.5'}}]}]},
            'carrier-tag': {'medias': [{'streams': [{'endpoint': {'address': '198.51.100.40'},
                                                     'advertised endpoint': {'address': '192.0.2.200'}}]}]}}}
        self.assertEqual(feed.labelled_endpoints(resp, {'198.51.100.': 'Lab B'}), [('carrier-tag', '198.51.100.40', 'Lab B')])


class Config(unittest.TestCase):
    def test_tracked_after_signing_with_a_token_per_retry(self):
        r = extract_route(STIR, 'STIRSHAKEN_OUTBOUND')
        self.assertLess(r.index('$var(token_seed) = $var(token_seed) + "-r"'), r.index('$var(token) = $(var(token_seed){s.md5}'))
        self.assertLess(r.index('[STIRSHAKEN_SIGN]'), r.index('route(FAS_GUARD_TRACK);'))

    def test_branch_remembers_its_destination(self):
        self.assertIn('route(FAS_GUARD_BRANCH);', extract_route(LCR, 'MANAGE_BRANCH'))
        b = extract_route(LCR, 'FAS_GUARD_BRANCH')
        self.assertIn('$sht(fascall=>$ci::ru) = $ru;', b)

    def test_timer_decides_after_wait_without_the_terminating_verifier(self):
        self.assertIn('modparam("rtimer", "timer", "name=fasguard;interval=250000u;mode=1;")', LCR)
        e = extract_route(LCR, 'FAS_GUARD_EVAL')
        # rules for the branch's gateway or every carrier, its network or ANY
        for k in ('fasgv=>$var(fe_gw):$var(fe_net)', 'fasgv=>$var(fe_gw):ANY', 'fasgv=>0:$var(fe_net)', 'fasgv=>0:ANY'):
            self.assertIn(k, e)
        self.assertLess(e.index('if ($var(fe_fetched) =~ $var(fe_re)) {'), e.index('t_cancel_callid('))
        self.assertLess(e.index('if ($var(fe_age) < $(var(fe_rule){s.select,2,:}{s.int})) {'), e.index('t_cancel_callid('))
        self.assertNotIn('continue;', e)
        # answered or out of retries: labelled only
        self.assertLess(e.index('$var(fl_action) = "answered";'), e.index('$var(fl_action) = "retried";'))
        self.assertLess(e.index('$var(fl_action) = "retried";'), e.index('t_cancel_callid('))

    def test_media_rule_drops_the_18x_and_cancels_only_this_branch(self):
        m = extract_route(LCR, 'FAS_GUARD_MEDIA')
        self.assertIn('$var(fm_cancel) = 1;', m)
        # t_cancel_branches() is only allowed in the reply route itself
        rep = LCR[LCR.index('onreply_route[MANAGE_REPLY] {'):]
        i = rep.index('route(FAS_GUARD_MEDIA);')
        self.assertIn('t_cancel_branches("this");', rep[i:i + 400])
        self.assertIn('drop;', rep[i:i + 400])
        self.assertNotIn('t_cancel_branches', m)
        self.assertIn('if (t_check_status("2[0-9][0-9]")) {\n\t\t$var(fl_action) = "answered";', m)

    def test_rtp_seen_by_rtpengine_uses_the_media_rule(self):
        t = extract_route(LCR, 'FAS_GUARD_TIMER')
        self.assertIn('sht_iterator_start("fgrt", "fasrtp");', t)
        self.assertIn('route(FAS_GUARD_RTP_EVAL);', t)
        r = extract_route(LCR, 'FAS_GUARD_RTP_EVAL')
        # one media decision per attempt, shared with the SDP path
        self.assertIn('$sht(fasdone=>$var(fl_tok)::m) = 1;', r)
        self.assertIn('$sht(fasdone=>$var(fl_tok)::m) = 1;', extract_route(LCR, 'FAS_GUARD_MEDIA'))
        self.assertLess(r.index('$var(fl_action) = "answered";'), r.index('t_cancel_callid('))
        self.assertIn('$sht(faspend=>$ci) = 1;', extract_route(LCR, 'FAS_GUARD_TRACK'))

    def test_attempts_timed_from_their_own_signing(self):
        # $TV(s)/$TV(u) are the message's arrival: a retry signed in failure_route got
        # the original INVITE's time and was judged as soon as the trigger fetched
        n = extract_route(LCR, 'FAS_GUARD_NOW_MS')
        self.assertIn('$var(fg_sec) = $TV(sn);', n)
        self.assertLess(n.index('$TV(sn)'), n.index('$TV(un)'))
        self.assertNotRegex(n, r'\$TV\((s|u)\)')

    def test_ended_attempts_are_not_judged_and_retried_only_when_cancelled(self):
        rep = LCR[LCR.index('onreply_route[MANAGE_REPLY] {'):]
        self.assertIn('$sht(fasdone=>$var(fg_fin)::fin) = 1;', rep)
        for r in ('FAS_GUARD_EVAL', 'FAS_GUARD_RTP_EVAL'):
            b = extract_route(LCR, r)
            self.assertIn('::fin) != $null', b)
            i = b.index('if (!t_cancel_callid(')
            self.assertLess(i, b.index('route(FAS_GUARD_LOG);'))
            self.assertIn('::fire) = $null;', b[i:i + 160])

    def test_failure_retries_the_same_gateway_before_failover(self):
        fr = extract_route(LCR, 'MANAGE_FAILURE')
        i = fr.index('route(FAS_GUARD_RETRY);')
        self.assertLess(fr.index('if (t_is_canceled()) {'), i)   # the caller's CANCEL still wins
        self.assertLess(i, fr.index('use_next_gw()'))
        r = extract_route(LCR, 'FAS_GUARD_RETRY')
        self.assertIn('$ru = $sht(fascall=>$ci::ru);', r)
        self.assertIn('route(FAS_GUARD_ACC_ROW);', r)
        self.assertIn("'487','FAS Guard: ", extract_route(LCR, 'FAS_GUARD_ACC_ROW'))
        self.assertNotIn('use_next_gw', r)
        self.assertTrue(r.rstrip().endswith('route(RELAY);\n\texit;') or 'route(RELAY);\n\texit;' in r)

    def test_next_carrier_falls_through_to_failover(self):
        fr = extract_route(LCR, 'MANAGE_FAILURE')
        i = fr.index('if ($var(fg_act) == "next_carrier") {')
        self.assertLess(i, fr.index('use_next_gw()'))
        self.assertIn('route(FAS_GUARD_ADVANCE);\n\t\t\t\t$var(fg_adv) = 1;', fr)
        a = extract_route(LCR, 'FAS_GUARD_ADVANCE')
        self.assertIn('route(FAS_GUARD_ACC_ROW);', a)
        self.assertNotIn('exit', a)
        # no carrier left after an abandoned attempt: 503, not the 487
        j = fr.index('else if ($var(fg_adv) == 1) {')
        self.assertIn('t_reply("503", "Service Unavailable");', fr[j:j + 200])
        # the action travels with the decision on every path
        for r, src in (('FAS_GUARD_EVAL', '$(var(fe_rule){s.select,4,:})'), ('FAS_GUARD_RTP_EVAL', '$(var(fm_cfg){s.select,2,:})'),
                       ('FAS_GUARD_MEDIA', '$(var(fm_cfg){s.select,2,:})')):
            self.assertIn('::act) = ' + src, extract_route(LCR, r))

    def test_schema(self):
        with open(os.path.join(REPO, 'resources', 'schema', 'fork_schema.sql')) as f:
            schema = f.read()
        for obj in ('TABLE IF NOT EXISTS `dsip_lcr_fas_guard`', 'TABLE IF NOT EXISTS `dsip_lcr_fas_guard_log`'):
            self.assertIn(obj, schema)
        for t, v in (('fasgv', 'dsip_lcr_fas_guard_v'), ('fasgr', 'dsip_lcr_fas_guard_r'), ('fasgl', 'dsip_lcr_fas_guard_labels'),
                     ('fasgm', 'dsip_lcr_fas_guard_m'), ('fasgmip', 'dsip_lcr_fas_guard_mip')):
            self.assertIn(f'"{t}=>', LCR)
            self.assertIn(f'dbtable={v};', LCR)
            self.assertIn(f'VIEW IF NOT EXISTS `{v}`', schema)
        # rules are site data: the schema seeds none
        self.assertNotIn('INSERT', open(os.path.join(REPO, 'kamailio', 'defaults', 'dsip_lcr_fas_guard.sql')).read())


if __name__ == '__main__':
    unittest.main()
