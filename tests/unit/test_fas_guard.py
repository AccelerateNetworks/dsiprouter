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

    def test_cidr_override_labels_match_longest_prefix(self):
        labels = feed.labels_from_rows("203.0.113.0/24\t111\t1\n203.0.113.128/25\t222\t0\n"
                                       "203.0.113.200\t333\t1\nnot/a/cidr\t444\t1\n")
        self.assertEqual(labels.get('203.0.113.200'), [('333', True)])    # exact wins
        self.assertEqual(labels.get('203.0.113.201'), [('222', False)])   # /25 beats /24
        self.assertEqual(labels.get('203.0.113.5'), [('111', True)])
        self.assertIsNone(labels.get('198.51.100.1'))
        self.assertIsNone(labels.get('bogus'))
        tok = feed.parse(self.line('203.0.113.9'), labels)
        self.assertEqual(tok, ('0423b62995', [('111', True)]))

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


class ToneListener(unittest.TestCase):
    RATE = 8000

    def run_det(self, x):
        d = feed.ToneDetector()
        for i in range(0, len(x), 160):
            if d.feed(x[i:i + 160]):
                break
        return d.result

    def tone(self, f1, f2, secs, cadence=None):
        import math
        out = []
        for n in range(int(self.RATE * secs)):
            on = cadence is None or (n // self.RATE) % cadence[1] < cadence[0]
            out.append(int(4000 * (math.sin(2 * math.pi * f1 * n / self.RATE) + math.sin(2 * math.pi * f2 * n / self.RATE))) if on else 0)
        return out

    def test_ringback_through_g711(self):
        import bisect
        ring = self.tone(440, 480, 6, (2, 6))
        for table in (feed.ULAW, feed.ALAW):
            pairs = sorted((v, i) for i, v in enumerate(table))
            vals = [p[0] for p in pairs]
            enc = []
            for v in ring:
                j = min(max(bisect.bisect_left(vals, v), 0), 255)
                if j and abs(vals[j - 1] - v) < abs(vals[j] - v):
                    j -= 1
                enc.append(table[pairs[j][1]])
            self.assertEqual(self.run_det(enc), 'ringback')

    def test_not_ringback(self):
        import math, random
        random.seed(3)
        voice = [int(3000 * math.sin(2 * math.pi * (200 + 150 * math.sin(n / 900)) * n / self.RATE)
                     * (0.5 + 0.5 * math.sin(n / 1300)) + random.gauss(0, 600)) for n in range(self.RATE * 6)]
        self.assertEqual(self.run_det(voice), 'voice')
        self.assertIsNone(self.run_det([int(random.gauss(0, 20)) for _ in range(self.RATE * 6)]))
        self.assertIsNone(self.run_det(self.tone(350, 440, 4)))     # dial tone
        self.assertIsNone(self.run_det(self.tone(480, 620, 4)))     # busy

    def test_rtp_parsing_and_subscription_sdp(self):
        pkt = bytes([0x80, 0]) + (1).to_bytes(2, 'big') + (0).to_bytes(4, 'big') + (7).to_bytes(4, 'big') + b'\xff' * 160
        self.assertEqual(feed.rtp_payload(pkt), (0, b'\xff' * 160))
        self.assertIsNone(feed.rtp_payload(b'\x00' * 20))
        sdp = feed.listen_sdp('192.0.2.1', 30000)
        self.assertIn('m=audio 30000 RTP/AVP 0 8', sdp)
        self.assertIn('a=recvonly', sdp)

    def test_ng_cookies_unique_per_client(self):
        a, b = feed.Ng('127.0.0.1:9'), feed.Ng('127.0.0.1:9')
        self.assertNotEqual(a.id, b.id)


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
        self.assertIn('route(FAS_GUARD_RULES);', e)
        rl = extract_route(LCR, 'FAS_GUARD_RULES')
        for k in ('fasgv=>$var(rl_gw):$var(rl_net)', 'fasgv=>$var(rl_gw):ANY', 'fasgv=>0:$var(rl_net)', 'fasgv=>0:ANY'):
            self.assertIn(k, rl)
        self.assertLess(rl.index('fasgv=>$var(rl_gw):$var(rl_net)'), rl.index('fasgv=>0:ANY'))
        self.assertLess(e.index('if ($var(fe_fetched) =~ $var(fe_re)) {'), e.index('t_cancel_callid('))
        self.assertLess(e.index('if ($var(fe_age) < $var(fe_thr)) {'), e.index('t_cancel_callid('))
        # an answered call is judged on the rule's answered wait
        i = e.index('$var(fe_thr) = $(var(fe_rule){s.select,2,:}{s.int});')
        self.assertIn('$var(fe_thr) = $(var(fe_rule){s.select,6,:}{s.int});', e[i:i + 200])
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

    def test_answered_hangup(self):
        e = extract_route(LCR, 'FAS_GUARD_EVAL')
        i = e.index('$var(fl_action) = "answered";')
        self.assertIn('if ($var(fe_aa) == "hangup") {\n\t\t\troute(FAS_GUARD_HANGUP);', e[i:i + 120])
        # labelled before answer: keep watching when the rule hangs up answered calls
        j = e.index('$var(fl_action) = "limit";')
        self.assertIn('$sht(fasdone=>$var(fe_tok)::lim) = 1;', e[j:j + 400])
        h = extract_route(LCR, 'FAS_GUARD_HANGUP')
        self.assertLess(h.index('dlg_get("$var(fe_ci)", "$var(fh_ft)", "$var(fh_tt)")'), h.index('dlg_bye("all")'))
        # the BYE acc row the CDR builder pairs with the INVITE
        self.assertLess(h.index('dlg_bye("all")'), h.index("VALUES ('BYE','$(var(fh_ft){s.escape.common})','$(var(fh_tt){s.escape.common})'"))
        rep = LCR[LCR.index('onreply_route[MANAGE_REPLY] {'):]
        self.assertIn('$sht(fascall=>$ci::tt) = $tt;', rep)

    def test_tone_gate_at_answer_and_on_late_lookups(self):
        rep = LCR[LCR.index('onreply_route[MANAGE_REPLY] {'):]
        i = rep.index('$sht(fascall=>$ci::tt) = $tt;')
        self.assertIn('route(FAS_GUARD_TONE_GATE);', rep[i:i + 200])
        # a trigger lookup that arrives after the 200 still opens the gate
        self.assertIn('route(FAS_GUARD_TONE_GATE);', extract_route(LCR, 'FAS_GUARD_EVAL'))
        g = extract_route(LCR, 'FAS_GUARD_TONE_GATE')
        self.assertIn('$(var(tg_rule){s.select,7,:}) == "1"', g)       # tone_check
        self.assertIn('$sht(fasdone=>$var(tg_ci)::tone) = 1;', g)       # once per call
        self.assertIn('$sht(fastone=>$var(tg_ci)) = $var(tg_tag) + "|"', g)

    def test_every_tone_gate_call_sets_its_media_input(self):
        # $var(tg_media) is an input of FAS_GUARD_TONE_GATE; a $var never set in the
        # calling process reads as integer 0 (not ""), which the gate took as a media
        # match with reason "0" on the first late lookup after a restart.
        import re
        calls = [m.start() for m in re.finditer(r'route\(FAS_GUARD_TONE_GATE\);', LCR)]
        self.assertTrue(calls)
        for c in calls:
            self.assertIn('$var(tg_media) =', LCR[max(0, c - 300):c], LCR[max(0, c - 300):c + 30])

    def test_listen_only_media_rules_and_ringback_label(self):
        for r, ci in (('FAS_GUARD_MEDIA', '$ci'), ('FAS_GUARD_RTP_EVAL', '$var(fr_ci)')):
            b = extract_route(LCR, r)
            i = b.index('if ($(var(fm_cfg){s.select,3,:}) == "1") {')
            j = b.index('# listen only' if r == 'FAS_GUARD_MEDIA' else 'if ($(var(fm_cfg){s.select,1,:}) == "0") {', i)
            self.assertLess(j, b.index('$sht(fasdone=>$var(fl_tok)::m) = 1;'))
            self.assertLess(j, b.index('route(FAS_GUARD_LOG);'))
        t = extract_route(LCR, 'FAS_GUARD_TIMER')
        self.assertIn('sht_iterator_start("fgtr", "fastres");', t)
        r = extract_route(LCR, 'FAS_GUARD_TONE_RESULT')
        self.assertIn('if (($var(tr_kind) != "ringback" && $var(tr_kind) != "voice")', r)
        self.assertIn('"fake ringback after answer ("', r)

    def test_voice_after_answer_without_the_required_lookup_is_suspected_fake_voicemail(self):
        r = extract_route(LCR, 'FAS_GUARD_TONE_RESULT')
        i = r.index('if ($var(tr_kind) == "voice") {')
        blk = r[i:r.index('$var(fl_ci) = $var(tr_ci);')]
        self.assertIn('$(var(tr_gate){s.select,3,|}) == "verifier"', blk)        # a verifier rule's gate
        self.assertIn('if ($var(tr_req) == "0") {\n\t\t\treturn;', blk)           # it requires a fetcher
        self.assertIn('if ($var(tr_fetched) =~ $var(tr_re)) {\n\t\t\treturn;', blk)  # who has not looked it up
        self.assertIn('"suspected fake voicemail after answer ("', r)
        self.assertIn('if ($var(tr_kind) == "ringback" && $(var(tr_gate){s.select,4,|}) == "1") {', r)

    def test_listener_answer_mirrors_the_subscription_offer(self):
        off = "m=audio 1 RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\n"
        sdp = feed.listen_sdp('192.0.2.1', 30000, off)
        self.assertIn('m=audio 30000 RTP/AVP 0 101', sdp)
        self.assertIn('a=rtpmap:101 telephone-event/8000', sdp)
        self.assertIsNone(feed.listen_sdp('192.0.2.1', 30000, "m=audio 1 RTP/AVP 96\r\na=rtpmap:96 opus/48000/2\r\n"))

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



class TimerLoop(unittest.TestCase):
    def test_a_malformed_trigger_key_cannot_spin_the_timer(self):
        # seen on the lab host: a key that was not 10 characters was never consumed by
        # the 11-character strip, so the loop ran to Kamailio's 10000-iteration limit
        # on every 250 ms tick
        r = extract_route(open(KAMCFG).read(), 'FAS_GUARD_TIMER')
        self.assertIn('$sht(fasdone=>$shtitkey(fgit)) == $null && $(shtitkey(fgit){s.len}) == 10', r)
        self.assertIn('while ($(var(fg_todo){s.len}) >= 11) {', r)
        self.assertNotIn('while (!strempty($var(fg_todo)))', r)


if __name__ == '__main__':
    unittest.main()
