"""Topology hiding toward carriers (WITH_TOPOLOGY_HIDING, topoh) and its audit
line. Structural checks on the template and the rsyslog/logrotate files: the
feature is off by default, hides only carrier destinations, keeps state out of
the database and writes one compact JSON line per carrier-facing dialog."""
import os
import re
import unittest

from _helpers import REPO, preprocess_roles, extract_route

CFG = os.path.join(REPO, 'kamailio', 'configs', 'kamailio.cfg')
RSYSLOG = os.path.join(REPO, 'resources', 'syslog', 'sip-topology-audit.conf')
LOGROTATE = os.path.join(REPO, 'resources', 'logrotate', 'sip-topology-audit')
DEFINE = 'WITH_TOPOLOGY_HIDING'


def read(path):
    with open(path) as fh:
        return fh.read()


def without_feature(text):
    """Template with every #!ifdef WITH_TOPOLOGY_HIDING block removed."""
    out, depth, skip_from = [], 0, None
    for line in text.split('\n'):
        d = re.match(r'#!(ifdef|ifndef)\b\s*(\S*)', line)
        if d:
            depth += 1
            if skip_from is None and d.group(1) == 'ifdef' and d.group(2) == DEFINE:
                skip_from = depth
            if skip_from is None:
                out.append(line)
            continue
        if re.match(r'#!endif\b', line):
            if skip_from is not None and depth == skip_from:
                skip_from = None
            elif skip_from is None:
                out.append(line)
            depth -= 1
            continue
        if skip_from is None:
            out.append(line)
    return '\n'.join(out)


def code_only(text):
    return '\n'.join(l for l in text.split('\n') if not l.lstrip().startswith('#'))


class TopologyHiding(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cfg = read(CFG)
        cls.plain = code_only(without_feature(cls.cfg))
        cls.lcr = preprocess_roles(cls.cfg, 'LCR')
        cls.sbc = preprocess_roles(cls.cfg, 'SBC')

    def test_off_by_default(self):
        self.assertRegex(self.cfg, r'(?m)^##!define WITH_TOPOLOGY_HIDING$')
        self.assertNotRegex(self.cfg, r'(?m)^#!define WITH_TOPOLOGY_HIDING\b')

    def test_everything_sits_behind_the_define(self):
        # nothing topoh-related is left once the guarded blocks are removed
        for word in ('topoh', 'TOPOH', 'TOPOLOGY', 'th_att', 'th_sv', 'th_rct', 'LOG_LOCAL4'):
            self.assertNotIn(word, self.plain, word)
        # and the guarded blocks are balanced
        self.assertEqual(len(re.findall(r'(?m)^#!(?:ifdef|ifndef)\b', self.cfg)),
                         len(re.findall(r'(?m)^#!endif\b', self.cfg)))

    def test_requires_ipauth(self):
        self.assertRegex(self.cfg, r'#!ifndef WITH_IPAUTH\n#!error "WITH_TOPOLOGY_HIDING needs WITH_IPAUTH')

    def test_topoh_not_topos(self):
        self.assertIn('loadmodule "topoh.so"', self.cfg)
        self.assertNotIn('loadmodule "topos', self.cfg)
        self.assertNotIn('topos_redis', self.cfg)
        self.assertNotIn('topos_d', code_only(self.cfg))

    def test_module_params(self):
        self.assertIn('modparam("topoh", "mask_key", "TOPOH_MASK_KEY")', self.cfg)
        # only the real-message event route runs: msg-outgoing precedes cookie removal
        self.assertIn('modparam("topoh", "event_mode", 2)', self.cfg)
        self.assertNotIn('event_route[topoh:msg-outgoing]', self.cfg)
        self.assertIn('modparam("topoh", "mask_callid", 0)', self.cfg)
        # reachable Contact host, and a marker name phones do not send
        self.assertIn('modparam("topoh", "mask_ip", "")', self.cfg)
        self.assertIn('modparam("topoh", "uparam_name", "tph")', self.cfg)

    def test_mask_key_is_only_a_placeholder(self):
        keys = re.findall(r'(?m)^#!substdef "!TOPOH_MASK_KEY!(.*)!g"', self.cfg)
        self.assertEqual(keys, ['CHANGE_ME_TOPOH_MASK_KEY'])
        # a site value overrides it from kamailio_local.cfg
        self.assertRegex(self.cfg, r'#!ifndef TOPOH_MASK_KEY\n#!substdef')

    def test_event_route_masks_only_carrier_destinations(self):
        body = extract_route(self.cfg, 'topoh:msg-sending')
        # our own hosts, then anything that is not a carrier, then PBX/Teams: unmasked
        drops = [m.start() for m in re.finditer(r'\bdrop;', body)]
        self.assertEqual(len(drops), 3)
        self.assertIn('is_myself("$sndto(ip)")', body)
        self.assertRegex(body, r'!allow_address\(FLT_CARRIER, "\$sndto\(ip\)", "\$sndto\(port\)"\)')
        self.assertIn('allow_address(FLT_PBX, "$sndto(ip)", "$sndto(port)")', body)
        self.assertIn('allow_address(FLT_MSTEAMS, "$sndto(ip)", "$sndto(port)")', body)
        # no path ends in an explicit "mask" decision: falling through masks
        self.assertNotIn('return', body)

    def test_no_per_message_or_database_cost(self):
        for name in ('TOPOH_AUDIT_BRANCH', 'TOPOH_AUDIT_REPLY', 'TOPOH_AUDIT_LOG'):
            body = extract_route(self.lcr, name)
            self.assertNotRegex(body, r'sql_query|sql_xquery|acc_|db_')
        # the audit line is written once per dialog, from the dialog events only
        self.assertEqual(self.cfg.count('route(TOPOH_AUDIT_LOG);'), 2)
        self.assertRegex(self.cfg, r'event_route\[dialog:end\] \{\n#!ifdef WITH_TOPOLOGY_HIDING\n[^}]*route\(TOPOH_AUDIT_LOG\);')
        self.assertRegex(self.cfg, r'event_route\[dialog:failed\] \{[^}]*route\(TOPOH_AUDIT_LOG\);')
        self.assertEqual(len(re.findall(r'xlog\("LOG_LOCAL4"', self.cfg)), 1)

    def test_audit_only_for_carrier_dialogs(self):
        body = extract_route(self.lcr, 'TOPOH_AUDIT_LOG')
        self.assertRegex(body, r'if \(\$dlg_var\(src_gwtype\) != "8" && \$dlg_var\(dst_gwtype\) != "8"\) \{\s*return;')
        branch = extract_route(self.lcr, 'TOPOH_AUDIT_BRANCH')
        # re-INVITEs and BYE/UPDATE branches must not count as attempts
        self.assertIn('!is_method("INVITE") || has_totag()', branch)
        self.assertIn('$dlg_var(dst_gwtype) != "8"', branch)

    def test_audit_line_is_valid_json_by_construction(self):
        body = extract_route(self.lcr, 'TOPOH_AUDIT_LOG')
        self.assertIn('$var(th_aj) = "{}";', body)
        keys = re.findall(r'jansson_set\("(?:string|integer)", "(\w+)"', body)
        for k in ('v', 'ev', 'ci', 't0', 't1', 'ans', 'dur', 'rs', 'fu', 'tu', 'ru', 'sg', 'dg',
                  'trk', 'hid', 'dir', 'pr', 'att', 'rc', 'rv', 'sv', 'sb'):
            self.assertIn(k, keys)
        # no hand-built JSON around caller-controlled text
        self.assertNotRegex(body, r'\{\\"')
        # the Call-ID is left unmasked, so the logged one is what carriers see
        self.assertIn('"$dlg(callid)"', body)

    def test_hooks_are_wired_in_both_roles(self):
        for role in (self.lcr, self.sbc):
            self.assertIn('route(TOPOH_AUDIT_BRANCH);', extract_route(role, 'MANAGE_BRANCH'))
            self.assertIn('route(TOPOH_AUDIT_REPLY);', role)
            self.assertIn('topoh:msg-sending', role)

    def test_rsyslog_snippet(self):
        conf = read(RSYSLOG)
        self.assertIn("$syslogfacility-text == 'local4'", conf)
        self.assertRegex(conf, r'(?m)^\s*stop$')
        self.assertIn('file="/var/log/sip-topology-audit.log"', conf)
        # only the JSON object is kept: no per-line syslog prefix on disk
        self.assertIn('string="%msg:R,ERE,0,ZERO:\\\\{.*\\\\}--end%\\n"', conf)
        # the facility is not taken by another resource file
        for f in os.listdir(os.path.dirname(RSYSLOG)):
            if f != os.path.basename(RSYSLOG):
                self.assertNotRegex(read(os.path.join(os.path.dirname(RSYSLOG), f)), r'local4')

    def test_logrotate_snippet(self):
        conf = read(LOGROTATE)
        self.assertRegex(conf, r'(?m)^/var/log/sip-topology-audit\.log \{')
        for word in ('daily', 'compress', 'delaycompress', 'missingok', 'notifempty', 'dateext'):
            self.assertRegex(conf, r'(?m)^\s*%s$' % word)
        self.assertRegex(conf, r'(?m)^\s*rotate \d{2,3}$')
        # kamailio's own rule globs /var/log/kamailio*.log: a duplicate entry makes logrotate fail
        self.assertFalse(re.fullmatch(r'/var/log/kamailio.*\.log', '/var/log/sip-topology-audit.log'))
        self.assertIn('kamailio*.log', read(os.path.join(REPO, 'resources', 'logrotate', 'kamailio')))


if __name__ == '__main__':
    unittest.main()
