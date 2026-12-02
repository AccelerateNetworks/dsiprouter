"""scripts/routing_merge.py: merging two hosts' routing tables keeps the
primary ids, unifies identical entities, renumbers the rest without
collisions, rewrites every cross-reference and reports conflicts.

Synthetic data only: documentation IP ranges and 555-01xx numbers."""
import importlib.util
import os
import stat
import tempfile
import unittest

from _helpers import REPO

spec = importlib.util.spec_from_file_location('routing_merge', os.path.join(REPO, 'scripts', 'routing_merge.py'))
rm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rm)

COLS = {
    'address': ['id', 'grp', 'ip_addr', 'mask', 'port', 'tag'],
    'dr_gateways': ['gwid', 'type', 'address', 'strip', 'pri_prefix', 'attrs', 'description'],
    'dr_gw_lists': ['id', 'gwlist', 'description'],
    'dr_rules': ['ruleid', 'groupid', 'prefix', 'timerec', 'priority', 'routeid', 'gwlist', 'description'],
    'dispatcher': ['id', 'setid', 'destination', 'flags', 'priority', 'attrs', 'description'],
    'dsip_gw2gwgroup': ['gwid', 'gwgroupid', 'key_type', 'value_type'],
    'dsip_gwgroup2lb': ['gwgroupid', 'setid', 'enabled', 'key_type', 'value_type'],
    'dsip_call_settings': ['gwgroupid', 'limit', 'timeout'],
    'dsip_notification': ['gwgroupid', 'type', 'method', 'value', 'createdate'],
    'dsip_trunk_limits': ['ip', 'trunk', 'max_calls', 'description'],
    'dsip_lcr': ['pattern', 'key_type', 'dr_groupid', 'value_type', 'cost', 'from_prefix', 'expires'],
    'dsip_hardfwd': ['dr_ruleid', 'did', 'dr_groupid', 'key_type', 'value_type'],
    'dsip_failfwd': ['dr_ruleid', 'did', 'dr_groupid', 'key_type', 'value_type'],
    'htable': ['id', 'key_name', 'key_type', 'value_type', 'key_value', 'expires'],
    'uacreg': ['id', 'l_uuid', 'l_username', 'l_domain', 'auth_password'],
}
NUMERIC = {'id', 'grp', 'mask', 'port', 'gwid', 'type', 'strip', 'ruleid', 'priority', 'setid', 'flags',
           'limit', 'timeout', 'max_calls', 'cost', 'expires', 'key_type', 'value_type', 'method'}
# columns stored as strings in the real schema
STRINGS = {('dsip_gw2gwgroup', 'gwid'), ('dsip_gw2gwgroup', 'gwgroupid'), ('dsip_gwgroup2lb', 'setid'),
           ('dr_rules', 'groupid'), ('dsip_lcr', 'dr_groupid'), ('dsip_hardfwd', 'dr_ruleid'),
           ('dsip_failfwd', 'dr_ruleid'), ('dsip_lcr', 'key_type'), ('dsip_lcr', 'value_type'),
           ('dsip_gw2gwgroup', 'key_type'), ('dsip_gw2gwgroup', 'value_type'),
           ('dsip_gwgroup2lb', 'key_type'), ('dsip_gwgroup2lb', 'value_type'),
           ('dsip_hardfwd', 'key_type'), ('dsip_hardfwd', 'value_type'),
           ('dsip_failfwd', 'key_type'), ('dsip_failfwd', 'value_type'), ('uacreg', 'l_uuid')}


def lit(table, col, v):
    if v is None:
        return 'NULL'
    if col in NUMERIC and (table, col) not in STRINGS:
        return str(v)
    return "'" + str(v).replace('\\', '\\\\').replace("'", "\\'") + "'"


def dump(tables):
    """A mysqldump --complete-insert style text for {table: [tuples]}."""
    out = ['-- synthetic dump']
    for t in rm.TABLE_ORDER:
        if t not in COLS:
            continue
        cols = COLS[t]
        out.append(f'CREATE TABLE `{t}` (\n  `x` int\n) ENGINE=InnoDB;')
        rows = tables.get(t, [])
        if rows:
            out.append(f'INSERT INTO `{t}` (' + ', '.join(f'`{c}`' for c in cols) + ') VALUES '
                       + ','.join('(' + ','.join(lit(t, c, v) for c, v in zip(cols, r)) + ')' for r in rows) + ';')
    out.append('DELIMITER ;;\n/*!50003 CREATE TRIGGER t AFTER INSERT ON dr_gw_lists FOR EACH ROW BEGIN\n'
               '  INSERT INTO `dsip_gw2gwgroup` (`gwid`) VALUES (1);\nEND */;;\nDELIMITER ;')
    return '\n'.join(out) + '\n'


def gw(gwid, typ, addr, grp, addr_id, transport='proxy', name='gw'):
    return (gwid, typ, addr, 0, '', f'{gwid},{typ},,{transport},proxy', f'name:{name},gwgroup:{grp},addr_id:{addr_id}')


def grp(gid, members, typ, name, lb=True):
    return (gid, ','.join(map(str, members)), f'name:{name},type:{typ}' + (f',lb:{gid}' if lb else ''))


def disp(did, setid, host, gwid):
    return (did, setid, f'sip:{host}:5060', 0, 0, 'signalling=proxy;media=proxy;rweight=1', f'name=x;gwid={gwid}')


def rule(rid, groupid, prefix, gwlist, desc='name:r'):
    return (rid, str(groupid), prefix, '', 0, '', gwlist, desc)


C1, C2 = '192.0.2.11', '192.0.2.12'          # carrier A (both hosts)
PX = '198.51.100.20'                          # PBX X (both hosts, different ids)
PY = '198.51.100.30'                          # PBX Y (secondary only)
CB = '203.0.113.40'                           # carrier B (secondary only)
DID1, DID2, CLI1, CLI2 = '+12065550101', '+12065550102', '+12065550110', '+12065550111'

PRIMARY = {
    'dr_gw_lists': [grp(1, [1, 2], 8, 'CarrierA'), grp(12, [3], 9, 'PbxX'), (500, '1,2', 'lcr_sync:winner_1,type:0')],
    'dr_gateways': [gw(1, 8, f'{C1}:5060', 1, 1), gw(2, 8, f'{C2}:5060', 1, 2), gw(3, 9, f'{PX}:5060', 12, 3)],
    'address': [(1, 8, C1, 32, 0, 'name:CarrierA,gwgroup:1'), (2, 8, C2, 32, 0, 'name:CarrierA,gwgroup:1'),
                (3, 9, PX, 32, 0, 'name:PbxX,gwgroup:12')],
    'dispatcher': [disp(1, 1, C1, 1), disp(2, 1, C2, 2), disp(3, 12, PX, 3)],
    'dsip_gwgroup2lb': [('1', '1', '0', '0', '0'), ('12', '12', '0', '0', '0')],
    'dsip_gw2gwgroup': [('1', '1', '0', '0'), ('2', '1', '0', '0'), ('3', '12', '0', '0'),
                        ('1', '500', '0', '0'), ('2', '500', '0', '0'), ('9', '77', '0', '0')],
    'dr_rules': [rule(1, 8000, '', '#500'), rule(2, 10001, '', '#1'), rule(3, 60001, '', '#1'),
                 rule(4, 50001, '+1206', '#500')],
    'dsip_lcr': [(f'{CLI1}-', '0', '10001', '0', '0.00', CLI1, 0), ('-+1206555', '0', '50001', '0', '0.00', 'lcr_sync', 0)],
    'dsip_call_settings': [(12, 10, None)],
    'dsip_notification': [(12, 0, 0, '', '2026-01-01 00:00:00')],
    'dsip_trunk_limits': [(C1, 'carrier_a', 100, '')],
    'htable': [(1, 'k1', 0, 0, 'old', 100)],
}

SECONDARY = {
    'dr_gw_lists': [grp(1, [1, 2], 8, 'CarrierA'), grp(5, [4], 9, 'PbxX'), grp(12, [3], 9, 'PbxY'),
                    grp(7, [5], 8, 'CarrierB'), (900, '5', 'lcr_sync:winner_7,type:0')],
    'dr_gateways': [gw(1, 8, f'{C1}:5060', 1, 1), gw(2, 8, f'{C2}:5060', 1, 2),
                    gw(3, 9, f'{PY}:5060', 12, 3), gw(4, 9, f'{PX}:5060', 5, 6, transport='sip_tcp'),
                    gw(5, 8, f'{CB}:5060', 7, 7)],
    'address': [(1, 8, C1, 32, 0, 'name:CarrierA,gwgroup:1'), (2, 8, C2, 32, 0, 'name:CarrierA,gwgroup:1'),
                (3, 9, PY, 32, 0, 'name:PbxY,gwgroup:12'), (6, 9, PX, 32, 0, 'name:PbxX,gwgroup:5'),
                (7, 8, CB, 32, 0, 'name:CarrierB,gwgroup:7'), (8, 9, C1, 32, 0, 'name:Odd,gwgroup:12')],
    'dispatcher': [disp(1, 1, C1, 1), disp(2, 1, C2, 2), disp(3, 12, PY, 3), disp(4, 5, PX, 4), disp(5, 7, CB, 5)],
    'dsip_gwgroup2lb': [('1', '1', '0', '0', '0'), ('5', '5', '1', '0', '0'), ('12', '12', '0', '0', '0'),
                        ('7', '7', '0', '0', '0')],
    'dsip_gw2gwgroup': [('1', '1', '0', '0'), ('2', '1', '0', '0'), ('3', '12', '0', '0'), ('4', '5', '0', '0'),
                        ('5', '7', '0', '0')],
    'dr_rules': [rule(2, 9000, DID1, '#12'), rule(3, 9000, DID2, '#5'), rule(4, 8000, '', '#7'),
                 rule(5, 10001, '', '#1'), rule(6, 10002, '', '#7'), rule(7, 20000, '', '#12'),
                 rule(8, 8000, '+1', '5'), rule(9, 50002, '', '#900')],
    'dsip_lcr': [(f'{CLI1}-', '0', '10001', '0', '0.00', CLI1, 0), (f'{CLI2}-', '0', '10002', '0', '0.00', CLI2, 0)],
    'dsip_hardfwd': [('2', DID1, '20000', '0', '0')],
    'dsip_failfwd': [('99', DID2, '20000', '0', '0')],
    'dsip_call_settings': [(5, 20, None), (12, 5, None)],
    'dsip_notification': [(5, 0, 0, '', '2026-01-01 00:00:00'), (12, 0, 0, '', '2026-01-01 00:00:00')],
    'dsip_trunk_limits': [(C1, 'carrier_a', 50, ''), (CB, 'carrier_b', 30, '')],
    'htable': [(1, 'k1', 0, 0, 'new', 200), (2, 'k2', 0, 0, 'v', 0)],
    'uacreg': [(1, '7', 'u', 'example.net', 'not-a-real-secret')],
}


def merge(p=PRIMARY, s=SECONDARY, offset=100000):
    return rm.Merger('lcr', rm.parse_dump(dump(p)), 'sbc', rm.parse_dump(dump(s)), offset=offset).run()


def by(m, table, col):
    return {str(r[col]): r for r in m.out.get(table, [])}


def kinds(m):
    return {(c[0], c[1], c[2], c[4]) for c in m.conflicts}


class Parse(unittest.TestCase):

    def test_values_and_escapes(self):
        text = ("CREATE TABLE `t` (\n `a` int\n);\n"
                "INSERT INTO `t` (`a`, `b`, `c`) VALUES (1,'x\\'y\\\\z\\n',NULL),(2,'it''s',0x41);\n"
                "  INSERT INTO `t` (`a`) VALUES (99);\n")
        d = rm.parse_dump(text)
        rows = d['t']['rows']
        self.assertEqual(len(rows), 2, 'indented INSERT (trigger body) is skipped')
        self.assertEqual(rows[0]['b'], "x'y\\z\n")
        self.assertIsNone(rows[0]['c'])
        self.assertIsInstance(rows[0]['a'], rm.Raw)
        self.assertEqual(rows[1]['b'], "it's")
        self.assertEqual(rows[1]['c'], '0x41')

    def test_needs_complete_insert(self):
        with self.assertRaises(ValueError):
            rm.parse_dump("INSERT INTO `t` VALUES (1);\n")

    def test_sql_value_round_trip(self):
        for v in ["a'b", 'c\\d', 'e\nf\r\0g', '', 'plain']:
            text = f"INSERT INTO `t` (`v`) VALUES ({rm.sql_value(v)});\n"
            self.assertEqual(rm.parse_dump(text)['t']['rows'][0]['v'], v)
        self.assertEqual(rm.sql_value(rm.Raw('12')), '12')
        self.assertEqual(rm.sql_value(None), 'NULL')

    def test_like_keeps_type(self):
        self.assertIsInstance(rm.like(rm.Raw('3'), 7), rm.Raw)
        self.assertEqual(rm.sql_value(rm.like('3', 7)), "'7'")


class Gwlist(unittest.TestCase):

    def test_rewrite(self):
        gws = {'1': 101, '2': 2}.get
        grps = {'3': 300}.get
        self.assertEqual(rm.map_gwlist('#3', gws, grps), ('#300', []))
        self.assertEqual(rm.map_gwlist('1,2', gws, grps), ('101,2', []))
        self.assertEqual(rm.map_gwlist('#3;1=50', gws, grps), ('#300;101=50', []))
        self.assertEqual(rm.map_gwlist('#4,9', gws, grps), ('#4,9', ['#4', '9']))

    def test_group_classes(self):
        self.assertEqual([rm.group_class(g) for g in ('8000', '9000', '10003', '20001', '50002', '60014')],
                         ['fixed', 'fixed', 'lcr', 'fwd', 'sync', 'override'])


class Merge(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.m = merge()

    def ns(self, name, old, host='sbc'):
        return self.m.ns[name].get(host, old), self.m.ns[name].how.get((host, str(old)))

    def test_primary_ids_unchanged(self):
        for name, ids in (('gwgroup', [1, 12, 500]), ('gwid', [1, 2, 3]), ('ruleid', [1, 2, 3, 4])):
            for i in ids:
                self.assertEqual(self.m.ns[name].get('lcr', i), i)
        prim = {r['gwid']: r for r in rm.parse_dump(dump(PRIMARY))['dr_gateways']['rows']}
        self.assertEqual(by(self.m, 'dr_gateways', 'gwid')['3'], prim['3'])

    def test_group_ids(self):
        self.assertEqual(self.ns('gwgroup', 1), (1, 'unified'))
        self.assertEqual(self.ns('gwgroup', 5), (12, 'unified'), 'same PBX under another id')
        self.assertEqual(self.ns('gwgroup', 12), (100012, 'remapped'), 'same id, different PBX')
        self.assertEqual(self.ns('gwgroup', 7), (7, 'kept'))
        self.assertIsNone(self.ns('gwgroup', 900)[0], 'secondary lcr_sync list dropped')

    def test_gateway_ids_and_fields(self):
        self.assertEqual(self.ns('gwid', 4), (3, 'unified'))
        self.assertEqual(self.ns('gwid', 3), (100003, 'remapped'))
        self.assertEqual(self.ns('gwid', 5), (5, 'kept'))
        g = by(self.m, 'dr_gateways', 'gwid')['100003']
        self.assertTrue(g['attrs'].startswith('100003,9,'))
        self.assertEqual(rm.kv_get(g['description'], 'gwgroup'), '100012')
        a = rm.kv_get(g['description'], 'addr_id')
        self.assertEqual(by(self.m, 'address', 'id')[a]['ip_addr'], PY)

    def test_group_rows(self):
        groups = by(self.m, 'dr_gw_lists', 'id')
        self.assertEqual(groups['100012']['gwlist'], '100003')
        self.assertEqual(rm.lb_setid(groups['100012']['description']), '100012')
        self.assertNotIn('900', groups)
        self.assertIn('500', groups)
        self.assertEqual(len([g for g in groups if g in ('1', '12')]), 2, 'unified groups appear once')

    def test_dispatcher_follows_group(self):
        d = [r for r in self.m.out['dispatcher'] if PY in r['destination']]
        self.assertEqual(len(d), 1)
        self.assertEqual(str(d[0]['setid']), '100012')
        self.assertIn('gwid=100003', d[0]['description'])
        self.assertEqual(len([r for r in self.m.out['dispatcher'] if PX in r['destination']]), 1)
        lb = by(self.m, 'dsip_gwgroup2lb', 'gwgroupid')
        self.assertEqual(lb['100012']['setid'], '100012')
        self.assertEqual(lb['12']['enabled'], '0', 'primary value kept')
        self.assertIn(('operator', 'value-differs', 'dsip_gwgroup2lb', '12'), kinds(self.m))

    def test_rules(self):
        rules = self.m.out['dr_rules']
        inbound = {r['prefix']: r['gwlist'] for r in rules if str(r['groupid']) == '9000'}
        self.assertEqual(inbound, {DID1: '#100012', DID2: '#12'})
        out = [r for r in rules if str(r['groupid']) == '8000']
        self.assertEqual([(r['prefix'], r['gwlist']) for r in out], [('', '#500'), ('+1', '5')])
        self.assertIn(('operator', 'rule-prefix-overlap', 'dr_rules', '4'), kinds(self.m))
        self.assertEqual(self.ns('ruleid', 5), (2, 'unified'), 'identical LCR group unified')
        self.assertEqual(self.ns('ruleid', 2)[1], 'remapped')
        self.assertEqual(self.ns('ruleid', 7), (7, 'kept'))
        self.assertFalse([r for r in rules if str(r['groupid']) == '50002'], 'secondary sync rules dropped')

    def test_lcr_and_forward(self):
        lcr = by(self.m, 'dsip_lcr', 'pattern')
        self.assertEqual(lcr[f'{CLI1}-']['dr_groupid'], '10001')
        self.assertEqual(lcr[f'{CLI2}-']['dr_groupid'], '10002')
        hf = self.m.out['dsip_hardfwd']
        self.assertEqual(len(hf), 1)
        self.assertEqual(hf[0]['dr_ruleid'], str(self.ns('ruleid', 2)[0]))
        self.assertEqual(hf[0]['dr_groupid'], '20000')
        self.assertEqual(self.m.out.get('dsip_failfwd', []), [])
        self.assertIn(('info', 'dangling-rule-ref', 'dsip_failfwd', '99'), kinds(self.m))

    def test_gw2gwgroup_regenerated(self):
        pairs = {(r['gwid'], r['gwgroupid']) for r in self.m.out['dsip_gw2gwgroup']}
        self.assertIn(('100003', '100012'), pairs)
        self.assertIn(('1', '500'), pairs)
        self.assertNotIn(('9', '77'), pairs, 'stale input rows are not carried over')

    def test_settings(self):
        cs = by(self.m, 'dsip_call_settings', 'gwgroupid')
        self.assertEqual(str(cs['12']['limit']), '10')
        self.assertEqual(str(cs['100012']['limit']), '5')
        self.assertIn(('operator', 'value-differs', 'dsip_call_settings', '12'), kinds(self.m))
        tl = by(self.m, 'dsip_trunk_limits', 'ip')
        self.assertEqual(str(tl[C1]['max_calls']), '100')
        self.assertEqual(str(tl[CB]['max_calls']), '30')
        self.assertEqual(set(by(self.m, 'dsip_notification', 'gwgroupid')), {'12', '100012'})

    def test_address(self):
        addrs = self.m.out['address']
        self.assertEqual(len([a for a in addrs if a['ip_addr'] == C1 and str(a['grp']) == '9']), 0,
                         'PBX here but carrier on the primary: left out')
        self.assertIn(('operator', 'address-role-differs', 'address', '8'), kinds(self.m))
        self.assertIsNone(self.ns('address', 8)[0])
        self.assertEqual(self.ns('address', 6), (3, 'unified'))
        self.assertEqual(self.ns('address', 7), (7, 'kept'))

    def test_gateway_field_conflict(self):
        self.assertIn(('operator', 'gateway-fields-differ', 'dr_gateways', '4'), kinds(self.m))

    def test_htable_newer_wins_and_uacreg_ref(self):
        h = by(self.m, 'htable', 'key_name')
        self.assertEqual(h['k1']['key_value'], 'new')
        self.assertEqual(str(h['k1']['id']), '1')
        self.assertEqual(str(h['k2']['id']), '2')
        self.assertEqual(self.m.out['uacreg'][0]['l_uuid'], '7')

    def test_secrets_not_in_conflicts(self):
        s = dict(SECONDARY)
        s['uacreg'] = [(1, '7', 'u', 'example.net', 'not-a-real-secret')]
        p = dict(PRIMARY)
        p['uacreg'] = [(1, '7', 'u', 'example.net', 'other-secret-value')]
        m = merge(p, s)
        text = repr(m.conflicts)
        self.assertNotIn('not-a-real-secret', text)
        self.assertNotIn('other-secret-value', text)

    def test_validation_clean(self):
        problems = rm.validate(self.m.out)
        self.assertEqual(problems, {})

    def test_deterministic_and_idempotent_sql(self):
        a, b = merge().sql(), merge().sql()
        self.assertEqual(a, b)
        self.assertLess(a.index('DELETE FROM `address`;'), a.index('INSERT INTO `address`'))
        self.assertIn('INSERT IGNORE INTO `dsip_gw2gwgroup`', a)
        self.assertIn('REPLACE INTO `dsip_gwgroup2lb`', a)
        self.assertTrue(a.rstrip().endswith('COMMIT;'))
        # the output parses back to the merged rows
        back = rm.parse_dump(a)
        self.assertEqual(len(back['dr_rules']['rows']), len(self.m.out['dr_rules']))

    def test_refs_rewrite(self):
        refs = rm.parse_dump("INSERT INTO `route_filter_config` (`gwid`, `filter_mode`) VALUES ('3','x'),('5','y');\n")
        lines = self.m.refs_rewrite('sbc', refs, ['route_filter_config'])
        self.assertEqual(lines, ["UPDATE `route_filter_config` SET `gwid`='100003' WHERE `gwid`='3';"])


class Allocation(unittest.TestCase):

    def test_offset_collision_is_an_error(self):
        p = dict(PRIMARY)
        p['dr_gw_lists'] = PRIMARY['dr_gw_lists'] + [grp(22, [], 8, 'Empty', lb=False)]
        with self.assertRaises(rm.MergeError):
            merge(p, SECONDARY, offset=10)

    def test_ranged_group_gets_next_free_id(self):
        s = dict(SECONDARY)
        s['dr_rules'] = SECONDARY['dr_rules'] + [rule(30, 10001, '+1', '#7')]
        m = merge(PRIMARY, s)
        self.assertEqual(m.ns['drgroup_lcr'].get('sbc', 10001), 10003)
        self.assertEqual(by(m, 'dsip_lcr', 'pattern')[f'{CLI1}-']['dr_groupid'], '10001')
        self.assertIn(('operator', 'value-differs', 'dsip_lcr', f'{CLI1}-'), kinds(m))

    def test_kept_ids_are_reserved_before_remapping(self):
        sp = rm.IdSpace('x', 'lcr', 100, rng=(10, 19))
        for i in (10, 11):
            sp.add_primary(i)
        sp.assign('sbc', [11, 12])
        self.assertEqual((sp.get('sbc', 12), sp.get('sbc', 11)), (12, 13))


class Cli(unittest.TestCase):

    def test_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            pf, sf = os.path.join(d, 'p.sql'), os.path.join(d, 's.sql')
            with open(pf, 'w') as f:
                f.write(dump(PRIMARY))
            with open(sf, 'w') as f:
                f.write(dump(SECONDARY))
            out = os.path.join(d, 'out')
            rc = rm.main(['--primary', f'lcr={pf}', '--secondary', f'sbc={sf}', '--out', out])
            self.assertEqual(rc, 0)
            for name in ('merged.sql', 'id_map.tsv', 'conflicts.tsv', 'checks.sql', 'report.txt'):
                st = os.stat(os.path.join(out, name))
                self.assertEqual(stat.S_IMODE(st.st_mode), 0o600, name)
            with open(os.path.join(out, 'id_map.tsv')) as f:
                self.assertIn('gwgroup\tsbc\t12\t100012\tremapped\n', f.read())
            with open(os.path.join(out, 'checks.sql')) as f:
                self.assertEqual(f.read().count('SELECT \''), len(rm.CHECKS))


if __name__ == '__main__':
    unittest.main()
