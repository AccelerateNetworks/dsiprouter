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


def merge(p=PRIMARY, s=SECONDARY, offset=100000, decisions=None):
    return rm.Merger('lcr', rm.parse_dump(dump(p)), 'sbc', rm.parse_dump(dump(s)), offset=offset,
                     decisions=decisions).run()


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


class UpstreamIds(unittest.TestCase):
    """Upstream's seed ids (kamailio/defaults/*.csv) are never given to our rows."""

    def test_reserved_id_is_not_kept(self):
        sp = rm.IdSpace('x', 'lcr', 100000, reserved={5, 7})
        sp.add_primary(1)
        sp.assign('sbc', [5, 6])
        self.assertEqual((sp.get('sbc', 5), sp.get('sbc', 6)), (100005, 6))
        self.assertEqual(sp.how[('sbc', '5')], 'remapped')

    def test_secondary_group_moves_off_seed_ids(self):
        up = {'gwgroup': {7: 'name:Thinq CarrierGroup,type:8,lb:7'}, 'gwid': {5: 'seed.example.net'}}
        m = rm.Merger('lcr', rm.parse_dump(dump(PRIMARY)), 'sbc', rm.parse_dump(dump(SECONDARY)),
                      upstream=up).run()
        self.assertEqual(m.ns['gwgroup'].get('sbc', 7), 100007)
        self.assertEqual(m.ns['gwid'].get('sbc', 5), 100005)
        self.assertNotIn('7', by(m, 'dr_gw_lists', 'id'))
        self.assertNotIn('5', by(m, 'dr_gateways', 'gwid'))
        self.assertEqual(rm.validate(m.out), {})

    def test_primary_row_on_seed_id_is_reported(self):
        up = {'gwid': {3: 'term.example.net'}, 'gwgroup': {1: 'name:CarrierA,type:8,lb:1'}}
        m = rm.Merger('lcr', rm.parse_dump(dump(PRIMARY)), 'sbc', rm.parse_dump(dump(SECONDARY)),
                      upstream=up).run()
        ks = kinds(m)
        self.assertIn(('operator', 'upstream-id', 'dr_gateways', '3'), ks)
        self.assertNotIn(('operator', 'upstream-id', 'dr_gw_lists', '1'), ks)   # matches the seed

    def test_seed_match_is_by_host(self):
        sm = rm._seed_matches
        self.assertTrue(sm('gwid', '54.172.60.0', '54.172.60.0:5060'))
        self.assertTrue(sm('dispatcher', 'sip:54.172.60.0:5060', 'sip:54.172.60.0'))
        self.assertTrue(sm('dispatcher', 'sip:term.example.net:5060', 'sip:TERM.example.net:5061;transport=tls'))
        self.assertFalse(sm('gwid', '54.172.60.1', '54.172.60.15'))
        self.assertFalse(sm('address', '52.114.7.24', '152.114.7.24'))
        self.assertTrue(sm('address', '2001:db8::1', '2001:db8::1'))
        self.assertFalse(sm('gwgroup', 'type:8', 'type:8'))        # no name: never the seed
        self.assertTrue(sm('ruleid', 'name:Default Outbound Route', 'name:Default Outbound Route,x:1'))

    def test_secondary_seed_row_keeps_its_id(self):
        # the primary dropped an upstream seed address row that the secondary still has
        up = {'address': {9: '192.0.2.99'}}
        s = {k: list(v) for k, v in SECONDARY.items()}
        s['address'] += [(9, 8, '192.0.2.99', 32, 0, 'name:Legacy seed,gwgroup:0'),
                         (10, 8, '192.0.2.100', 32, 0, 'name:Ours,gwgroup:0')]
        up['address'][10] = '192.0.2.250'                     # seed 10 is someone else
        m = rm.Merger('lcr', rm.parse_dump(dump(PRIMARY)), 'sbc', rm.parse_dump(dump(s)), upstream=up).run()
        self.assertEqual(m.ns['address'].how[('sbc', '9')], 'kept')
        self.assertEqual(m.ns['address'].get('sbc', 10), 100010)
        self.assertNotIn('upstream-id', {c[1] for c in m.conflicts})

    def test_setid_without_group_avoids_seed_setids(self):
        s = {k: list(v) for k, v in SECONDARY.items()}
        s['dispatcher'] += [disp(20, 4, '192.0.2.77', 0)]     # set 4 has no gateway group
        up = {'setid': {4: '4'}}
        m = rm.Merger('lcr', rm.parse_dump(dump(PRIMARY)), 'sbc', rm.parse_dump(dump(s)), upstream=up).run()
        self.assertEqual(m.ns['setid'].get('sbc', 4), 100004)
        self.assertEqual(m.ns['setid'].get('sbc', 7), 7)        # follows group 7 (not reserved here)

    def test_missing_defaults_dir_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(rm.MergeError):
                rm.load_upstream_seeds(d)

    def test_repo_seeds_load(self):
        seeds = rm.load_upstream_seeds(os.path.join(REPO, 'kamailio', 'defaults'))
        self.assertEqual(max(seeds['gwid']), 55)
        self.assertEqual(sorted(seeds['gwgroup']), list(range(1, 11)))
        self.assertIn('Twilio', seeds['gwgroup'][1])
        self.assertEqual(seeds['ruleid'][1], 'name:Default Outbound Route')
        self.assertEqual(sorted(seeds['setid']), list(range(1, 11)))
        self.assertEqual(rm.load_upstream_seeds(''), {})


CC1, CC2 = '192.0.2.50', '192.0.2.51'      # carrier C: UDP on the primary, TLS on the secondary


def with_decision_data():
    p = {k: list(v) for k, v in PRIMARY.items()}
    s = {k: list(v) for k, v in SECONDARY.items()}
    p['dr_gw_lists'] += [grp(33, [6, 7], 8, 'CarrierC')]
    p['dr_gateways'] += [gw(6, 8, f'{CC1}:5060', 33, 6), gw(7, 8, f'{CC2}:5060', 33, 7)]
    p['address'] += [(6, 8, CC1, 32, 0, 'name:CarrierC,gwgroup:33'), (7, 8, CC2, 32, 0, 'name:CarrierC,gwgroup:33')]
    p['dispatcher'] += [disp(6, 33, CC1, 6), disp(7, 33, CC2, 7)]
    p['dsip_gwgroup2lb'] += [('33', '33', '0', '0', '0')]
    p['dr_rules'] += [rule(5, 8000, '+1555', '6,7,1')]
    s['dr_gw_lists'] += [grp(9, [8, 9], 8, 'CarrierC'), grp(15, [10], 8, 'Mixed')]
    s['dr_gateways'] += [gw(8, 8, f'{CC1}:5061', 9, 11, transport='sips_tls'),
                         gw(9, 8, f'{CC2}:5061', 9, 12, transport='sips_tls'), gw(10, 8, f'{C1}:5060', 15, 13)]
    s['address'] += [(11, 8, CC1, 32, 0, 'name:CarrierC,gwgroup:9'), (12, 8, CC2, 32, 0, 'name:CarrierC,gwgroup:9'),
                     (13, 8, C1, 32, 0, 'name:Mixed,gwgroup:15')]
    s['dispatcher'] += [disp(8, 9, CC1, 8), disp(9, 9, CC2, 9), disp(10, 15, C1, 10), disp(11, 7, CB, 99)]
    s['dsip_gwgroup2lb'] += [('9', '9', '0', '0', '0'), ('15', '15', '0', '0', '0')]
    s['dr_rules'] += [rule(10, 8000, '+1444', '#9'), rule(11, 8000, '+1333', '#15'), rule(12, 8000, '+1444', '#9')]
    s['dsip_call_settings'] += [(15, 3, None)]
    return p, s


DECISIONS = {
    'drop_rules': [{'host': 'sbc', 'ruleid': 4, 'why': 'default outbound follows LCR'},
                   {'host': 'sbc', 'ruleid': 12, 'why': 'duplicate of rule 10'}],
    'map_gwgroups': [{'host': 'sbc', 'gwgroup': 9, 'into': 33, 'order': 'secondary_first'},
                     {'host': 'sbc', 'gwgroup': 12, 'into': 12, 'order': 'secondary_first'}],
    'drop_gateways': [{'host': 'lcr', 'gwid': 6}, {'host': 'lcr', 'gwid': 7}],
    'dissolve_gwgroups': [{'host': 'sbc', 'gwgroup': 15}],
    'prefer_secondary_gateway': [{'host': 'sbc', 'gwid': 4}],
    'drop_dangling_refs': True,
    'per_node_tables': {'dsip_trunk_limits': {
        'lcr': {'from': ['lcr']},
        'edge': {'from': ['sbc', 'lcr'], 'cap': 40, 'set': {'carrier_a': 60}}}},
}


class Decided(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        p, s = with_decision_data()
        cls.undecided = merge(p, s)
        cls.m = merge(p, s, decisions=DECISIONS)

    def test_without_decisions_only_reported(self):
        k = {c[1] for c in self.undecided.conflicts if c[0] == 'operator'}
        self.assertIn('rule-prefix-overlap', k)
        self.assertIn('gateway-fields-differ', k)
        self.assertFalse([c for c in self.undecided.conflicts if c[0] == 'decided'])

    def test_no_operator_conflicts_left(self):
        decidable = {'rule-prefix-overlap', 'gateway-fields-differ', 'duplicate-gwgroup-same-name',
                     'gwgroup-shares-gateways', 'address-in-two-gwgroups'}
        before = {c[1] for c in self.undecided.conflicts if c[0] == 'operator'}
        self.assertTrue(decidable <= before)
        left = {c[1] for c in self.m.conflicts if c[0] == 'operator'}
        self.assertEqual(left & decidable, set())

    def test_mapped_group_takes_secondary_gateways(self):
        groups = by(self.m, 'dr_gw_lists', 'id')
        self.assertEqual(groups['33']['gwlist'], '8,9')
        self.assertNotIn('9', groups)
        gws = by(self.m, 'dr_gateways', 'gwid')
        self.assertNotIn('6', gws)
        self.assertNotIn('7', gws)
        self.assertEqual(rm.kv_get(gws['8']['description'], 'gwgroup'), '33')
        self.assertTrue(gws['8']['attrs'].startswith('8,8,,sips_tls'))
        cc = [a for a in self.m.out['address'] if a['ip_addr'] in (CC1, CC2)]
        self.assertEqual(sorted(str(a['id']) for a in cc), ['11', '12'], 'one address row per IP')
        d = [r for r in self.m.out['dispatcher'] if str(r['setid']) == '33']
        self.assertEqual(sorted(r['destination'] for r in d), [f'sip:{CC1}:5060', f'sip:{CC2}:5060'])
        self.assertEqual(sorted(rm._disp_gwid(r) for r in d), ['8', '9'])
        rules = {r['prefix']: r['gwlist'] for r in self.m.out['dr_rules'] if str(r['groupid']) == '8000'}
        self.assertEqual(rules['+1444'], '#33')
        self.assertEqual(rules['+1555'], '1', 'dropped gateways leave plain gwlists')
        self.assertEqual(len([r for r in self.m.out['dr_rules'] if r['prefix'] == '+1444']), 1)

    def test_secondary_first_order(self):
        self.assertEqual(by(self.m, 'dr_gw_lists', 'id')['12']['gwlist'], '100003,3')
        self.assertEqual(self.m.ns['gwgroup'].get('sbc', 12), 12)

    def test_dissolved_group(self):
        self.assertEqual(self.m.ns['gwid'].get('sbc', 10), 1)
        self.assertIsNone(self.m.ns['gwgroup'].get('sbc', 15))
        self.assertNotIn('15', by(self.m, 'dr_gw_lists', 'id'))
        self.assertFalse([r for r in self.m.out['dr_rules'] if r['prefix'] == '+1333'])
        self.assertFalse([r for r in self.m.out['dispatcher'] if str(r['setid']) == '15'])
        self.assertNotIn('15', by(self.m, 'dsip_call_settings', 'gwgroupid'))
        self.assertNotIn('15', by(self.m, 'dsip_gwgroup2lb', 'gwgroupid'))
        self.assertEqual(len([a for a in self.m.out['address'] if a['ip_addr'] == C1]), 1)
        self.assertIn(('gwgroup', 'sbc', '15', '', 'dissolved'), set(self.m.id_map_rows()))

    def test_prefer_secondary_gateway(self):
        g = by(self.m, 'dr_gateways', 'gwid')['3']
        self.assertEqual(g['attrs'], '3,9,,sip_tcp,proxy')
        d = [r for r in self.m.out['dispatcher'] if rm._disp_gwid(r) == '3']
        self.assertEqual(len(d), 1)

    def test_dropped_rules_and_dangling(self):
        kinds_ = {(c[0], c[1], c[4]) for c in self.m.conflicts}
        self.assertIn(('decided', 'rule-dropped', '4'), kinds_)
        self.assertIn(('decided', 'rule-dropped', '12'), kinds_)
        self.assertIn(('decided', 'dangling-ref-dropped', '11'), kinds_)
        self.assertFalse([r for r in self.m.out['dispatcher'] if rm._disp_gwid(r) == '99'])
        self.assertEqual([(r['prefix'], r['gwlist']) for r in self.m.out['dr_rules']
                          if str(r['groupid']) == '8000' and r['prefix'] == ''], [('', '#500')])

    def test_per_node_table(self):
        self.assertNotIn('dsip_trunk_limits', self.m.present)
        self.assertNotIn('dsip_trunk_limits', self.m.sql())
        sql = self.m.per_node_sql()
        self.assertEqual(sorted(sql), ['edge', 'lcr'])
        edge = rm.parse_dump(sql['edge'])['dsip_trunk_limits']['rows']
        self.assertEqual({r['trunk']: str(r['max_calls']) for r in edge}, {'carrier_a': '60', 'carrier_b': '30'})
        lcr = rm.parse_dump(sql['lcr'])['dsip_trunk_limits']['rows']
        self.assertEqual([str(r['max_calls']) for r in lcr], ['100'])

    def test_validation_clean(self):
        self.assertEqual(rm.validate(self.m.out), {})

    def test_bad_decisions(self):
        p, s = with_decision_data()
        for bad in ({'typo': 1}, {'map_gwgroups': [{'host': 'lcr', 'gwgroup': 1, 'into': 1}]},
                    {'map_gwgroups': [{'host': 'sbc', 'gwgroup': 404, 'into': 1}]},
                    {'drop_gateways': [{'host': 'lcr', 'gwid': 404}]},
                    {'per_node_tables': {'address': {}}}):
            with self.assertRaises(rm.MergeError, msg=bad):
                merge(p, s, decisions=bad)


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
