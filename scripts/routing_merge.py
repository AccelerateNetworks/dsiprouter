#!/usr/bin/env python3
"""Merge the per-host routing tables (DATA_SYNC class A) of two dSIPRouter
hosts into one dataset that every node can load.

Inputs are mysqldump files, never a live database:

    mysqldump --single-transaction --complete-insert --skip-dump-date \\
        --no-tablespaces --hex-blob kamailio <class A tables> > HOST.sql

(`--complete-insert` is required: rows are read by column name.)

    routing_merge.py --primary lcr=lcr.sql --secondary sbc=sbc.sql --out DIR
                     [--offset 100000] [--refs HOST=FILE:table[,table]]

Outputs in DIR (mode 600, they hold routing data and credentials):

    merged.sql      DELETE + INSERT for every class A table, one transaction.
                    Loading it twice gives the same state.
    id_map.tsv      namespace, host, old id, new id, how
    conflicts.tsv   severity, kind, table, host, key, action, detail
    checks.sql      referential checks to run after loading (each query
                    returns the rows that break the rule; empty = good)
    refs_rewrite-HOST.sql  (with --refs) UPDATEs for replicated class B rows
                    that point at a renumbered id; apply on the table's owner
    report.txt      row counts and a conflict summary
    trunk_limits-NODE.sql  (with per_node_tables in --decisions) per-node rows

Operator decisions (--decisions FILE, JSON) settle conflicts explicitly; see
the Decisions class. Without the file nothing is decided and every conflict
is only reported. Decisions name host ids, so keep the file with the dumps.

ID scheme
---------
* The primary host keeps every id unchanged (gwid, gwgroup id, address id,
  dispatcher id and setid, dr_rules ruleid and groupid, ...). The lcr host
  should be primary: the replicated LCR tables (dsip_lcr_carriers.gwgroupid,
  the 60000+gwgroupid override rules, the LCR sync output) use its ids.
* A secondary entity that is the same as a primary one takes the primary id
  ("unified"). Gateway groups are the same when they have the same type and
  the same set of member gateways (type + address); their member gateways
  are then paired by type + address. Address rows, dispatcher rows, rules,
  htable rows and the other tables are unified on identical content.
* Any other secondary id is kept when the primary does not use it ("kept"),
  otherwise it becomes OFFSET + old id ("remapped"). dr_rules group ids in
  the LCR (10000-19999) and forward (20000-49999) ranges are allocated as the
  next free id in their range instead, so they keep their meaning.
* Upstream dSIPRouter ships seed rows with fixed ids (kamailio/defaults/*.csv:
  gateways 1-55, gateway groups 1-10, address 1-75, dispatcher 1-55 with
  setids 1-10, rule 1).
  Those ids are reserved: a secondary id in the seed set is "kept" only when
  the secondary row is that seed row, otherwise it is remapped, and a merged row that sits on a seed id but
  does not match the seed row is reported as an upstream-id conflict. The
  seed rows themselves (legacy carriers) are left as they are. Use
  --upstream-defaults DIR to point at another seed set, or "" to disable.
* dispatcher setids follow their gateway group (dSIPRouter's setid ==
  gwgroupid convention); other setids use the generic rule.
* Rows the LCR sync job regenerates on the writer (lcr_sync gateway lists,
  dr_rules groups 50000-59999, dsip_lcr rows from_prefix='lcr_sync') are
  taken from the primary only.
* dsip_gw2gwgroup is regenerated from the merged dr_gw_lists, exactly as the
  insert_gw2gwgroup trigger would.

Conflicts
---------
decided   settled by --decisions (what was done is in action/detail).
operator  needs a decision. action says what the merge did: "omitted" (the
          secondary row is left out), "primary-kept" (one key, two values;
          the primary value is in the dataset), "both-kept" (likely the same
          thing defined twice under different ids).
auto      resolved without loss (shown for review).
info      problems already present in an input (dangling references) and
          rows dropped on purpose.

Stdlib only. The tool never connects to a database.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import sys

# ── dump parsing ────────────────────────────────────────────────────────────


class Raw(str):
    """An unquoted SQL token from the dump (number, NULL-free literal, 0x..)."""


_INSERT_HEAD = re.compile(r"(?:INSERT(?: IGNORE)?|REPLACE) INTO `([^`]+)` \(([^)]*)\) VALUES\s*")
_INSERT_LINE = re.compile(r'^(?:INSERT(?: IGNORE)?|REPLACE) INTO `', re.M)
_CREATE = re.compile(r"^CREATE TABLE `([^`]+)`", re.M)
_UNESCAPE = {'0': '\0', 'n': '\n', 'r': '\r', 'Z': '\x1a', 't': '\t', 'b': '\b'}


def _parse_values(s, i):
    rows = []
    n = len(s)
    while i < n:
        while s[i] in ' ,\n\r\t':
            i += 1
        if s[i] == ';':
            return rows, i + 1
        if s[i] != '(':
            raise ValueError(f'unexpected {s[i:i + 20]!r} in INSERT')
        i += 1
        row = []
        while True:
            c = s[i]
            if c == "'":
                i += 1
                buf = []
                while True:
                    c = s[i]
                    if c == '\\':
                        buf.append(_UNESCAPE.get(s[i + 1], s[i + 1]))
                        i += 2
                    elif c == "'":
                        if s[i + 1] == "'":
                            buf.append("'")
                            i += 2
                        else:
                            i += 1
                            break
                    else:
                        buf.append(c)
                        i += 1
                row.append(''.join(buf))
            else:
                j = i
                while s[j] not in ',)':
                    j += 1
                tok = s[i:j].strip()
                i = j
                row.append(None if tok == 'NULL' else Raw(tok))
            if s[i] == ',':
                i += 1
                continue
            i += 1
            rows.append(row)
            break
    raise ValueError('INSERT not terminated')


def parse_dump(text):
    """{table: {'cols': [...] or None, 'rows': [dict]}} for every table the dump
    creates or inserts into. Trigger bodies (indented INSERTs) are skipped."""
    tables = {}
    for m in _CREATE.finditer(text):
        tables.setdefault(m.group(1), {'cols': None, 'rows': []})
    pos = 0
    while True:
        m = _INSERT_LINE.search(text, pos)
        if not m:
            break
        h = _INSERT_HEAD.match(text, m.start())
        if not h:
            raise ValueError('INSERT without a column list: dump with --complete-insert')
        cols = [c.strip().strip('`') for c in h.group(2).split(',')]
        rows, pos = _parse_values(text, h.end())
        t = tables.setdefault(h.group(1), {'cols': None, 'rows': []})
        t['cols'] = cols
        for r in rows:
            if len(r) != len(cols):
                raise ValueError(f'{h.group(1)}: row has {len(r)} values for {len(cols)} columns')
            t['rows'].append(dict(zip(cols, r)))
    return tables


# ── SQL output ──────────────────────────────────────────────────────────────

_ESCAPE = {'\\': '\\\\', "'": "\\'", '\0': '\\0', '\n': '\\n', '\r': '\\r', '\x1a': '\\Z'}


def sql_value(v):
    if v is None:
        return 'NULL'
    if isinstance(v, Raw):
        return str(v)
    if isinstance(v, int):
        return str(v)
    return "'" + ''.join(_ESCAPE.get(c, c) for c in v) + "'"


def like(orig, new):
    """New value with the SQL type of the original (number stays a number)."""
    if isinstance(orig, Raw) or isinstance(orig, int):
        return Raw(str(new))
    return str(new)


def ival(v):
    try:
        return int(str(v))
    except (TypeError, ValueError):
        return None


# ── dSIPRouter field formats ────────────────────────────────────────────────

def kv_get(desc, key, sep=',', eq=':'):
    for part in (desc or '').split(sep):
        k, _, v = part.partition(eq)
        if k == key and _:
            return v
    return None


def kv_set(desc, key, value, sep=',', eq=':'):
    parts = (desc or '').split(sep)
    for i, part in enumerate(parts):
        k, _, _v = part.partition(eq)
        if k == key and _:
            parts[i] = f'{k}{eq}{value}'
    return sep.join(parts)


def lb_setid(desc):
    for key in ('lb', 'lb_ext'):
        v = kv_get(desc, key)
        if v is not None and v.isdigit():
            return v
    return None


def is_lcr_sync_list(row):
    return (row.get('description') or '').startswith('lcr_sync:')


# drouting group id classes (gui/settings.py FLT_*, gui/modules/lcr/routes.py)
RANGED_GROUPS = {'lcr': (10000, 19999), 'fwd': (20000, 49999)}
# the whole range the LCR sync clears (gui/modules/lcr/routes.py)
SYNC_GROUPS = (50000, 59999)
OVERRIDE_GROUPS = (60000, 69999)


def group_class(groupid):
    g = ival(groupid)
    if g is None:
        return 'other'
    for name, (lo, hi) in RANGED_GROUPS.items():
        if lo <= g <= hi:
            return name
    if SYNC_GROUPS[0] <= g <= SYNC_GROUPS[1]:
        return 'sync'
    if OVERRIDE_GROUPS[0] <= g <= OVERRIDE_GROUPS[1]:
        return 'override'
    return 'fixed'


_GWLIST_TOKEN = re.compile(r'([^,;]+)|([,;])')


def map_gwlist(gwlist, gwmap, grpmap):
    """Rewrite a dr_rules / dr_gw_lists gwlist ("1,2", "#14", "#3;#4=50").
    Returns (new string, unmapped tokens)."""
    out, missing = [], []
    for tok, sep in _GWLIST_TOKEN.findall(gwlist or ''):
        if sep:
            out.append(sep)
            continue
        t = tok.strip()
        ref, eq, rest = t.partition('=')
        new = grpmap(ref[1:]) if ref.startswith('#') else gwmap(ref)
        if new is None:
            missing.append(t)
            out.append(t)
        else:
            out.append(('#' if ref.startswith('#') else '') + str(new) + (eq + rest if eq else ''))
    return ''.join(out), missing


# ── id spaces ───────────────────────────────────────────────────────────────

class MergeError(Exception):
    pass


class IdSpace:
    """One id namespace. Primary ids map to themselves."""

    def __init__(self, name, primary, offset, rng=None, reserved=()):
        self.name = name
        self.primary = primary
        self.offset = offset
        self.rng = rng
        self.reserved = frozenset(reserved)   # upstream seed ids: never "kept" for a secondary
        self.map = {}          # (host, old str) -> new int
        self.how = {}
        self.used = set()

    def add_primary(self, old):
        o = ival(old)
        if o is None:
            return
        self.map[(self.primary, str(o))] = o
        self.how[(self.primary, str(o))] = 'same'
        self.used.add(o)

    def unify(self, host, old, new):
        self.map[(host, str(ival(old)))] = int(new)
        self.how[(host, str(ival(old)))] = 'unified'

    def assign(self, host, olds):
        """Give fresh ids to secondary olds: keep when free, else remap."""
        olds = sorted({ival(o) for o in olds if ival(o) is not None and (host, str(ival(o))) not in self.map})
        later = []
        for o in olds:
            if o not in self.used and o not in self.reserved:
                self.used.add(o)
                self.map[(host, str(o))] = o
                self.how[(host, str(o))] = 'kept'
            else:
                later.append(o)
        for o in later:
            if self.rng:
                lo, hi = self.rng
                n = max([u for u in self.used if lo <= u <= hi] + [lo - 1]) + 1
                if n > hi:
                    raise MergeError(f'{self.name}: range {lo}-{hi} is full')
            else:
                n = self.offset + o
                if n in self.used or n in self.reserved:
                    raise MergeError(f'{self.name}: {n} (offset + {o}) is taken; use a larger --offset')
            self.used.add(n)
            self.map[(host, str(o))] = n
            self.how[(host, str(o))] = 'remapped'

    def get(self, host, old):
        o = ival(old)
        return None if o is None else self.map.get((host, str(o)))

    def rows(self):
        for (host, old), new in sorted(self.map.items(), key=lambda x: (x[0][0], int(x[0][1]))):
            yield self.name, host, old, new, self.how[(host, old)]


# ── merge ───────────────────────────────────────────────────────────────────

# Output order: parents first. Derived tables use INSERT IGNORE / REPLACE so a
# load into a schema that still has the dSIPRouter triggers stays consistent.
TABLE_ORDER = [
    'address', 'dr_gateways', 'dr_gw_lists', 'dr_rules', 'dr_groups', 'dr_custom_rules',
    'dispatcher', 'dsip_gw2gwgroup', 'dsip_gwgroup2lb', 'dsip_call_settings',
    'dsip_notification', 'dsip_trunk_limits', 'dsip_lcr', 'dsip_hardfwd', 'dsip_failfwd',
    'dsip_maintmode', 'uacreg', 'subscriber', 'domain', 'domain_attrs',
    'dsip_domain_mapping', 'dsip_multidomain_mapping', 'dsip_dnid_enrich_lnp',
    'dialplan', 'trusted', 'htable',
]
INSERT_VERB = {'dsip_gw2gwgroup': 'INSERT IGNORE', 'dsip_gwgroup2lb': 'REPLACE'}
PKEY = {
    'address': ('id',), 'dr_gateways': ('gwid',), 'dr_gw_lists': ('id',), 'dr_rules': ('ruleid',),
    'dr_groups': ('id',), 'dr_custom_rules': ('dr_ruleid',), 'dispatcher': ('id',),
    'dsip_gw2gwgroup': ('gwid', 'gwgroupid'), 'dsip_gwgroup2lb': ('gwgroupid',),
    'dsip_call_settings': ('gwgroupid',), 'dsip_notification': ('gwgroupid', 'type'),
    'dsip_trunk_limits': ('ip',), 'dsip_lcr': ('pattern',), 'dsip_hardfwd': ('dr_ruleid',),
    'dsip_failfwd': ('dr_ruleid',), 'dsip_maintmode': ('ipaddr',), 'uacreg': ('id',),
    'subscriber': ('id',), 'domain': ('id',), 'domain_attrs': ('id',),
    'dsip_domain_mapping': ('id',), 'dsip_multidomain_mapping': ('id',),
    'dsip_dnid_enrich_lnp': ('id',), 'dialplan': ('id',), 'trusted': ('id',), 'htable': ('id',),
}

# Replicated (class B) columns that hold class A ids: table -> [(column, namespace)]
CLASS_B_REFS = {
    'route_filter_config': [('gwid', 'gwid')],
    'route_caller_list': [('gwid', 'gwid')],
    'dsip_lcr_carriers': [('gwgroupid', 'gwgroup')],
    'dsip_complaint_portal_links': [('gwgroupid', 'gwgroup')],
    'dsip_complaint_users': [('gwgroupid', 'gwgroup')],
    'dsip_complaint_reports': [('gwgroupid', 'gwgroup')],
}


class Decisions:
    """Operator decisions (--decisions FILE, JSON). Every key is optional:

    drop_rules          [{"host", "ruleid", "why"}]  rules left out
    map_gwgroups        [{"host": secondary, "gwgroup", "into": primary gwgroup,
                          "order": "secondary_first" | "primary_first"}]
                        the secondary group becomes the primary one; its
                        gateways that have no same-address twin there are
                        added to the primary gwlist in that order
    dissolve_gwgroups   [{"host": secondary, "gwgroup"}]  the group goes away;
                        each gateway becomes the primary gateway with the
                        same type + address; references to the group are
                        dropped (reported)
    drop_gateways       [{"host": primary, "gwid"}]  removed with their address
                        and dispatcher rows and from every gwlist
    prefer_secondary_gateway [{"host": secondary, "gwid"}]  for a unified
                        gateway take the secondary strip/pri_prefix/attrs and
                        dispatcher flags/priority/attrs
    drop_dangling_refs  true: drop rows whose gwid/rule reference does not
                        exist on their own host
    per_node_tables     {"dsip_trunk_limits": {NODE: {"from": [hosts],
                          "cap": N, "set": {trunk: N}}}}  the table is left
                        out of merged.sql; trunk_limits-NODE.sql per node
    note                free text
    """
    KEYS = {'drop_rules', 'map_gwgroups', 'dissolve_gwgroups', 'drop_gateways', 'prefer_secondary_gateway',
            'drop_dangling_refs', 'per_node_tables', 'note'}
    PER_NODE = {'dsip_trunk_limits': ('ip', 'trunk', 'max_calls')}

    def __init__(self, d, primary, secondary):
        bad = set(d) - self.KEYS
        if bad:
            raise MergeError(f'decisions: unknown key(s) {sorted(bad)}')

        def items(key, host=None):
            for e in d.get(key, []):
                if host and e.get('host') != host:
                    raise MergeError(f'decisions: {key} must name host {host}: {e}')
                yield e
        self.drop_rules = {(e['host'], str(e['ruleid'])): e.get('why', '') for e in items('drop_rules')}
        self.map_gwgroups = {str(e['gwgroup']): (str(e['into']), e.get('order', 'primary_first'))
                             for e in items('map_gwgroups', secondary)}
        for _, order in self.map_gwgroups.values():
            if order not in ('primary_first', 'secondary_first'):
                raise MergeError(f'decisions: order {order!r}')
        self.dissolve = {str(e['gwgroup']) for e in items('dissolve_gwgroups', secondary)}
        self.drop_pgw = {str(e['gwid']) for e in items('drop_gateways', primary)}
        self.prefer_sgw = {str(e['gwid']) for e in items('prefer_secondary_gateway', secondary)}
        self.drop_dangling = bool(d.get('drop_dangling_refs'))
        self.per_node = d.get('per_node_tables', {})
        for t in self.per_node:
            if t not in self.PER_NODE:
                raise MergeError(f'decisions: per_node_tables supports {sorted(self.PER_NODE)}, not {t}')


def _disp_gwid(r):
    m = re.search(r'(^|;)gwid=(\d+)', r.get('description') or '')
    return m.group(2) if m else None


def _sortkey(v):
    i = ival(v)
    return (0, i, '') if i is not None else (1, 0, str(v))


# Upstream seed files: namespace -> (csv, separator, id column, content column, table, table id col, table content col)
UPSTREAM_SEEDS = {
    'gwid': ('dr_gateways.csv', ';', 0, 2, 'dr_gateways', 'gwid', 'address'),
    'gwgroup': ('dr_gw_lists.csv', ';', 0, 2, 'dr_gw_lists', 'id', 'description'),
    'address': ('address.csv', ';', 0, 2, 'address', 'id', 'ip_addr'),
    'dispatcher': ('dispatcher.csv', ',', 0, 2, 'dispatcher', 'id', 'destination'),
    'ruleid': ('dr_rules.csv', ';', 0, 7, 'dr_rules', 'ruleid', 'description'),
    # setids are only reserved (no row to compare): seed groups keep theirs by following the group
    'setid': ('dispatcher.csv', ',', 1, 1, None, None, None),
}


def load_upstream_seeds(directory):
    """{namespace: {id: seed content}} from upstream's kamailio/defaults csv files."""
    seeds = {}
    if not directory:
        return seeds
    missing = [f for f, *_r in UPSTREAM_SEEDS.values() if not os.path.exists(os.path.join(directory, f))]
    if missing:
        raise MergeError(f'upstream defaults: {directory} lacks {sorted(set(missing))} '
                         '(use --upstream-defaults "" to merge without reserving upstream ids)')
    for ns, (fname, sep, ic, cc, *_rest) in UPSTREAM_SEEDS.items():
        path = os.path.join(directory, fname)
        with open(path, encoding='utf-8') as f:
            for line in f:
                parts = line.rstrip('\n').split(sep)
                if len(parts) > max(ic, cc) and parts[ic].strip().isdigit():
                    seeds.setdefault(ns, {})[int(parts[ic])] = parts[cc].strip()
    return seeds


def _uri_host(v):
    """Host part of 'sip:h:port;params', 'h:port' or 'h' (lower case)."""
    v = re.sub(r'^sips?:', '', (v or '').strip().lower()).split(';', 1)[0]
    if v.startswith('['):
        return v.split(']', 1)[0] + ']'
    return v.rsplit(':', 1)[0] if v.count(':') == 1 else v


def _seed_matches(ns, seed, value):
    """Is a row with this content the upstream seed row? Groups and rules are the seed
    when they carry its name (members and targets are operator settings); gateways,
    address and dispatcher rows when they point at the same host."""
    value = '' if value is None else str(value)
    if ns in ('gwgroup', 'ruleid'):
        name = kv_get(seed, 'name')
        return name is not None and name == kv_get(value, 'name')
    return bool(_uri_host(seed)) and _uri_host(seed) == _uri_host(value)


class Merger:
    def __init__(self, primary, pdata, secondary, sdata, offset=100000, decisions=None, upstream=None):
        self.P, self.S = primary, secondary
        self.data = {primary: pdata, secondary: sdata}
        self.offset = offset
        self.conflicts = []
        self.out = {}
        self.columns = {}
        self.dec = Decisions(decisions or {}, primary, secondary)
        self.present = sorted(t for t in TABLE_ORDER if (t in pdata or t in sdata) and t not in self.dec.per_node)
        self.extra_members = {}     # primary gwgroup -> (order, [secondary gwids])
        self.dropped_sgw = set()
        self.dropped_paddr = set()
        self.dissolved_setids = set()
        for t in self.present:
            cols = (pdata.get(t) or {}).get('cols') or (sdata.get(t) or {}).get('cols')
            self.columns[t] = cols
        self.upstream = upstream or {}
        reserved = {}
        for ns, seeds in self.upstream.items():
            # a secondary row that is the seed row itself may keep its seed id
            table, idcol, col = UPSTREAM_SEEDS[ns][4:]
            if table is None:
                reserved[ns] = set(seeds)
                continue
            same = {ival(r.get(idcol)) for r in (sdata.get(table) or {}).get('rows') or []
                    if ival(r.get(idcol)) in seeds and _seed_matches(ns, seeds[ival(r.get(idcol))], r.get(col))}
            reserved[ns] = set(seeds) - same
        self.ns = {name: IdSpace(name, primary, offset, rng, reserved.get(name, ())) for name, rng in (
            ('gwid', None), ('gwgroup', None), ('address', None), ('dispatcher', None),
            ('setid', None), ('ruleid', None), ('drgroup_lcr', RANGED_GROUPS['lcr']),
            ('drgroup_fwd', RANGED_GROUPS['fwd']), ('htable', None), ('uacreg', None),
            ('subscriber', None), ('domain', None), ('domain_attrs', None), ('dr_groups', None),
            ('dsip_domain_mapping', None), ('dsip_multidomain_mapping', None),
            ('dsip_dnid_enrich_lnp', None), ('dialplan', None), ('trusted', None))}

    # helpers
    def rows(self, host, table):
        return (self.data[host].get(table) or {}).get('rows') or []

    def conflict(self, severity, kind, table, host, key, action, detail=''):
        self.conflicts.append((severity, kind, table, host, str(key), action, detail))

    def emit(self, table, row):
        self.out.setdefault(table, []).append(row)

    def gwmap(self, host):
        return lambda old: self.ns['gwid'].get(host, old)

    def grpmap(self, host):
        return lambda old: self.ns['gwgroup'].get(host, old)

    def drgroup(self, host, groupid):
        """New dr_rules group id (str) for a secondary group id, or None."""
        if host == self.P:
            return str(groupid)
        cls = group_class(groupid)
        if cls in RANGED_GROUPS:
            n = self.ns['drgroup_' + cls].get(host, groupid)
            return None if n is None else str(n)
        if cls == 'override':
            g = self.ns['gwgroup'].get(host, ival(groupid) - OVERRIDE_GROUPS[0])
            return None if g is None else str(OVERRIDE_GROUPS[0] + g)
        if cls == 'sync':
            return None
        return str(groupid)

    # ── gateway groups and gateways ──────────────────────────────────────
    def _groups(self, host):
        gws = {str(r['gwid']): r for r in self.rows(host, 'dr_gateways')}
        out = {}
        for r in self.rows(host, 'dr_gw_lists'):
            if is_lcr_sync_list(r):
                continue
            members = [m for m in (r['gwlist'] or '').split(',') if m]
            sig = frozenset((gws[m]['type'], gws[m]['address']) for m in members if m in gws)
            out[str(r['id'])] = {'row': r, 'members': members, 'sig': sig,
                                 'type': kv_get(r['description'], 'type'),
                                 'name': kv_get(r['description'], 'name')}
        return out, gws

    def merge_gateways(self):
        P, S = self.P, self.S
        gns, wns = self.ns['gwgroup'], self.ns['gwid']
        for r in self.rows(P, 'dr_gw_lists'):
            gns.add_primary(r['id'])
        for r in self.rows(P, 'dr_gateways'):
            wns.add_primary(r['gwid'])
        pg, pgw = self._groups(P)
        sg, sgw = self._groups(S)

        # secondary lcr_sync lists are regenerated by the sync job on the writer
        for r in self.rows(S, 'dr_gw_lists'):
            if is_lcr_sync_list(r):
                self.conflict('info', 'lcr-sync-list-dropped', 'dr_gw_lists', S, r['id'], 'omitted',
                              'regenerated by the LCR sync on the writer')

        dec = self.dec
        for gw in sorted(dec.drop_pgw, key=int):
            if gw not in pgw:
                raise MergeError(f'decisions: {P} has no gateway {gw}')
            self.conflict('decided', 'gateway-dropped', 'dr_gateways', P, gw, 'omitted',
                          f'{pgw[gw]["address"]} removed from every gwlist')
        live = {m: r for m, r in pgw.items() if m not in dec.drop_pgw}
        for gid, (into, order) in sorted(dec.map_gwgroups.items(), key=lambda x: int(x[0])):
            if gid not in sg or into not in pg:
                raise MergeError(f'decisions: map_gwgroups {S} {gid} -> {P} {into}: group missing')
            gns.unify(S, gid, into)
            pmem = {(live[m]['type'], live[m]['address']): m for m in pg[into]['members'] if m in live}
            extra = []
            for m in sg[gid]['members']:
                pm = pmem.get((sgw[m]['type'], sgw[m]['address'])) if m in sgw else None
                if pm is not None:
                    wns.unify(S, m, pm)
                    self._compare_gw(sgw[m], pgw[pm])
                elif m in sgw:
                    extra.append(m)
            self.extra_members[into] = (order, extra)
            self.conflict('decided', 'gwgroup-mapped', 'dr_gw_lists', S, gid, 'unified',
                          f'into {into} ({order}); gateways added: {",".join(extra) or "none"}')
        for gid in sorted(dec.dissolve, key=int):
            if gid not in sg:
                raise MergeError(f'decisions: {S} has no gateway group {gid}')
            for m in sg[gid]['members']:
                twins = sorted((x for x, r in live.items() if m in sgw and
                                (r['type'], r['address']) == (sgw[m]['type'], sgw[m]['address'])), key=int)
                if twins:
                    wns.unify(S, m, twins[0])
                    self._compare_gw(sgw[m], pgw[twins[0]])
                    self.conflict('decided', 'gwgroup-dissolved', 'dr_gw_lists', S, gid, 'omitted',
                                  f'gateway {m} -> {P} gateway {twins[0]} (group '
                                  f'{kv_get(pgw[twins[0]]["description"], "gwgroup")})')
                else:
                    self.dropped_sgw.add(m)
                    self.conflict('decided', 'gateway-dropped', 'dr_gateways', S, m, 'omitted',
                                  f'in dissolved group {gid} and not on {P}')

        decided = set(dec.map_gwgroups) | dec.dissolve
        by_sig = collections.defaultdict(list)
        for gid, g in pg.items():
            if g['sig']:
                by_sig[(g['type'], g['sig'])].append(gid)
        for gid in sorted(sg, key=int):
            if gid in decided:
                continue
            g = sg[gid]
            match = sorted(by_sig.get((g['type'], g['sig']), []), key=int)
            if g['sig'] and match and len(g['members']) == len(pg[match[0]]['members']):
                gns.unify(S, gid, match[0])
                p = pg[match[0]]
                if g['name'] != p['name']:
                    self.conflict('info', 'gwgroup-name-differs', 'dr_gw_lists', S, gid, 'primary-kept',
                                  f'unified with {match[0]}')
                # pair member gateways by (type, address)
                pmem = {(pgw[m]['type'], pgw[m]['address']): m for m in p['members'] if m in pgw}
                for m in g['members']:
                    if m in sgw:
                        pm = pmem.get((sgw[m]['type'], sgw[m]['address']))
                        if pm is not None:
                            wns.unify(S, m, pm)
                            self._compare_gw(sgw[m], pgw[pm])
        gns.assign(S, [gid for gid in sg if gns.get(S, gid) is None and gid not in dec.dissolve])
        wns.assign(S, [g for g in sgw if wns.get(S, g) is None and g not in self.dropped_sgw])
        self.dropped_paddr = {kv_get(pgw[g]['description'], 'addr_id') for g in dec.drop_pgw} - {None, ''}
        self.prefer_pgw = {str(wns.get(S, g)) for g in dec.prefer_sgw if wns.get(S, g) is not None}

        # same carrier/PBX defined under different groups
        for gid in sorted(sg, key=int):
            if gns.how.get((S, gid)) == 'unified' or gid in decided:
                continue
            g = sg[gid]
            for pid in sorted(pg, key=int):
                p = pg[pid]
                if p['type'] == g['type'] and p['name'] and p['name'] == g['name']:
                    self.conflict('operator', 'duplicate-gwgroup-same-name', 'dr_gw_lists', S, gid, 'both-kept',
                                  f'same name and type as primary group {pid} but different gateways; '
                                  f'merged ids {pid} and {gns.get(S, gid)}')
                elif g['sig'] & p['sig']:
                    self.conflict('operator', 'gwgroup-shares-gateways', 'dr_gw_lists', S, gid, 'both-kept',
                                  f'shares {len(g["sig"] & p["sig"])} gateway(s) with primary group {pid}; '
                                  f'merged ids {pid} and {gns.get(S, gid)}')

        # same host:port used as carrier on one side and PBX on the other
        ptypes = collections.defaultdict(set)
        for r in pgw.values():
            ptypes[r['address']].add(str(r['type']))
        for gwid in sorted(sgw, key=int):
            r = sgw[gwid]
            other = ptypes.get(r['address'], set()) - {str(r['type'])}
            if other:
                self.conflict('operator', 'gateway-role-differs', 'dr_gateways', S, gwid, 'both-kept',
                              f'type {r["type"]} here, type {",".join(sorted(other))} on {self.P}')

    def _compare_gw(self, s, p):
        diffs = [c for c in ('strip', 'pri_prefix') if str(s[c]) != str(p[c])]
        if (s['attrs'] or '').split(',')[2:] != (p['attrs'] or '').split(',')[2:]:
            diffs.append('attrs')
        if diffs and str(s['gwid']) in self.dec.prefer_sgw:
            self.conflict('decided', 'gateway-fields-from-secondary', 'dr_gateways', self.S, s['gwid'],
                          'secondary-kept', f'unified with gwid {p["gwid"]}; {",".join(diffs)} from {self.S}')
        elif diffs:
            self.conflict('operator', 'gateway-fields-differ', 'dr_gateways', self.S, s['gwid'], 'primary-kept',
                          f'unified with gwid {p["gwid"]}; differs in {",".join(diffs)}')

    # ── address ──────────────────────────────────────────────────────────
    def merge_address(self):
        P, S = self.P, self.S
        ans = self.ns['address']
        prow = [r for r in self.rows(P, 'address') if str(r['id']) not in self.dropped_paddr]
        for r in self.rows(P, 'address'):
            ans.add_primary(r['id'])
        for a in sorted(self.dropped_paddr, key=int):
            self.conflict('decided', 'address-dropped', 'address', P, a, 'omitted', 'its gateway was dropped')
        psig = {}
        pip = collections.defaultdict(list)
        for r in sorted(prow, key=lambda r: int(r['id'])):
            psig.setdefault(self._addr_sig(P, r), r['id'])
            pip[(r['ip_addr'], str(r['mask']))].append(r)
        omit = set()
        for r in sorted(self.rows(S, 'address'), key=lambda r: int(r['id'])):
            if kv_get(r['tag'], 'gwgroup') in self.dec.dissolve:
                omit.add(str(r['id']))
                self.conflict('decided', 'ref-to-dissolved-group', 'address', S, r['id'], 'omitted',
                              f'gwgroup:{kv_get(r["tag"], "gwgroup")}')
                continue
            sig = self._addr_sig(S, r)
            if sig in psig:
                ans.unify(S, r['id'], psig[sig])
                continue
            same_ip = pip.get((r['ip_addr'], str(r['mask'])), [])
            roles = {str(x['grp']) for x in same_ip} - {str(r['grp'])}
            if roles:
                omit.add(str(r['id']))
                self.conflict('operator', 'address-role-differs', 'address', S, r['id'], 'omitted',
                              f'{r["ip_addr"]}/{r["mask"]} is grp {r["grp"]} here, grp {",".join(sorted(roles))} on {P}')
            elif same_ip:
                self.conflict('operator', 'address-in-two-gwgroups', 'address', S, r['id'], 'both-kept',
                              f'{r["ip_addr"]}/{r["mask"]} grp {r["grp"]}: gwgroup {sig[4]} (merged) here, '
                              f'gwgroup {",".join(sorted({str(kv_get(x["tag"], "gwgroup")) for x in same_ip}))} on {P}')
        ans.assign(S, [r['id'] for r in self.rows(S, 'address')
                       if ans.get(S, r['id']) is None and str(r['id']) not in omit])
        for r in prow:
            self.emit('address', dict(r))
        for r in self.rows(S, 'address'):
            if ans.how.get((S, str(r['id']))) in ('kept', 'remapped'):
                n = dict(r)
                n['id'] = like(r['id'], ans.get(S, r['id']))
                n['tag'] = self._map_tag(S, r['tag'], 'address', r['id'])
                self.emit('address', n)

    def _addr_sig(self, host, r):
        g = kv_get(r['tag'], 'gwgroup')
        if host != self.P and g not in (None, '', '0'):
            g = self.ns['gwgroup'].get(host, g)
        return (str(r['grp']), r['ip_addr'], str(r['mask']), str(r['port']), str(g))

    def _map_tag(self, host, tag, table, key):
        g = kv_get(tag, 'gwgroup')
        if not g or not g.isdigit() or g == '0':
            return tag
        n = self.ns['gwgroup'].get(host, g)
        if n is None:
            self.conflict('info', 'dangling-gwgroup-ref', table, host, key, 'unchanged', f'gwgroup:{g}')
            return tag
        return kv_set(tag, 'gwgroup', n)

    # ── emit groups and gateways (after setids are known) ───────────────
    def merge_setids(self):
        """dispatcher setids: follow the gateway group (setid == gwgroupid)."""
        P, S = self.P, self.S
        sns = self.ns['setid']
        for r in self.rows(P, 'dispatcher'):
            sns.add_primary(r['setid'])
        for r in self.rows(P, 'dsip_gwgroup2lb'):
            sns.add_primary(r['setid'])
        for r in self.rows(P, 'dr_gw_lists'):
            if lb_setid(r['description']):
                sns.add_primary(lb_setid(r['description']))
        plb = {str(r['id']): lb_setid(r['description']) for r in self.rows(P, 'dr_gw_lists')}
        slb = {}
        for r in self.rows(S, 'dr_gw_lists'):
            if lb_setid(r['description']):
                slb[str(r['id'])] = lb_setid(r['description'])
        for r in self.rows(S, 'dsip_gwgroup2lb'):
            slb.setdefault(str(r['gwgroupid']), str(r['setid']))
        for gid, setid in sorted(slb.items(), key=lambda x: int(x[0])):
            if gid in self.dec.dissolve:
                self.dissolved_setids.add(setid)
                continue
            ng = self.ns['gwgroup'].get(S, gid)
            if ng is None:
                continue
            how = self.ns['gwgroup'].how[(S, str(ival(gid)))]
            if how == 'unified' and plb.get(str(ng)):
                target = int(plb[str(ng)])
            elif setid == gid:
                target = ng
            else:
                continue
            if sns.get(S, setid) is not None:
                continue
            if target in sns.used and how != 'unified':
                continue        # taken: let the generic rule pick
            sns.map[(S, str(ival(setid)))] = target
            sns.how[(S, str(ival(setid)))] = 'unified' if how == 'unified' else 'follows-gwgroup'
            sns.used.add(target)
        olds = [r['setid'] for r in self.rows(S, 'dispatcher')] + list(slb.values())
        sns.assign(S, [o for o in olds if sns.get(S, o) is None and str(o) not in self.dissolved_setids])

    def emit_groups_and_gateways(self):
        P, S = self.P, self.S
        dec = self.dec
        sync_changed = 0
        for r in self.rows(P, 'dr_gw_lists'):
            n = dict(r)
            members = [m for m in (r['gwlist'] or '').split(',') if m and m not in dec.drop_pgw]
            if str(r['id']) in self.extra_members:
                order, extra = self.extra_members[str(r['id'])]
                extra = [str(self.ns['gwid'].get(S, m)) for m in extra]
                members = extra + members if order == 'secondary_first' else members + extra
            members = list(dict.fromkeys(members))
            if ','.join(members) != (r['gwlist'] or ''):
                n['gwlist'] = ','.join(members)
                if is_lcr_sync_list(r):
                    sync_changed += 1
                else:
                    self.conflict('decided', 'gwlist-changed', 'dr_gw_lists', P, r['id'], 'rewritten',
                                  f'{r["gwlist"]} -> {n["gwlist"]}')
            self.emit('dr_gw_lists', n)
        if sync_changed:
            self.conflict('decided', 'gwlist-changed', 'dr_gw_lists', P, 'lcr_sync', 'rewritten',
                          f'{sync_changed} lcr_sync lists lost dropped gateways')
        for r in self.rows(P, 'dr_gateways'):
            if str(r['gwid']) in dec.drop_pgw:
                continue
            n = dict(r)
            if str(r['gwid']) in self.prefer_pgw:
                s = next(x for x in self.rows(S, 'dr_gateways')
                         if str(self.ns['gwid'].get(S, x['gwid'])) == str(r['gwid']) and
                         str(x['gwid']) in dec.prefer_sgw)
                for c in ('strip', 'pri_prefix'):
                    n[c] = s[c]
                n['attrs'] = ','.join([str(r['gwid']), str(r['type'])] + (s['attrs'] or '').split(',')[2:])
            self.emit('dr_gateways', n)
        for r in self.rows(S, 'dr_gw_lists'):
            if (is_lcr_sync_list(r) or self.ns['gwgroup'].how.get((S, str(r['id']))) == 'unified'
                    or str(r['id']) in dec.dissolve):
                continue
            n = dict(r)
            n['id'] = like(r['id'], self.ns['gwgroup'].get(S, r['id']))
            n['gwlist'], missing = map_gwlist(r['gwlist'], self.gwmap(S), self.grpmap(S))
            for m in missing:
                self.conflict('info', 'dangling-gwid-ref', 'dr_gw_lists', S, r['id'], 'unchanged', m)
            sid = lb_setid(r['description'])
            if sid:
                key = 'lb' if kv_get(r['description'], 'lb') == sid else 'lb_ext'
                n['description'] = kv_set(r['description'], key, self.ns['setid'].get(S, sid))
            self.emit('dr_gw_lists', n)
        for r in self.rows(S, 'dr_gateways'):
            if self.ns['gwid'].how.get((S, str(r['gwid']))) == 'unified' or str(r['gwid']) in self.dropped_sgw:
                continue
            n = dict(r)
            new = self.ns['gwid'].get(S, r['gwid'])
            n['gwid'] = like(r['gwid'], new)
            attrs = (r['attrs'] or '').split(',')
            if attrs and attrs[0] == str(r['gwid']):
                attrs[0] = str(new)
                n['attrs'] = ','.join(attrs)
            desc = self._map_tag(S, r['description'], 'dr_gateways', r['gwid'])
            for key in ('addr_id', 'addr_1d'):
                a = kv_get(desc, key)
                if a not in (None, ''):
                    na = self.ns['address'].get(S, a)
                    if na is None:
                        self.conflict('info', 'dangling-address-ref', 'dr_gateways', S, r['gwid'], 'unchanged',
                                      f'{key}:{a}')
                    else:
                        desc = kv_set(desc, key, na)
            n['description'] = desc
            self.emit('dr_gateways', n)

    # ── dispatcher ───────────────────────────────────────────────────────
    def _disp_desc(self, host, desc, key):
        m = re.search(r'(^|;)gwid=(\d+)', desc or '')
        if not m or host == self.P:
            return desc
        new = self.ns['gwid'].get(host, m.group(2))
        if new is None:
            self.conflict('info', 'dangling-gwid-ref', 'dispatcher', host, key, 'unchanged', f'gwid={m.group(2)}')
            return desc
        return desc[:m.start(2)] + str(new) + desc[m.end(2):]

    def merge_dispatcher(self):
        P, S = self.P, self.S
        dns = self.ns['dispatcher']
        psig = {}
        dec = self.dec
        sgws = {str(x['gwid']) for x in self.rows(S, 'dr_gateways')}
        for r in sorted(self.rows(P, 'dispatcher'), key=lambda r: int(r['id'])):
            dns.add_primary(r['id'])
            g = _disp_gwid(r)
            if g in dec.drop_pgw:
                self.conflict('decided', 'dispatcher-dropped', 'dispatcher', P, r['id'], 'omitted',
                              f'gateway {g} was dropped')
                continue
            n = dict(r)
            psig.setdefault(self._disp_sig(r), n)
            self.emit('dispatcher', n)
        new_rows = []
        for r in sorted(self.rows(S, 'dispatcher'), key=lambda r: int(r['id'])):
            g = _disp_gwid(r)
            if str(r['setid']) in self.dissolved_setids or g in self.dropped_sgw:
                self.conflict('decided', 'ref-to-dissolved-group', 'dispatcher', S, r['id'], 'omitted',
                              f'setid {r["setid"]}')
                continue
            if dec.drop_dangling and g is not None and g not in sgws:
                self.conflict('decided', 'dangling-ref-dropped', 'dispatcher', S, r['id'], 'omitted',
                              f'gwid={g} does not exist on {S}')
                continue
            n = dict(r)
            n['setid'] = like(r['setid'], self.ns['setid'].get(S, r['setid']))
            n['description'] = self._disp_desc(S, r['description'], r['id'])
            sig = self._disp_sig(n)
            if sig in psig:
                p = psig[sig]
                dns.unify(S, r['id'], p['id'])
                diff = [c for c in ('flags', 'priority', 'attrs') if str(p[c]) != str(n[c])]
                if diff and _disp_gwid(n) in self.prefer_pgw:
                    for c in diff:
                        p[c] = n[c]
                    self.conflict('decided', 'dispatcher-fields-from-secondary', 'dispatcher', S, r['id'],
                                  'secondary-kept', f'unified with id {p["id"]}; {",".join(diff)} from {S}')
                elif diff:
                    self.conflict('operator', 'value-differs', 'dispatcher', S, r['id'], 'primary-kept',
                                  f'unified with id {p["id"]}; ' + '; '.join(f'{c} {n[c]} here vs {p[c]}' for c in diff))
            else:
                new_rows.append((r, n))
        dns.assign(S, [r['id'] for r, _ in new_rows])
        for r, n in new_rows:
            n['id'] = like(r['id'], dns.get(S, r['id']))
            self.emit('dispatcher', n)

    @staticmethod
    def _disp_sig(r):
        return (str(r['setid']), r['destination'])

    # ── drouting rules ───────────────────────────────────────────────────
    def _rule_body(self, host, r, groupid):
        gwl, missing = (r['gwlist'], []) if host == self.P else map_gwlist(r['gwlist'], self.gwmap(host), self.grpmap(host))
        return (str(groupid), r['prefix'], r['timerec'], str(r['priority']), r['routeid'], gwl), missing

    def merge_rules(self):
        P, S = self.P, self.S
        rns = self.ns['ruleid']
        dec = self.dec
        prules = []
        for r in sorted(self.rows(P, 'dr_rules'), key=lambda r: int(r['ruleid'])):
            rns.add_primary(r['ruleid'])
            if (P, str(r['ruleid'])) in dec.drop_rules:
                self.conflict('decided', 'rule-dropped', 'dr_rules', P, r['ruleid'], 'omitted',
                              dec.drop_rules[(P, str(r['ruleid']))])
                continue
            n = dict(r)
            if dec.drop_pgw and not (r['gwlist'] or '').startswith('#'):
                toks = [t for t in re.split(r'[,;]', r['gwlist'] or '') if t.split('=')[0] not in dec.drop_pgw]
                if ','.join(toks) != r['gwlist']:
                    if not toks:
                        self.conflict('decided', 'rule-dropped', 'dr_rules', P, r['ruleid'], 'omitted',
                                      'all its gateways were dropped')
                        continue
                    n['gwlist'] = ','.join(toks)
                    self.conflict('decided', 'gwlist-changed', 'dr_rules', P, r['ruleid'], 'rewritten',
                                  f'{r["gwlist"]} -> {n["gwlist"]}')
            prules.append(n)
            self.emit('dr_rules', n)
        pgroups = collections.defaultdict(list)
        for r in prules:
            pgroups[str(r['groupid'])].append(r)
        for cls in RANGED_GROUPS:
            for g in pgroups:
                if group_class(g) == cls:
                    self.ns['drgroup_' + cls].add_primary(g)
        # also reserve ranged group ids the primary uses outside dr_rules
        for t, col in (('dsip_lcr', 'dr_groupid'), ('dsip_hardfwd', 'dr_groupid'), ('dsip_failfwd', 'dr_groupid'),
                       ('dr_groups', 'groupid')):
            for r in self.rows(P, t):
                cls = group_class(r[col])
                if cls in RANGED_GROUPS:
                    self.ns['drgroup_' + cls].add_primary(r[col])
        pbody = {}
        for r in prules:
            pbody.setdefault(self._rule_body(P, r, r['groupid'])[0], r['ruleid'])

        srules = []
        for r in sorted(self.rows(S, 'dr_rules'), key=lambda r: int(r['ruleid'])):
            if (S, str(r['ruleid'])) in dec.drop_rules:
                self.conflict('decided', 'rule-dropped', 'dr_rules', S, r['ruleid'], 'omitted',
                              f'group {r["groupid"]} prefix {r["prefix"]!r} -> {r["gwlist"]}: '
                              + dec.drop_rules[(S, str(r['ruleid']))])
            else:
                srules.append(r)
        sgroups = collections.defaultdict(list)
        for r in srules:
            sgroups[str(r['groupid'])].append(r)

        # ranged groups (LCR, forward): a group is unified only as a whole
        for cls in RANGED_GROUPS:
            space = self.ns['drgroup_' + cls]
            fresh = []
            for g in sorted((g for g in sgroups if group_class(g) == cls), key=int):
                srows = sgroups[g]
                body = sorted(self._rule_body(S, r, g)[0] for r in srows)
                pb = sorted(self._rule_body(P, r, g)[0] for r in pgroups.get(g, []))
                if g in pgroups and body == pb:
                    space.unify(S, g, g)
                else:
                    fresh.append(g)
            extra = set()
            for t, col in (('dsip_lcr', 'dr_groupid'), ('dsip_hardfwd', 'dr_groupid'),
                           ('dsip_failfwd', 'dr_groupid'), ('dr_groups', 'groupid')):
                for r in self.rows(S, t):
                    if group_class(r[col]) == cls and space.get(S, r[col]) is None and str(r[col]) not in sgroups:
                        extra.add(str(r[col]))
            space.assign(S, fresh + sorted(extra, key=int))
            for g in fresh:
                if space.how[(S, str(int(g)))] == 'remapped':
                    self.conflict('auto', 'drgroup-renumbered', 'dr_rules', S, g, 'remapped',
                                  f'group id taken on {P} by different rules; now {space.get(S, g)}')

        new_rules = []
        for r in srules:
            g = str(r['groupid'])
            cls = group_class(g)
            refs = {t.split('=')[0].strip()[1:] for t in re.split(r'[,;]', r['gwlist'] or '')
                    if t.strip().startswith('#')}
            if refs & dec.dissolve:
                self.conflict('decided', 'ref-to-dissolved-group', 'dr_rules', S, r['ruleid'], 'omitted',
                              f'group {g} prefix {r["prefix"]!r} -> {r["gwlist"]}')
                continue
            if cls == 'sync':
                self.conflict('info', 'lcr-sync-rule-dropped', 'dr_rules', S, r['ruleid'], 'omitted',
                              'regenerated by the LCR sync on the writer')
                continue
            ng = self.drgroup(S, g)
            if ng is None:
                self.conflict('info', 'dangling-gwgroup-ref', 'dr_rules', S, r['ruleid'], 'omitted',
                              f'override group {g} has no gateway group')
                continue
            body, missing = self._rule_body(S, r, ng)
            for m in missing:
                self.conflict('info', 'dangling-gwlist-ref', 'dr_rules', S, r['ruleid'], 'unchanged', m)
            if body in pbody:
                rns.unify(S, r['ruleid'], pbody[body])
                continue
            if cls not in RANGED_GROUPS:
                clash = [p for p in pgroups.get(ng, []) if p['prefix'] == r['prefix'] and p['timerec'] == r['timerec']]
                if clash:
                    self.conflict('operator', 'rule-prefix-overlap', 'dr_rules', S, r['ruleid'], 'omitted',
                                  f'group {ng} prefix {r["prefix"]!r}: gwlist {body[5]} here, '
                                  f'{",".join(p["gwlist"] for p in clash)} on {P} (ruleid '
                                  f'{",".join(str(p["ruleid"]) for p in clash)})')
                    continue
            n = dict(r)
            n['groupid'] = like(r['groupid'], ng)
            n['gwlist'] = body[5]
            new_rules.append((r, n))
        rns.assign(S, [r['ruleid'] for r, _ in new_rules])
        for r, n in new_rules:
            n['ruleid'] = like(r['ruleid'], rns.get(S, r['ruleid']))
            self.emit('dr_rules', n)

    def _group_rules(self, ng):
        """Rules of merged group ng as a comparable body list."""
        return sorted((r['prefix'], r['timerec'], str(r['priority']), r['routeid'], r['gwlist'])
                      for r in self.out.get('dr_rules', []) if str(r['groupid']) == str(ng))

    # ── keyed tables ─────────────────────────────────────────────────────
    def merge_keyed(self, table, keyfn, mapfn, compare_cols=None, omit_on_conflict=False):
        """Union of rows by a natural key. mapfn(row) returns the mapped
        secondary row or None (dropped). On a key clash with different values
        the primary row stays, or none when omit_on_conflict."""
        P, S = self.P, self.S
        seen = {}
        for r in self.rows(P, table):
            seen[keyfn(r)] = r
            self.emit(table, dict(r))
        for r in self.rows(S, table):
            n = mapfn(r)
            if n is None:
                continue
            k = keyfn(n)
            if k not in seen:
                seen[k] = n
                self.emit(table, n)
                continue
            p = seen[k]
            cols = compare_cols or [c for c in n if c not in PKEY.get(table, ())]
            diff = [c for c in cols if str(p.get(c)) != str(n.get(c))]
            if not diff:
                continue
            self.conflict('operator', 'value-differs', table, S, '|'.join(map(str, k)),
                          'omitted' if omit_on_conflict else 'primary-kept',
                          'columns ' + ','.join(diff) + ': ' + '; '.join(
                              f'{c} {n.get(c)!s} here vs {p.get(c)!s}' for c in diff
                              if c not in SECRET_COLUMNS))

    def _map_gwgroup_col(self, table, col, drop_missing=True):
        def f(r):
            n = dict(r)
            if r.get(col) in (None, ''):
                return n
            if str(r[col]) in self.dec.dissolve:
                self.conflict('decided', 'ref-to-dissolved-group', table, self.S, r[col], 'omitted', f'{col}={r[col]}')
                return None
            g = self.ns['gwgroup'].get(self.S, r[col])
            if g is None:
                self.conflict('info', 'dangling-gwgroup-ref', table, self.S, r[col],
                              'omitted' if drop_missing else 'unchanged', f'{col}={r[col]}')
                return None if drop_missing else n
            n[col] = like(r[col], g)
            return n
        return f

    def merge_small_tables(self):
        P, S = self.P, self.S
        self.merge_keyed('dsip_call_settings', lambda r: (str(r['gwgroupid']),),
                         self._map_gwgroup_col('dsip_call_settings', 'gwgroupid'))
        self.merge_keyed('dsip_notification', lambda r: (str(r['gwgroupid']), str(r['type'])),
                         self._map_gwgroup_col('dsip_notification', 'gwgroupid'),
                         compare_cols=['method', 'value'])
        # per-host share of a carrier limit (HA_PLAN 2.1): a difference is for the operator
        if 'dsip_trunk_limits' not in self.dec.per_node:
            self.merge_keyed('dsip_trunk_limits', lambda r: (r['ip'],), dict,
                             compare_cols=['trunk', 'max_calls'])

        # dsip_gwgroup2lb: secondary rows follow group + setid maps
        def lb(r):
            n = self._map_gwgroup_col('dsip_gwgroup2lb', 'gwgroupid')(r)
            if n is None:
                return None
            s = self.ns['setid'].get(S, r['setid'])
            n['setid'] = like(r['setid'], s if s is not None else r['setid'])
            return n
        self.merge_keyed('dsip_gwgroup2lb', lambda r: (str(r['gwgroupid']),), lb,
                         compare_cols=['setid', 'enabled'])

        # dsip_lcr: pattern -> dr_groupid
        def lcr(r):
            if r.get('from_prefix') == 'lcr_sync' or group_class(r['dr_groupid']) == 'sync':
                self.conflict('info', 'lcr-sync-row-dropped', 'dsip_lcr', S, r['pattern'], 'omitted',
                              'regenerated by the LCR sync on the writer')
                return None
            n = dict(r)
            g = self.drgroup(S, r['dr_groupid'])
            if g is None:
                self.conflict('info', 'dangling-drgroup-ref', 'dsip_lcr', S, r['pattern'], 'omitted',
                              f'dr_groupid {r["dr_groupid"]}')
                return None
            n['dr_groupid'] = like(r['dr_groupid'], g)
            return n
        self._merge_by_group_content('dsip_lcr', lambda r: (r['pattern'],), lcr, 'dr_groupid')

        # forward tables: dr_ruleid + dr_groupid
        for t in ('dsip_hardfwd', 'dsip_failfwd'):
            def fwd(r, t=t):
                n = dict(r)
                rid = self.ns['ruleid'].get(S, r['dr_ruleid'])
                if rid is None and str(r['dr_ruleid']) not in {str(x['ruleid']) for x in self.rows(S, 'dr_rules')}:
                    self.conflict('decided' if self.dec.drop_dangling else 'info',
                                  'dangling-rule-ref', t, S, r['dr_ruleid'], 'omitted',
                                  f'no dr_rules row {r["dr_ruleid"]} on {S}: the row does nothing there')
                    return None
                if rid is None:
                    self.conflict('operator', 'forward-rule-omitted', t, S, r['dr_ruleid'], 'omitted',
                                  'its dr_rules row was left out (see the rule conflict)')
                    return None
                g = self.drgroup(S, r['dr_groupid'])
                n['dr_ruleid'] = like(r['dr_ruleid'], rid)
                n['dr_groupid'] = like(r['dr_groupid'], g if g is not None else r['dr_groupid'])
                return n
            self.merge_keyed(t, lambda r: (str(r['dr_ruleid']),), fwd, compare_cols=['did', 'dr_groupid'],
                             omit_on_conflict=True)

        def maint(r):
            n = dict(r)
            g = self.ns['gwid'].get(S, r['gwid'])
            n['gwid'] = like(r['gwid'], g if g is not None else r['gwid'])
            return n
        self.merge_keyed('dsip_maintmode', lambda r: (r['ipaddr'],), maint, compare_cols=['gwid', 'status'])

        # dsip_gw2gwgroup: regenerate from the merged gateway lists
        if 'dsip_gw2gwgroup' in self.present:
            made = {(gw, str(r['id'])) for r in self.out.get('dr_gw_lists', [])
                    for gw in (r['gwlist'] or '').split(',') if gw}
            self.out['dsip_gw2gwgroup'] = [{'gwid': g, 'gwgroupid': gg, 'key_type': '0', 'value_type': '0'}
                                           for g, gg in made]
            if not self.columns.get('dsip_gw2gwgroup'):
                self.columns['dsip_gw2gwgroup'] = ['gwid', 'gwgroupid', 'key_type', 'value_type']

    def _merge_by_group_content(self, table, keyfn, mapfn, col):
        """Like merge_keyed, but two rows that point at different dr groups
        with the same rules are the same (auto)."""
        P, S = self.P, self.S
        seen = {}
        for r in self.rows(P, table):
            seen[keyfn(r)] = r
            self.emit(table, dict(r))
        for r in sorted(self.rows(S, table), key=lambda r: keyfn(r)):
            n = mapfn(r)
            if n is None:
                continue
            k = keyfn(n)
            p = seen.get(k)
            if p is None:
                seen[k] = n
                self.emit(table, n)
            elif str(p[col]) != str(n[col]):
                if self._group_rules(p[col]) and self._group_rules(p[col]) == self._group_rules(n[col]):
                    self.conflict('auto', 'same-rules-other-group', table, S, '|'.join(k), 'primary-kept',
                                  f'{col} {n[col]} here, {p[col]} on {P}: same rules')
                else:
                    self.conflict('operator', 'value-differs', table, S, '|'.join(k), 'primary-kept',
                                  f'{col} {n[col]} (merged) here vs {p[col]} on {P}, different rules')

    def merge_misc_tables(self):
        P, S = self.P, self.S

        def generic(table, ns, ref=None, natural=None, omit_on_conflict=True, newer=None):
            """Tables with an auto-increment id and no inbound references."""
            space = self.ns[ns]
            prow = self.rows(P, table)
            for r in prow:
                space.add_primary(r['id'])
            pnat = {}
            for r in prow:
                body = natural(r) if natural else tuple(str(r[c]) for c in sorted(r) if c != 'id')
                pnat[body] = dict(r)
                self.emit(table, pnat[body])
            fresh = []
            for r in sorted(self.rows(S, table), key=lambda r: int(r['id'])):
                n = ref(r) if ref else dict(r)
                if n is None:
                    continue
                full = tuple(str(n[c]) for c in sorted(n) if c != 'id')
                body = natural(n) if natural else full
                p = pnat.get(body)
                if p is not None:
                    pfull = tuple(str(p[c]) for c in sorted(p) if c != 'id')
                    if pfull == full:
                        space.unify(S, r['id'], p['id'])
                    elif newer:
                        space.unify(S, r['id'], p['id'])
                        later = (ival(n.get(newer)) or 0) > (ival(p.get(newer)) or 0)
                        if later:
                            p.update({c: v for c, v in n.items() if c != 'id'})
                        self.conflict('auto', 'newer-row-wins', table, S, r['id'],
                                      'secondary-kept' if later else 'primary-kept',
                                      f'same key as id {p["id"]} on {P}; kept the later {newer}')
                    else:
                        diff = [c for c in sorted(n) if c != 'id' and str(n[c]) != str(p.get(c))]
                        self.conflict('operator', 'value-differs', table, S, r['id'],
                                      'omitted' if omit_on_conflict else 'both-kept',
                                      f'same key as id {p["id"]} on {P}; differs in ' + ','.join(diff))
                        if not omit_on_conflict:
                            fresh.append((r, n))
                    continue
                fresh.append((r, n))
            space.assign(S, [r['id'] for r, _ in fresh])
            for r, n in fresh:
                n['id'] = like(r['id'], space.get(S, r['id']))
                self.emit(table, n)

        def gwgroup_ref(table, col):
            return lambda r: self._map_gwgroup_col(table, col, drop_missing=False)(r)

        def gwid_ref(col):
            def f(r):
                n = dict(r)
                g = self.ns['gwid'].get(S, r.get(col))
                if g is not None:
                    n[col] = like(r[col], g)
                return n
            return f

        def drgroup_ref(col):
            def f(r):
                n = dict(r)
                g = self.drgroup(S, r[col])
                if g is not None:
                    n[col] = like(r[col], g)
                return n
            return f

        generic('htable', 'htable', natural=lambda r: (r['key_name'],), newer='expires')
        generic('uacreg', 'uacreg', ref=gwgroup_ref('uacreg', 'l_uuid'), natural=lambda r: (str(r['l_uuid']),))
        generic('subscriber', 'subscriber', ref=gwgroup_ref('subscriber', 'rpid'),
                natural=lambda r: (r['username'], r['domain']))
        generic('domain', 'domain', natural=lambda r: (r['domain'],))
        generic('domain_attrs', 'domain_attrs', natural=lambda r: (r['did'], r['name'], r['value']))
        generic('dsip_domain_mapping', 'dsip_domain_mapping', ref=gwid_ref('pbx_id'))
        generic('dsip_multidomain_mapping', 'dsip_multidomain_mapping', ref=gwid_ref('pbx_id'))
        generic('dsip_dnid_enrich_lnp', 'dsip_dnid_enrich_lnp', natural=lambda r: (r['dnid'],))
        generic('dialplan', 'dialplan')
        generic('trusted', 'trusted')
        generic('dr_groups', 'dr_groups', ref=drgroup_ref('groupid'), natural=lambda r: (r['username'], r['domain']))

        def custom(r):
            n = dict(r)
            rid = self.ns['ruleid'].get(S, r['dr_ruleid'])
            if rid is None:
                self.conflict('info', 'dangling-rule-ref', 'dr_custom_rules', S, r['dr_ruleid'], 'omitted', '')
                return None
            n['dr_ruleid'] = like(r['dr_ruleid'], rid)
            return n
        self.merge_keyed('dr_custom_rules', lambda r: (str(r['dr_ruleid']),), custom, omit_on_conflict=True)

    # ── run ──────────────────────────────────────────────────────────────
    def run(self):
        self.merge_gateways()
        self.merge_address()
        self.merge_setids()
        self.emit_groups_and_gateways()
        self.merge_dispatcher()
        self.merge_rules()
        self.merge_small_tables()
        self.merge_misc_tables()
        self.check_input_refs()
        self.check_upstream_ids()
        return self

    def check_upstream_ids(self):
        """Merged rows that sit on an upstream seed id with other content."""
        for ns, seeds in sorted(self.upstream.items()):
            table, idcol, col = UPSTREAM_SEEDS[ns][4:]
            if table is None:
                continue
            for r in self.out.get(table, []):
                i = ival(r.get(idcol))
                if i in seeds and not _seed_matches(ns, seeds[i], r.get(col)):
                    self.conflict('operator', 'upstream-id', table, self.P, i, 'unchanged',
                                  'id is an upstream seed id; give this row an id above the seed range')

    def check_input_refs(self):
        """Dangling references already present in the inputs."""
        for host in (self.P, self.S):
            gws = {str(r['gwid']) for r in self.rows(host, 'dr_gateways')}
            for r in self.rows(host, 'dispatcher'):
                m = re.search(r'(^|;)gwid=(\d+)', r['description'] or '')
                if m and m.group(2) not in gws and host == self.P:
                    self.conflict('info', 'dangling-gwid-ref', 'dispatcher', host, r['id'], 'unchanged',
                                  f'gwid={m.group(2)}')

    # ── outputs ──────────────────────────────────────────────────────────
    def sql(self, header=''):
        out = [f'-- merged class A routing dataset, generated by scripts/routing_merge.py\n{header}',
               "SET NAMES utf8mb4;", "SET FOREIGN_KEY_CHECKS=0;", "SET UNIQUE_CHECKS=0;",
               "SET SQL_MODE='NO_AUTO_VALUE_ON_ZERO';", "START TRANSACTION;"]
        tables = [t for t in TABLE_ORDER if t in self.present]
        for t in reversed(tables):
            out.append(f'DELETE FROM `{t}`;')
        for t in tables:
            rows = self.out.get(t, [])
            if not rows:
                continue
            cols = self.columns[t] or sorted(rows[0])
            pk = PKEY[t]
            rows = sorted(rows, key=lambda r: tuple(_sortkey(r[c]) for c in pk))
            verb = INSERT_VERB.get(t, 'INSERT')
            head = f'{verb} INTO `{t}` (' + ', '.join(f'`{c}`' for c in cols) + ') VALUES\n'
            for i in range(0, len(rows), 500):
                chunk = rows[i:i + 500]
                out.append(head + ',\n'.join('(' + ','.join(sql_value(r.get(c)) for c in cols) + ')'
                                             for r in chunk) + ';')
        out.append('COMMIT;')
        return '\n'.join(out) + '\n'

    def id_map_rows(self):
        for name in sorted(self.ns):
            yield from self.ns[name].rows()
        for g in sorted(self.dec.drop_pgw, key=int):
            yield 'gwid', self.P, g, '', 'dropped'
        for g in sorted(self.dropped_sgw, key=int):
            yield 'gwid', self.S, g, '', 'dropped'
        for g in sorted(self.dec.dissolve, key=int):
            yield 'gwgroup', self.S, g, '', 'dissolved'

    def per_node_sql(self):
        """{node: SQL} for the tables the decisions keep per node."""
        res = {}
        for table, nodes in sorted(self.dec.per_node.items()):
            key, name, value = Decisions.PER_NODE[table]
            for node, spec in sorted(nodes.items()):
                rows, seen = [], set()
                for host in spec.get('from', [node]):
                    if host not in self.data:
                        raise MergeError(f'decisions: per_node_tables {table} {node}: unknown host {host}')
                    for r in sorted(self.rows(host, table), key=lambda r: str(r[key])):
                        if r[key] in seen:
                            continue
                        seen.add(r[key])
                        n = dict(r)
                        v = ival(r[value])
                        if r[name] in spec.get('set', {}):
                            v = int(spec['set'][r[name]])
                        elif spec.get('cap') is not None:
                            v = min(v, int(spec['cap']))
                        n[value] = like(r[value], v)
                        rows.append(n)
                cols = self.columns_of(table)
                sql = [f'-- {table} for node {node}, generated by scripts/routing_merge.py',
                       'START TRANSACTION;', f'DELETE FROM `{table}`;']
                if rows:
                    sql.append(f'INSERT INTO `{table}` (' + ', '.join(f'`{c}`' for c in cols) + ') VALUES\n'
                               + ',\n'.join('(' + ','.join(sql_value(r.get(c)) for c in cols) + ')' for r in rows)
                               + ';')
                sql.append('COMMIT;')
                res.setdefault(node, []).extend(sql)
        return {node: '\n'.join(lines) + '\n' for node, lines in res.items()}

    def columns_of(self, table):
        for h in (self.P, self.S):
            c = (self.data[h].get(table) or {}).get('cols')
            if c:
                return c
        raise MergeError(f'{table}: no rows to take the column list from')

    def counts(self):
        res = []
        for t in TABLE_ORDER:
            if t in self.present:
                res.append((t, len(self.rows(self.P, t)), len(self.rows(self.S, t)), len(self.out.get(t, []))))
        return res

    def refs_rewrite(self, host, refdata, tables):
        """UPDATEs for replicated rows that point at a renumbered id of `host`."""
        lines = []
        for t in tables:
            for col, ns in CLASS_B_REFS.get(t, []):
                space = self.ns[ns]
                for r in (refdata.get(t) or {}).get('rows', []):
                    old = r.get(col)
                    new = space.get(host, old)
                    if new is None:
                        self.conflict('operator', 'classb-ref-unmapped', t, host, old, 'unchanged',
                                      f'{col}={old} has no merged {ns}')
                    elif str(new) != str(ival(old)):
                        lines.append(f'UPDATE `{t}` SET `{col}`={sql_value(like(old, new))} '
                                     f'WHERE `{col}`={sql_value(old)};')
        return sorted(set(lines))


SECRET_COLUMNS = {'auth_password', 'auth_ha1', 'password', 'ha1', 'ha1b', 'db_password'}

CHECKS = [
    ('gateway in a missing group',
     "SELECT g.gwid FROM dr_gateways g WHERE g.description REGEXP 'gwgroup:[1-9]' AND NOT EXISTS "
     "(SELECT 1 FROM dr_gw_lists l WHERE l.id = SUBSTRING_INDEX(SUBSTRING_INDEX(g.description,'gwgroup:',-1),',',1))"),
    ('gateway addr_id missing',
     "SELECT g.gwid FROM dr_gateways g WHERE g.description REGEXP 'addr_id:[0-9]' AND NOT EXISTS "
     "(SELECT 1 FROM address a WHERE a.id = SUBSTRING_INDEX(SUBSTRING_INDEX(g.description,'addr_id:',-1),',',1))"),
    ('gateway attrs gwid/type mismatch',
     "SELECT gwid FROM dr_gateways WHERE SUBSTRING_INDEX(attrs,',',1) <> CAST(gwid AS CHAR) "
     "OR SUBSTRING_INDEX(SUBSTRING_INDEX(attrs,',',2),',',-1) <> CAST(type AS CHAR)"),
    ('group member gateway missing',
     "SELECT l.id, j.gw FROM dr_gw_lists l JOIN JSON_TABLE(CONCAT('[\"', REPLACE(l.gwlist, ',', '\",\"'), '\"]'), "
     "'$[*]' COLUMNS (gw VARCHAR(64) PATH '$')) j WHERE l.gwlist <> '' AND NOT EXISTS "
     "(SELECT 1 FROM dr_gateways g WHERE CAST(g.gwid AS CHAR) = j.gw)"),
    ('rule points at a missing group',
     "SELECT r.ruleid, r.gwlist FROM dr_rules r WHERE r.gwlist LIKE '#%' AND NOT EXISTS "
     "(SELECT 1 FROM dr_gw_lists l WHERE CONCAT('#', l.id) = r.gwlist)"),
    ('address in a missing group',
     "SELECT a.id FROM address a WHERE a.tag REGEXP 'gwgroup:[1-9]' AND NOT EXISTS "
     "(SELECT 1 FROM dr_gw_lists l WHERE l.id = SUBSTRING_INDEX(SUBSTRING_INDEX(a.tag,'gwgroup:',-1),',',1))"),
    ('duplicate address rows',
     "SELECT grp, ip_addr, mask, port, COUNT(*) FROM address GROUP BY grp, ip_addr, mask, port HAVING COUNT(*) > 1"),
    ('dispatcher set without a group',
     "SELECT d.id, d.setid FROM dispatcher d WHERE NOT EXISTS "
     "(SELECT 1 FROM dsip_gwgroup2lb b WHERE b.setid = CAST(d.setid AS CHAR))"),
    ('dispatcher gwid missing',
     "SELECT d.id FROM dispatcher d WHERE d.description REGEXP '(^|;)gwid=[0-9]' AND NOT EXISTS "
     "(SELECT 1 FROM dr_gateways g WHERE g.gwid = SUBSTRING_INDEX(SUBSTRING_INDEX(d.description,'gwid=',-1),';',1))"),
    ('lb row for a missing group',
     "SELECT b.gwgroupid FROM dsip_gwgroup2lb b WHERE NOT EXISTS "
     "(SELECT 1 FROM dr_gw_lists l WHERE CAST(l.id AS CHAR) = b.gwgroupid)"),
    ('lb setid differs from the group description',
     "SELECT b.gwgroupid, b.setid FROM dsip_gwgroup2lb b JOIN dr_gw_lists l ON CAST(l.id AS CHAR) = b.gwgroupid "
     "WHERE l.description REGEXP 'lb:[0-9]' AND b.setid <> REGEXP_REPLACE(l.description, '.*lb:([0-9]+).*', '\\\\1')"),
    ('gw2gwgroup row without a group member',
     "SELECT x.gwid, x.gwgroupid FROM dsip_gw2gwgroup x WHERE NOT EXISTS (SELECT 1 FROM dr_gw_lists l "
     "WHERE CAST(l.id AS CHAR) = x.gwgroupid AND FIND_IN_SET(x.gwid, l.gwlist))"),
    ('call settings for a missing group',
     "SELECT c.gwgroupid FROM dsip_call_settings c WHERE NOT EXISTS (SELECT 1 FROM dr_gw_lists l WHERE l.id = c.gwgroupid)"),
    ('notification for a missing group',
     "SELECT n.gwgroupid FROM dsip_notification n WHERE NOT EXISTS (SELECT 1 FROM dr_gw_lists l WHERE l.id = n.gwgroupid)"),
    ('dsip_lcr group without rules',
     "SELECT x.dr_groupid, COUNT(*) FROM dsip_lcr x WHERE NOT EXISTS "
     "(SELECT 1 FROM dr_rules r WHERE r.groupid = x.dr_groupid) GROUP BY x.dr_groupid"),
    ('hardfwd rule missing',
     "SELECT f.dr_ruleid FROM dsip_hardfwd f WHERE NOT EXISTS (SELECT 1 FROM dr_rules r WHERE CAST(r.ruleid AS CHAR) = f.dr_ruleid)"),
    ('failfwd rule missing',
     "SELECT f.dr_ruleid FROM dsip_failfwd f WHERE NOT EXISTS (SELECT 1 FROM dr_rules r WHERE CAST(r.ruleid AS CHAR) = f.dr_ruleid)"),
    ('forward group without rules',
     "SELECT dr_groupid FROM (SELECT dr_groupid FROM dsip_hardfwd UNION SELECT dr_groupid FROM dsip_failfwd) f "
     "WHERE NOT EXISTS (SELECT 1 FROM dr_rules r WHERE r.groupid = f.dr_groupid)"),
    ('inbound DID prefix defined twice',
     "SELECT prefix, COUNT(*) FROM dr_rules WHERE groupid = '9000' GROUP BY prefix, timerec, priority HAVING COUNT(*) > 1"),
    ('outbound prefix defined twice',
     "SELECT prefix, COUNT(*) FROM dr_rules WHERE groupid = '8000' GROUP BY prefix, timerec, priority HAVING COUNT(*) > 1"),
]


def checks_sql():
    out = ['-- referential checks for the merged dataset: every query should return no rows']
    for name, q in CHECKS:
        out.append(f"SELECT '{name}' AS `check`, COUNT(*) AS violations FROM ({q}) v;")
    return '\n'.join(out) + '\n'


def validate(out):
    """The same rules as CHECKS, run in Python on {table: [rows]} (the merged
    rows, or one input). Returns {check name: [offending keys]}."""
    res = collections.defaultdict(list)
    groups = {str(r['id']): r for r in out.get('dr_gw_lists', [])}
    gws = {str(r['gwid']): r for r in out.get('dr_gateways', [])}
    addrs = {str(r['id']) for r in out.get('address', [])}
    for g in gws.values():
        gg = kv_get(g['description'], 'gwgroup')
        if gg and gg.isdigit() and gg != '0' and gg not in groups:
            res['gateway in a missing group'].append(g['gwid'])
        a = kv_get(g['description'], 'addr_id')
        if a not in (None, '') and a not in addrs:
            res['gateway addr_id missing'].append(g['gwid'])
        at = (g['attrs'] or '').split(',')
        if len(at) < 2 or at[0] != str(g['gwid']) or at[1] != str(g['type']):
            res['gateway attrs gwid/type mismatch'].append(g['gwid'])
    for l in groups.values():
        for m in (l['gwlist'] or '').split(','):
            if m and m not in gws:
                res['group member gateway missing'].append((l['id'], m))
    for r in out.get('dr_rules', []):
        for tok in re.split(r'[,;]', r['gwlist'] or ''):
            ref = tok.split('=')[0].strip()
            if ref.startswith('#') and ref[1:] not in groups:
                res['rule points at a missing group'].append(r['ruleid'])
            elif ref and not ref.startswith('#') and ref not in gws:
                res['rule points at a missing gateway'].append(r['ruleid'])
    seen = collections.Counter()
    for a in out.get('address', []):
        gg = kv_get(a['tag'], 'gwgroup')
        if gg and gg.isdigit() and gg != '0' and gg not in groups:
            res['address in a missing group'].append(a['id'])
        seen[(str(a['grp']), a['ip_addr'], str(a['mask']), str(a['port']))] += 1
    res['duplicate address rows'] = [k for k, v in seen.items() if v > 1]
    lb = {str(r['gwgroupid']): str(r['setid']) for r in out.get('dsip_gwgroup2lb', [])}
    for d in out.get('dispatcher', []):
        if str(d['setid']) not in lb.values():
            res['dispatcher set without a group'].append(d['id'])
        m = re.search(r'(^|;)gwid=(\d+)', d['description'] or '')
        if m and m.group(2) not in gws:
            res['dispatcher gwid missing'].append(d['id'])
    for g, s in lb.items():
        if g not in groups:
            res['lb row for a missing group'].append(g)
        elif lb_setid(groups[g]['description']) not in (None, s):
            res['lb setid differs from the group description'].append(g)
    for r in out.get('dsip_gw2gwgroup', []):
        l = groups.get(str(r['gwgroupid']))
        if not l or str(r['gwid']) not in (l['gwlist'] or '').split(','):
            res['gw2gwgroup row without a group member'].append((r['gwid'], r['gwgroupid']))
    for t, name in (('dsip_call_settings', 'call settings for a missing group'),
                    ('dsip_notification', 'notification for a missing group')):
        for r in out.get(t, []):
            if str(r['gwgroupid']) not in groups:
                res[name].append(r['gwgroupid'])
    rule_groups = {str(r['groupid']) for r in out.get('dr_rules', [])}
    rule_ids = {str(r['ruleid']) for r in out.get('dr_rules', [])}
    for r in out.get('dsip_lcr', []):
        if str(r['dr_groupid']) not in rule_groups:
            res['dsip_lcr group without rules'].append(r['dr_groupid'])
    for t in ('dsip_hardfwd', 'dsip_failfwd'):
        for r in out.get(t, []):
            if str(r['dr_ruleid']) not in rule_ids:
                res[t[5:] + ' rule missing'].append(r['dr_ruleid'])
            if str(r['dr_groupid']) not in rule_groups:
                res['forward group without rules'].append(r['dr_groupid'])
    for g in ('8000', '9000'):
        c = collections.Counter((r['prefix'], r['timerec'], str(r['priority']))
                                for r in out.get('dr_rules', []) if str(r['groupid']) == g)
        res[f'{"inbound DID" if g == "9000" else "outbound"} prefix defined twice'] = [k[0] for k, v in c.items() if v > 1]
    return {k: sorted(set(map(str, v))) for k, v in res.items() if v}


# ── CLI ─────────────────────────────────────────────────────────────────────

def _host_file(s):
    host, _, path = s.partition('=')
    if not host or not path:
        raise argparse.ArgumentTypeError('expected HOST=FILE')
    return host, path


def _write(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    os.chmod(path, 0o600)


def _tsv(rows):
    return ''.join('\t'.join(str(c).replace('\t', ' ').replace('\n', ' ') for c in r) + '\n' for r in rows)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--primary', required=True, type=_host_file, help='HOST=DUMP whose ids are kept (lcr)')
    ap.add_argument('--secondary', required=True, type=_host_file, help='HOST=DUMP to merge in (sbc)')
    ap.add_argument('--out', required=True, help='output directory (created mode 700)')
    ap.add_argument('--offset', type=int, default=100000, help='added to secondary ids the primary uses')
    ap.add_argument('--decisions', help='JSON file of operator decisions (see Decisions); keep it out of the repo')
    ap.add_argument('--upstream-defaults', default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                             '..', 'kamailio', 'defaults'),
                    help='directory of upstream seed csv files whose ids are reserved ("" to disable)')
    ap.add_argument('--refs', action='append', default=[],
                    help='HOST=DUMP:table[,table] replicated rows (owned by HOST) to check for renumbered ids')
    a = ap.parse_args(argv)

    texts, digests = {}, []
    for host, path in (a.primary, a.secondary):
        with open(path, encoding='utf-8', errors='surrogateescape') as f:
            texts[host] = f.read()
        digests.append(f'-- {host}: sha256 {hashlib.sha256(texts[host].encode("utf-8", "surrogateescape")).hexdigest()[:16]}')
    if a.primary[0] == a.secondary[0]:
        ap.error('primary and secondary need different host names')
    decisions = {}
    if a.decisions:
        with open(a.decisions, encoding='utf-8') as f:
            raw = f.read()
        decisions = json.loads(raw)
        digests.append(f'-- decisions: sha256 {hashlib.sha256(raw.encode()).hexdigest()[:16]}')
    try:
        m = Merger(a.primary[0], parse_dump(texts[a.primary[0]]), a.secondary[0],
                   parse_dump(texts[a.secondary[0]]), offset=a.offset, decisions=decisions,
                   upstream=load_upstream_seeds(a.upstream_defaults)).run()
        per_node = m.per_node_sql()
    except MergeError as e:
        print(f'routing_merge: {e}', file=sys.stderr)
        return 2

    os.makedirs(a.out, mode=0o700, exist_ok=True)
    _write(os.path.join(a.out, 'merged.sql'), m.sql('\n'.join(digests)))
    for node, text in per_node.items():
        _write(os.path.join(a.out, f'trunk_limits-{node}.sql'), text)
    _write(os.path.join(a.out, 'id_map.tsv'),
           _tsv([('namespace', 'host', 'old_id', 'new_id', 'how')] + list(m.id_map_rows())))
    for spec in a.refs:
        host, _, rest = spec.partition('=')
        path, _, tables = rest.rpartition(':')
        with open(path, encoding='utf-8', errors='surrogateescape') as f:
            refdata = parse_dump(f.read())
        lines = m.refs_rewrite(host, refdata, [t for t in tables.split(',') if t])
        _write(os.path.join(a.out, f'refs_rewrite-{host}.sql'),
               f'-- apply on {host} (the owner of these replicated tables) after the merge\n' + '\n'.join(lines) + '\n')
    conflicts = sorted(set(m.conflicts), key=lambda c: (c[0], c[1], c[2], c[3], _sortkey(c[4])))
    _write(os.path.join(a.out, 'conflicts.tsv'),
           _tsv([('severity', 'kind', 'table', 'host', 'key', 'action', 'detail')] + conflicts))
    _write(os.path.join(a.out, 'checks.sql'), checks_sql())
    problems = validate(m.out)
    before = {h: validate({t: m.rows(h, t) for t in TABLE_ORDER}) for h in (m.P, m.S)}
    rep = ['table\t' + a.primary[0] + '\t' + a.secondary[0] + '\tmerged']
    rep += [f'{t}\t{p}\t{s}\t{o}' for t, p, s, o in m.counts()]
    rep.append('')
    hows = collections.Counter((r[0], r[4]) for r in m.id_map_rows() if r[1] == a.secondary[0])
    rep += [f'ids {ns} {how}: {n}' for (ns, how), n in sorted(hows.items())]
    rep.append('')
    rep += [f'conflicts {sev} {kind}: {n}' for (sev, kind), n in
            sorted(collections.Counter((c[0], c[1]) for c in conflicts).items())]
    rep.append('')
    new = {}
    for k, v in sorted(problems.items()):
        was = sum(len(before[h].get(k, [])) for h in before)
        rep.append(f'validation {k}: {len(v)} in the merged set, {was} in the inputs')
        if len(v) > was:
            new[k] = v
    rep += [f'validation NEW {k}: ' + ', '.join(v[:20]) for k, v in sorted(new.items())]
    if not problems:
        rep.append('validation: ok')
    _write(os.path.join(a.out, 'report.txt'), '\n'.join(rep) + '\n')
    print('\n'.join(r for r in rep if not r.startswith('validation NEW')))
    if new:
        print(f'routing_merge: {len(new)} check(s) have more violations than the inputs; see report.txt',
              file=sys.stderr)
    return 1 if new else 0


if __name__ == '__main__':
    sys.exit(main())
