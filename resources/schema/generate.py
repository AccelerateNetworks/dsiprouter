#!/usr/bin/env python3
"""Build resources/schema/fork_schema.sql from schema-only dumps of the hosts.

The fork's features were built on two hosts, and each host's kamailio DB
only has the tables of the features it runs. This merges the schemas into
one idempotent file that apply.sh can run on any host, and that stays the
same when it is regenerated after the hosts have converged:

- every fork table (not created by Kamailio or stock dSIPRouter v0.78,
  see stock_tables.txt): CREATE TABLE IF NOT EXISTS from the first dump
  that has it (pass the host whose definitions are the reference first);
- on fork tables, columns and non-unique indexes some dump lacks (the
  CREATE TABLE has them for new hosts); on acc, cdrs and missed_calls,
  every column and non-unique index beyond STOCK below (those tables have
  no CREATE TABLE here, so a diff between the hosts would drop them once
  both hosts have them);
- the fork views (in dependency order) and stored functions, only where
  missing. Procedures are not touched: kamailio_cdrs is in resources/schema/kamailio_cdrs.sql.

Never generated, reported on stderr instead for a person to resolve:
UNIQUE/PRIMARY key differences (adding a unique key can fail on live data
or re-impose a constraint a host dropped on purpose), column type,
nullability or order differences (row-based replication maps columns by
position, see DB_SHARING.md), FULLTEXT/SPATIAL keys and generated columns
(no online/instant ALTER for those).

dsip_node and its index are per host and added by apply.sh, never here.

Usage (schema only, no data):
    mysqldump --no-data --skip-comments --routines --triggers kamailio >host.sql
    resources/schema/generate.py lcr.sql sbc.sql >resources/schema/fork_schema.sql

Review the output before committing: comments and view bodies come from
the hosts; SANITIZE replaces the real data found so far and
tests/unit/test_fork_schema.py fails on addresses, numbers or hosts left.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# stock tables that carry fork columns, with their stock columns and keys
# (the ones both hosts had before the fork schema was applied)
STOCK = {
    'acc': ({'id', 'method', 'from_tag', 'to_tag', 'callid', 'sip_code', 'sip_reason', 'time', 'src_ip',
             'dst_ouser', 'dst_user', 'dst_domain', 'src_user', 'src_domain', 'cdr_id', 'calltype',
             'src_gwgroupid', 'dst_gwgroupid'}, {'PRIMARY', 'acc_callid'}),
    'cdrs': ({'cdr_id', 'src_username', 'src_domain', 'dst_username', 'dst_domain', 'dst_ousername',
              'call_start_time', 'duration', 'sip_call_id', 'sip_from_tag', 'sip_to_tag', 'src_ip', 'cost',
              'rated', 'created', 'calltype', 'fraud', 'src_gwgroupid', 'dst_gwgroupid'}, {'PRIMARY'}),
    'missed_calls': ({'id', 'method', 'from_tag', 'to_tag', 'callid', 'sip_code', 'sip_reason', 'time'},
                     {'PRIMARY', 'callid_idx'}),
}
PER_HOST_COLUMNS = {'dsip_node'}
PER_HOST_KEYS = {'dsip_node_start'}
# one-off copies left on the hosts, not part of any feature
SKIP = re.compile(r'_(backup_)?\d{8}$|_false_\d{8}$')
# shipped in their own file, applied only on hosts that run the feature
# (kamailio/defaults/dsip_did_reputation_views.sql; WITHOUT_DID_REPUTATION)
SEPARATE = {'dsip_did_reputation_h', 'dsip_did_name_h', 'dsip_did_reputation_allow',
            'dsip_nanp_npa', 'dsip_stir_cert_status', 'dsip_stir_crl', 'dsip_fcc_banned'}
FORK_FUNCTIONS = ('ip_to_net_label',)
# role names used openly in the code; other host labels are sanitized
ROLE_LABELS = {'lcr', 'sbc', 'www', 'api'}
VENDOR_DOMAINS = re.compile(r'(?:^|\.)(ip-api\.com|telcodata\.us|example\.[a-z]+)$', re.I)
SQL_SECURITY = re.compile(r'\n[ \t]*SQL SECURITY (?:DEFINER|INVOKER)[ \t]*(?=\n)', re.I)
DOMAIN = re.compile(r'\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|us|co|biz|info|chat)\b', re.I)

# Real data the hosts' comments and view bodies carry (carrier names and
# addresses, host names, IPs, phone numbers). Generic patterns, so this file
# does not name the real values itself.
SANITIZE = [
    (re.compile(r"e\.g\. [A-Z][^<',]* <[^>]+>"), 'e.g. Example Carrier <noc@carrier.example>'),
    (re.compile(r"(carrier name as used in [^']*?e\.g\. )(?!Example Carrier')[A-Z][A-Za-z ]+'"),
     r"\g<1>Example Carrier'"),
    (re.compile(r'[\w.%+-]+@(?!carrier\.example)[\w-]+(?:\.[\w-]+)+'), 'noc@carrier.example'),
    # IPv4 addresses and CIDRs: TEST-NET-1
    (re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'), '192.0.2.0'),
    # NANP numbers (E.164, 11 or 10 digits, or formatted), except 555-01xx
    (re.compile(r'(\+?)1(?!20655501\d\d\b)[2-9]\d{9}\b'), r'\g<1>12065550100'),
    (re.compile(r'\b(?!20655501\d\d\b)[2-9]\d{2}[2-9]\d{6}\b'), '2065550100'),
    (re.compile(r'\b(?!206[-.]555[-.]01\d\d)[2-9]\d{2}[-.][2-9]\d{2}[-.]\d{4}\b'), '206-555-0100'),
    (re.compile(r'\((?!206\) 555-01\d\d)[2-9]\d{2}\) ?[2-9]\d{2}-\d{4}\b'), '(206) 555-0100'),
]


def parse(path):
    sql = open(path).read()
    tables, views, functions = {}, {}, {}
    for m in re.finditer(r'^CREATE TABLE `(\w+)` \((.*?)\n\) (ENGINE.*?);$', sql, re.S | re.M):
        name, body, opts = m.group(1), m.group(2), m.group(3)
        cols, keys = {}, {}
        for line in body.split('\n'):
            line = line.strip().rstrip(',')
            c = re.match(r'`(\w+)` (.*)', line)
            k = re.match(r'(PRIMARY |UNIQUE |FULLTEXT |SPATIAL )?KEY (?:`(\w+)` )?(\(.*\).*)', line)
            if c:
                cols[c.group(1)] = c.group(2)
            elif k:
                keys[k.group(2) or 'PRIMARY'] = ((k.group(1) or '').strip(), k.group(3))
        opts = re.sub(r' AUTO_INCREMENT=\d+', '', opts)
        tables[name] = {'body': body, 'opts': opts, 'cols': cols, 'keys': keys}
    for m in re.finditer(r'/\*!50001 VIEW `(\w+)` AS (.*?) \*/;', sql, re.S):
        views[m.group(1)] = m.group(2)
    for m in re.finditer(r'CREATE DEFINER=\S+ FUNCTION `(\w+)`(.*?)END ;;', sql, re.S):
        functions[m.group(1)] = m.group(2) + 'END'
    return sql, tables, views, functions


def host_labels(raw_dumps):
    """First labels of the host names in the dumps (e.g. 'pbx1' of
    pbx1.example.org): they show up alone in comments too."""
    labels = set()
    for sql in raw_dumps:
        for m in DOMAIN.finditer(sql):
            name = m.group(0).lower()
            if VENDOR_DOMAINS.search(name) or name.count('.') < 2:
                continue
            labels.add(name.split('.')[0])
    return labels - ROLE_LABELS


def make_sanitize(labels):
    rules = list(SANITIZE)
    rules.append((DOMAIN, lambda m: m.group(0) if VENDOR_DOMAINS.search(m.group(0)) else 'host.example.net'))
    if labels:
        alt = '|'.join(map(re.escape, sorted(labels)))
        rules.append((re.compile(r"'(%s) FusionPBX " % alt), "'pbx FusionPBX "))
        # not inside a `quoted` identifier, so a label equal to a column or table
        # name only changes text around it
        rules.append((re.compile(r'(?<![\w`])(%s)(?![\w`])' % alt), 'pbx'))

    def sanitize(text):
        for pat, repl in rules:
            text = pat.sub(repl, text)
        return text
    return sanitize


def stock_tables():
    """Kamailio's tables (its version table) and the ones stock dSIPRouter
    v0.78 creates: stock_tables.txt next to this script."""
    with open(os.path.join(HERE, 'stock_tables.txt')) as f:
        return {l.strip() for l in f if l.strip() and not l.startswith('#')}


def strip_comment(ddl):
    ddl = re.sub(r" COMMENT '(?:[^']|'')*'$", '', ddl)
    return re.sub(r' CHARACTER SET \w+ COLLATE \w+', '', ddl)


def warn(msg):
    print('WARNING: ' + msg, file=sys.stderr)


def view_order(views):
    """Views that select from other views come after them."""
    done, order = set(), []

    def visit(v, path=()):
        if v in done:
            return
        if v in path:
            raise SystemExit(f'view dependency cycle: {" -> ".join(path + (v,))}')
        for dep in sorted(views):
            if dep != v and re.search(r'`%s`' % re.escape(dep), views[v]):
                visit(dep, path + (v,))
        done.add(v)
        order.append(v)
    for v in sorted(views):
        visit(v)
    return order


def generate(paths):
    dumps = [parse(p) for p in paths]
    sanitize = make_sanitize(host_labels([d[0] for d in dumps]))
    stock = stock_tables()
    names = sorted(set().union(*(d[1] for d in dumps)))
    fork = [t for t in names if not SKIP.search(t) and t not in stock and t not in SEPARATE]

    out = ['-- generated by resources/schema/generate.py; do not edit by hand',
           '-- idempotent: safe to run again; apply with resources/schema/apply.sh', '']
    out.append('-- ---------------------------------------------------------------- tables')
    for t in fork:
        src = next(d[1][t] for d in dumps if t in d[1])
        out.append(f'CREATE TABLE IF NOT EXISTS `{t}` (\n{sanitize(src["body"])}\n) {sanitize(src["opts"])};\n')

    columns, indexes = [], []
    for t in fork + [s for s in STOCK if any(s in d[1] for d in dumps)]:
        have = [d[1][t] for d in dumps if t in d[1]]
        if t in STOCK:
            # stock tables have no CREATE TABLE here: everything beyond stock
            base_cols, base_keys = STOCK[t]
        else:
            # fork tables: what every host has (the CREATE TABLE covers new hosts)
            base_cols = set.intersection(*(set(h['cols']) for h in have))
            base_keys = set.intersection(*(set(h['keys']) for h in have))
        cols, keys = {}, {}
        for h in have:
            for c, ddl in h['cols'].items():
                if c in cols and strip_comment(cols[c]) != strip_comment(ddl):
                    warn(f'{t}.{c} differs between hosts: {strip_comment(cols[c])} | {strip_comment(ddl)}')
                cols.setdefault(c, ddl)
            for k, v in h['keys'].items():
                if k in keys and keys[k] != v:
                    warn(f'{t} key {k} differs between hosts: {keys[k]} | {v}')
                keys.setdefault(k, v)
        common = [c for c in have[0]['cols'] if all(c in h['cols'] for h in have)]
        for h in have[1:]:
            if [c for c in h['cols'] if c in common] != common:
                warn(f'{t}: shared columns in a different order between hosts (row-based replication)')
        add_cols = [c for c in cols if c not in base_cols and c not in PER_HOST_COLUMNS]
        for c in add_cols:
            if re.search(r'\bGENERATED\b|\bAS \(', cols[c], re.I):
                raise SystemExit(f'{t}.{c} is a generated column: no instant ADD COLUMN, resolve by hand')
        if add_cols:
            clauses = ',\n  '.join(f'ADD COLUMN IF NOT EXISTS `{c}` {sanitize(cols[c])}' for c in add_cols)
            # INSTANT: fail instead of copying a big live table (acc, cdrs)
            columns.append(f'ALTER TABLE `{t}`\n  {clauses},\n  ALGORITHM=INSTANT;\n')
        add_keys = []
        for k, (kind, cols_sql) in keys.items():
            if k in PER_HOST_KEYS:
                continue
            if kind in ('PRIMARY', 'UNIQUE'):
                if any(k not in h['keys'] for h in have):
                    warn(f'{t}: {kind} key {k} {cols_sql} is not on every host: not generated, resolve by hand')
                continue
            if k in base_keys:
                continue
            if kind in ('FULLTEXT', 'SPATIAL'):
                raise SystemExit(f'{t}: {kind} key {k} has no online ALTER, resolve by hand')
            add_keys.append(f'ADD INDEX IF NOT EXISTS `{k}` {cols_sql}')
        if add_keys:
            # one ALTER per table: one scan and one lock handover, not one per index
            indexes.append(f'ALTER TABLE `{t}`\n  ' + ',\n  '.join(add_keys) + ',\n  ALGORITHM=INPLACE, LOCK=NONE;\n')

    out.append('-- --------------------------------------------------------------- columns')
    out.extend(columns)

    out.append('-- ----------------------------------------------------------------- views')
    all_views = {}
    for d in dumps:
        for v, body in d[2].items():
            if v not in stock and v not in SEPARATE:
                all_views.setdefault(v, body)
    for v in view_order(all_views):
        # IF NOT EXISTS: a host's own view is never replaced (its body may
        # differ, e.g. a number the sanitizing above replaced)
        out.append(f'CREATE SQL SECURITY INVOKER VIEW IF NOT EXISTS `{v}` AS {sanitize(all_views[v])};\n')

    out.append('-- ------------------------------------------------------------- functions')
    out.append('DELIMITER ;;')
    for f in FORK_FUNCTIONS:
        body = next((d[3][f] for d in dumps if f in d[3]), None)
        if body is None:
            warn(f'function {f} is in no dump: not generated')
            continue
        # a dump from a host that already ran fork_schema.sql has the clause:
        # drop any there is, then add one (two is a syntax error)
        body = SQL_SECURITY.sub('', body)
        body = body.replace('\nBEGIN', '\n    SQL SECURITY INVOKER\nBEGIN', 1)
        out.append(f'CREATE FUNCTION IF NOT EXISTS `{f}`{sanitize(body)} ;;')
    out.append('DELIMITER ;\n')

    # last: index builds are the slow part and the likeliest to hit a lock
    # timeout; everything above is in place if one of them fails
    out.append('-- --------------------------------------------------------------- indexes')
    out.extend(indexes)
    return '\n'.join(out)


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    print(generate(sys.argv[1:]))
