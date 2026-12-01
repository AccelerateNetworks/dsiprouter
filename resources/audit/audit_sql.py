#!/usr/bin/env python3
"""SQL for the row-change audit (resources/audit/apply.sh runs it as DB root).

Every write to the configuration tables in AUDITED_TABLES is copied, by
AFTER INSERT/UPDATE/DELETE triggers, into dsip_audit.row_changes: the old
and new row as JSON, who made the change (@dsip_actor, set by the GUI to
'<user>@gui', else the client account) and the DB account it came from.
Secret columns (SENSITIVE_COLUMN) never reach the audit table: their value
is '<redacted>', or '<changed>' on an UPDATE that changed it. Key/value
tables (KV_TABLES: dsip_lcr_settings, ai_screening_settings) do the same for
the value column of a row whose key column matches the same name rule (the
trigger tests the key with REGEXP, so a secret added later is covered). A
change is compared byte for byte (CAST AS BINARY): the column collation would
treat 'Pass' and 'pass ' as equal.

The triggers are built from the live table definitions (information_schema)
each time apply.sh runs, so run it again after a schema change: a trigger
built before a column was added does not log that column.

The audit schema lives outside the kamailio DB: the application account has
ALL on kamailio.*, and gets only SELECT on dsip_audit.* and INSERT on
dsip_audit.gui_requests (it writes that table itself; the triggers write
row_changes as their definer).

Subcommands (all print SQL or a query on stdout):
    columns-query           the information_schema query whose tab-separated
                            reply `triggers` reads on stdin
    schema --node NAME      CREATE DATABASE / TABLE IF NOT EXISTS
    triggers                CREATE OR REPLACE the audit triggers (stdin: the
                            reply to columns-query; stale-trigger names may
                            follow, see drop_stale_sql)
    grants --user NAME      GRANT SELECT ON dsip_audit.*, INSERT on gui_requests (stdin: the
                            user<TAB>host rows of that account in mysql.user)
    revokes --user NAME     REVOKE TRIGGER statements (stdin: the rows of the trigger-grant
                            query, as `mysql -N -B` prints them: kind, GRANTEE, schema, table)
    remove                  DROP the audit triggers (stdin: existing names)
    stale-query             the query listing audit triggers in this DB

Everything read on stdin comes back from the DB server named in a settings
file the dsiprouter user can write, and the output runs as DB root: names
are checked against strict patterns and the audited list, never quoted
through.
"""
import argparse
import re
import sys

AUDIT_DB = 'dsip_audit'
ROW_TABLE = 'row_changes'
REQUEST_TABLE = 'gui_requests'
TRIGGER_PREFIX = 'audit_'
EVENTS = (('INSERT', 'ins'), ('UPDATE', 'upd'), ('DELETE', 'del'))

# Configuration tables people change through the GUI, the API or by hand.
# Not here (bulk loads or written per call, an audit row per change would
# outgrow the data): acc, cdrs, missed_calls, htable, dsip_lcr_ratedeck*,
# dsip_lcr_ocn_routing, dsip_lcr_rateinfo, dsip_npanxx_carrier, the caches,
# dsip_endpoint_lease, dsip_gw2gwgroup and dsip_gwgroup2lb (kept in step by
# upstream's triggers from dr_gw_lists / dr_rules, which are audited).
# Tables a host does not have are skipped.
AUDITED_TABLES = (
    'dr_gateways', 'dr_gw_lists', 'dr_rules', 'dr_custom_rules', 'dr_groups',
    'address', 'dispatcher', 'subscriber', 'uacreg',
    'dsip_user', 'dsip_certificates', 'dsip_domain_mapping', 'dsip_multidomain_mapping',
    'dsip_call_settings', 'dsip_trunk_limits', 'dsip_notification', 'dsip_hardfwd', 'dsip_cdrinfo', 'dsip_maintmode',
    'dsip_lcr_carriers', 'dsip_lcr_overrides', 'dsip_lcr_carrier_exclusions', 'dsip_lcr_settings',
    'dsip_lcr_ocn_rates', 'dsip_media_ip_labels', 'dsip_asn_overrides', 'dsip_carrier_billing_terms',
    'dsip_fas_email_contacts', 'dsip_fas_email_templates', 'dsip_complaint_users',
    'ocn_registry', 'ocn_blocklist', 'ocn_caller_blocklist', 'ocn_escalation',
    'dsip_failfwd', 'dsip_complaint_portal_links',
    'dsip_tn_spam_list', 'dsip_lrn_ocn_blocklist', 'dsip_lrn_spid_blocklist', 'dsip_ocn_cert_map',
    'rule67_allowlist', 'ai_screening_settings', 'route_filter_config', 'route_caller_list',
    'unassigned_numbers',
)

# Columns whose value never goes into the audit table. Matched anywhere in
# the column name, case-insensitively, so new secret columns are caught
# without a change here (a false positive only hides a value in the audit):
#   pass      password, passwd, auth_password, passphrase; not bypass_*,
#             *passthrough*, passive
#   secret, token, cert_data, pem
#   ha1       ha1, ha1b, auth_ha1; not alpha1
#   priv      privkey, private_key, priv_key; not privilege(s), private_ip,
#             private_addr(ess), private_net(work)
#   key       key (dsip_certificates' private key), api_key, apikey, privkey,
#             secret_key, key_pem; not the lookup keys of the fork's tables
#             (setting_key, template_key, record_key, lookup_key), key_type
#             or keyword. keepalive has no "key" in it.
#   also      pwd, pw, psk, credential(s), otp, cookie(s), jwt, salt, hash as
#             whole words of the name, separated by _ . or - (smtp-pwd,
#             api.jwt; hash_id and the like are hidden too).
# Free-text columns (dr_gateways.attrs, dsip_notification.value) are logged
# as they are: a secret typed into one of those is not caught by its name.
SENSITIVE_WORDS = (
    r'(?<!by)pass(?!thr|iv)',
    r'secret', r'token', r'cert_data', r'pem',
    r'(?:^|[_.-])(?:pwd|pw|psk|otp|jwt|salt|cookies?|credentials?|hash)(?:$|[_.-])',
    r'(?:^|[_.-])ha1',
    r'priv(?!ileg|ate_(?:ip|addr|net))',
    r'(?<!setting_)(?<!template_)(?<!record_)(?<!lookup_)key(?!_type(?:$|_)|word)',
)
SENSITIVE_PATTERN = '|'.join(SENSITIVE_WORDS)
SENSITIVE_COLUMN = re.compile(SENSITIVE_PATTERN, re.I)
# the same rule for MariaDB's REGEXP (PCRE): the triggers apply it to the key
# column of a key/value table
SENSITIVE_SQL_REGEX = '(?i)' + SENSITIVE_PATTERN

# Tables that keep one setting per row: {table: (key column, value column)}.
# The value is hidden when the row's key matches SENSITIVE_COLUMN
# (dsip_lcr_settings holds the LRN API key as setting_key 'lrn_api_key').
# Checked against the 42 audited tables: the others with a name/value look
# (dsip_notification.value, dr_gateways.attrs, ocn_blocklist.value) hold an
# address, free text or a blocked number, not a keyed secret.
KV_TABLES = {
    'dsip_lcr_settings': ('setting_key', 'setting_value'),
    'ai_screening_settings': ('setting_key', 'setting_value'),
}

# string types compared byte for byte: the column collation (general_ci,
# PAD SPACE) calls 'Secret' and 'secret ' equal
STRING_TYPES = frozenset(('char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext',
                          'enum', 'set', 'json'))

REDACTED = '<redacted>'
CHANGED = '<changed>'

# values JSON_OBJECT can't hold as text: logged as their size only
BINARY_TYPES = frozenset((
    'binary', 'varbinary', 'tinyblob', 'blob', 'mediumblob', 'longblob',
    'geometry', 'point', 'linestring', 'polygon', 'multipoint', 'multilinestring',
    'multipolygon', 'geometrycollection',
))

NAME = re.compile(r'^[A-Za-z0-9_]{1,64}$')
TYPE = re.compile(r'^[a-z]{1,32}$')
NAME_USER = re.compile(r'^[A-Za-z0-9_.-]{1,80}$')
HOST = re.compile(r'^[A-Za-z0-9_.:%-]{1,255}$')
NODE = re.compile(r'^[a-z0-9][a-z0-9.-]{0,63}$')
TRIGGER = re.compile(r'^' + TRIGGER_PREFIX + r'[A-Za-z0-9_]{1,54}_(?:ins|upd|del)$')


def is_sensitive(column):
    return bool(SENSITIVE_COLUMN.search(column))


def ident(name):
    if not NAME.match(name or ''):
        raise ValueError(f'unexpected identifier: {name!r}')
    return f'`{name}`'


def sql_str(value):
    return "'" + str(value).replace('\\', '\\\\').replace("'", "''") + "'"


def trigger_name(table, suffix):
    return f'{TRIGGER_PREFIX}{table}_{suffix}'


class Column:
    __slots__ = ('name', 'data_type', 'pk_pos')

    def __init__(self, name, data_type='varchar', pk_pos=0):
        if not NAME.match(name or ''):
            raise ValueError(f'unexpected column name: {name!r}')
        if not TYPE.match(data_type or ''):
            raise ValueError(f'unexpected type for {name}: {data_type!r}')
        self.name, self.data_type, self.pk_pos = name, data_type, int(pk_pos)


# ---------------------------------------------------------------- read replies

def columns_query():
    names = ', '.join(sql_str(t) for t in AUDITED_TABLES)
    return (
        'SELECT c.TABLE_NAME, c.COLUMN_NAME, c.DATA_TYPE, IFNULL(s.SEQ_IN_INDEX, 0)\n'
        'FROM information_schema.COLUMNS c\n'
        'JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME\n'
        "    AND t.TABLE_TYPE = 'BASE TABLE'\n"
        'LEFT JOIN information_schema.STATISTICS s ON s.TABLE_SCHEMA = c.TABLE_SCHEMA\n'
        "    AND s.TABLE_NAME = c.TABLE_NAME AND s.COLUMN_NAME = c.COLUMN_NAME AND s.INDEX_NAME = 'PRIMARY'\n"
        f'WHERE c.TABLE_SCHEMA = DATABASE() AND c.TABLE_NAME IN ({names})\n'
        'ORDER BY c.TABLE_NAME, c.ORDINAL_POSITION;'
    )


def stale_query():
    """Audit triggers in this DB (ours: the name and the target table)."""
    return (
        'SELECT TRIGGER_NAME FROM information_schema.TRIGGERS\n'
        f"WHERE TRIGGER_SCHEMA = DATABASE() AND TRIGGER_NAME LIKE '{TRIGGER_PREFIX}%'\n"
        f"    AND ACTION_STATEMENT LIKE '%{AUDIT_DB}%{ROW_TABLE}%';"
    )


def parse_columns(lines):
    """{table: [Column, ...]} from the tab-separated reply to columns_query,
    in column order. Only audited tables; any unexpected line is an error."""
    tables = {}
    for line in lines:
        line = line.rstrip('\n')
        if not line:
            continue
        parts = line.split('\t')
        if len(parts) != 4 or not re.match(r'^\d{1,3}$', parts[3]):
            raise ValueError(f'unexpected information_schema row: {line[:80]!r}')
        table, name, data_type, pk_pos = parts
        if table not in AUDITED_TABLES:
            raise ValueError(f'unexpected table in the reply: {table[:80]!r}')
        tables.setdefault(table, []).append(Column(name, data_type.lower(), pk_pos))
    return tables


# ---------------------------------------------------------------- SQL builders

def _value(ref, col):
    v = f'{ref}.{ident(col.name)}'
    if col.data_type in BINARY_TYPES:
        return f"IF({v} IS NULL, NULL, CONCAT('<', OCTET_LENGTH({v}), ' bytes>'))"
    if col.data_type == 'bit':
        return f'CAST({v} AS UNSIGNED)'
    return v


def _same(col, a='OLD', b='NEW'):
    """SQL: the column is unchanged between the two row images, byte for
    byte for string types."""
    x, y = f'{a}.{ident(col.name)}', f'{b}.{ident(col.name)}'
    if col.data_type in STRING_TYPES:
        return f'CAST({x} AS BINARY) <=> CAST({y} AS BINARY)'
    return f'{x} <=> {y}'


def _secret_key(ref, key):
    """SQL: the key column of this row image names a secret (NULL: yes)."""
    return f'IFNULL({ref}.{ident(key)} REGEXP {sql_str(SENSITIVE_SQL_REGEX)}, 1)'


def row_json(columns, ref, update=False, table=None):
    """JSON_OBJECT of one row image (ref NEW or OLD); secrets replaced."""
    kv = KV_TABLES.get(table)
    names = {c.name for c in columns}
    parts = []
    for c in columns:
        if is_sensitive(c.name):
            if update:
                val = f'IF({_same(c)}, {sql_str(REDACTED)}, {sql_str(CHANGED)})'
            else:
                val = sql_str(REDACTED)
        elif kv and c.name == kv[1]:
            if kv[0] not in names:  # layout changed: hide the value
                val = sql_str(REDACTED)
            elif update:
                val = (f'IF({_secret_key("OLD", kv[0])} OR {_secret_key("NEW", kv[0])}, '
                       f'IF({_same(c)}, {sql_str(REDACTED)}, {sql_str(CHANGED)}), {_value(ref, c)})')
            else:
                val = f'IF({_secret_key(ref, kv[0])}, {sql_str(REDACTED)}, {_value(ref, c)})'
        else:
            val = _value(ref, c)
        parts.append(f'{sql_str(c.name)}, {val}')
    return 'JSON_OBJECT(' + ', '.join(parts) + ')'


def _pk_value(ref, c):
    if is_sensitive(c.name):
        return sql_str(REDACTED)
    v = f'{ref}.{ident(c.name)}'
    if c.data_type in BINARY_TYPES:
        return f'HEX({v})'
    if c.data_type == 'bit':
        return f'CAST({v} AS UNSIGNED)'
    return v


def row_pk(columns, ref):
    pk = sorted((c for c in columns if c.pk_pos > 0), key=lambda c: c.pk_pos)
    if not pk:
        return 'NULL'
    return "LEFT(CONCAT_WS(',', " + ', '.join(_pk_value(ref, c) for c in pk) + '), 255)'


def trigger_sql(table, columns):
    """CREATE OR REPLACE the three audit triggers of one table.

    Each body declares a CONTINUE HANDLER: a failed audit insert (dsip_audit
    dropped, a value JSON can't hold) leaves the original write alone and is
    lost, instead of failing it. Not covered: a missing DEFINER account
    (error 1449 before the body runs, so every write to the table fails;
    restore dumps with their triggers only where root@localhost exists) and a
    deadlock in the audit insert, which rolls back the whole transaction
    (row_changes is insert-only with an auto-increment key, so none is
    expected). CREATE OR
    REPLACE swaps a trigger in one statement, so no write goes unlogged while
    the triggers are rebuilt. Existing triggers of the same event (upstream's
    on dr_gw_lists and dr_rules) keep running; their order does not matter
    to these, which only read the row."""
    if table not in AUDITED_TABLES:
        raise ValueError(f'not an audited table: {table}')
    if not columns:
        raise ValueError(f'no columns for {table}')
    target = f'{ident(AUDIT_DB)}.{ident(ROW_TABLE)}'
    out = []
    for event, suffix in EVENTS:
        if event == 'INSERT':
            pk, old, new = row_pk(columns, 'NEW'), 'NULL', row_json(columns, 'NEW', table=table)
        elif event == 'DELETE':
            pk, old, new = row_pk(columns, 'OLD'), row_json(columns, 'OLD', table=table), 'NULL'
        else:
            pk, old, new = row_pk(columns, 'NEW'), row_json(columns, 'OLD', True, table), row_json(columns, 'NEW', True, table)
        insert = (
            f'INSERT INTO {target} (`table_name`, `action`, `row_pk`, `old_row`, `new_row`, `actor`, `db_user`)\n'
            f'    VALUES ({sql_str(table)}, {sql_str(event)}, {pk},\n'
            f'        {old},\n'
            f'        {new},\n'
            # CURRENT_USER() in a trigger is its definer: USER() is the client
            "        LEFT(COALESCE(@dsip_actor, USER()), 255), LEFT(USER(), 255))"
        )
        if event == 'UPDATE':
            same = ' AND '.join(_same(c) for c in columns)
            insert = f'IF NOT ({same}) THEN\n  {insert};\nEND IF'
        out.append(
            f'CREATE OR REPLACE DEFINER = CURRENT_USER TRIGGER {ident(trigger_name(table, suffix))}\n'
            f'AFTER {event} ON {ident(table)} FOR EACH ROW\n'
            'BEGIN\n'
            '  DECLARE CONTINUE HANDLER FOR SQLEXCEPTION BEGIN END;\n'
            f'  {insert};\n'
            'END;;'
        )
    return '\n'.join(out)


def triggers_sql(tables, existing=()):
    """All audit triggers, then DROPs for audit triggers of tables that are
    no longer audited or no longer exist. Wrapped in DELIMITER ;; for the
    mysql client."""
    out = ['DELIMITER ;;']
    wanted = set()
    for table in AUDITED_TABLES:
        if table in tables:
            out.append(f'-- {table}')
            out.append(trigger_sql(table, tables[table]))
            wanted.update(trigger_name(table, s) for _, s in EVENTS)
    out.append('DELIMITER ;')
    for name in sorted(set(existing) - wanted):
        out.append(drop_sql(name))
    return '\n'.join(out) + '\n'


def drop_sql(name):
    if not TRIGGER.match(name or ''):
        raise ValueError(f'unexpected trigger name: {name!r}')
    return f'DROP TRIGGER IF EXISTS {ident(name)};'


def remove_sql(existing=()):
    names = {trigger_name(t, s) for t in AUDITED_TABLES for _, s in EVENTS} | set(existing)
    return '\n'.join(drop_sql(n) for n in sorted(names)) + '\n'


def parse_names(lines):
    names = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if not TRIGGER.match(line):
            raise ValueError(f'unexpected trigger name: {line[:80]!r}')
        names.append(line)
    return names


def schema_sql(node):
    """dsip_audit and its tables. Not partitioned: a monthly RANGE partition
    needs ts in every unique key (PRIMARY KEY (id, ts)), and the volume of
    configuration changes and GUI writes stays small. Purge old rows as DB
    root if it ever matters (the application account can't delete)."""
    if not NODE.match(node or ''):
        raise ValueError(f'invalid node name: {node!r}')
    db, n = ident(AUDIT_DB), sql_str(node)
    return f"""CREATE DATABASE IF NOT EXISTS {db} DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
CREATE TABLE IF NOT EXISTS {db}.{ident(ROW_TABLE)} (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `ts` DATETIME(3) NOT NULL DEFAULT NOW(3),
  `dsip_node` VARCHAR(64) NOT NULL DEFAULT {n} COMMENT 'host whose DB was changed (resources/audit/apply.sh)',
  `table_name` VARCHAR(64) NOT NULL,
  `action` ENUM('INSERT','UPDATE','DELETE') NOT NULL,
  `row_pk` VARCHAR(255) NULL DEFAULT NULL COMMENT 'primary key value(s) joined with a comma, NULL without one',
  `old_row` JSON NULL DEFAULT NULL,
  `new_row` JSON NULL DEFAULT NULL,
  `actor` VARCHAR(255) NULL DEFAULT NULL COMMENT '@dsip_actor (<user>@gui), else the client account',
  `db_user` VARCHAR(255) NULL DEFAULT NULL COMMENT 'USER(): the client account and host',
  PRIMARY KEY (`id`),
  KEY `ts` (`ts`),
  KEY `table_row` (`table_name`, `row_pk`, `ts`),
  KEY `actor_ts` (`actor`, `ts`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='row changes of the audited kamailio tables (resources/audit)';
CREATE TABLE IF NOT EXISTS {db}.{ident(REQUEST_TABLE)} (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `ts` DATETIME(3) NOT NULL DEFAULT NOW(3),
  `dsip_node` VARCHAR(64) NOT NULL DEFAULT {n} COMMENT 'host whose GUI served the request (resources/audit/apply.sh)',
  `username` VARCHAR(255) NULL DEFAULT NULL,
  `roles` VARCHAR(255) NULL DEFAULT NULL,
  `auth_source` VARCHAR(32) NOT NULL DEFAULT '',
  `endpoint` VARCHAR(255) NULL DEFAULT NULL,
  `method` VARCHAR(16) NOT NULL DEFAULT '',
  `path` VARCHAR(1024) NOT NULL DEFAULT '' COMMENT 'path and query parameter names, never their values',
  `client_ip` VARCHAR(45) NULL DEFAULT NULL,
  `status` SMALLINT UNSIGNED NULL DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `ts` (`ts`),
  KEY `username_ts` (`username`, `ts`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='GUI and API write requests (gui/util/audit.py)';
"""


def grants_sql(user, lines):
    """GRANT SELECT ON dsip_audit.* and INSERT on gui_requests to every host of the account.
    lines: user<TAB>host rows from mysql.user."""
    if not NAME_USER.match(user or ''):
        raise ValueError(f'invalid DB user name: {user!r}')
    out = []
    for line in lines:
        line = line.rstrip('\n')
        if not line:
            continue
        parts = line.split('\t')
        if len(parts) != 2 or parts[0] != user or not HOST.fullmatch(parts[1]):
            raise ValueError(f'unexpected mysql.user row: {line[:80]!r}')
        # _ is a wildcard in a DB-level grant: escaped, it names only dsip_audit.
        # INSERT only on gui_requests: the application must not be able to
        # add forged rows to row_changes (the triggers write it as their definer)
        to = f'{sql_str(user)}@{sql_str(parts[1])}'
        out.append(f'GRANT SELECT ON `{AUDIT_DB.replace("_", chr(92) + "_")}`.* TO {to};')
        out.append(f'GRANT INSERT ON `{AUDIT_DB}`.`gui_requests` TO {to};')
    if not out:
        raise ValueError(f'no account named {user} in mysql.user')
    return '\n'.join(out) + '\n'


# `mysql -B` (batch mode) writes \0 \n \t \\ as escapes; nothing else
_BATCH_ESC = {'0': '\0', 'n': '\n', 't': '\t', '\\': '\\'}
GRANTEE = re.compile(r"^'([^']*)'@'([^']*)'$")
# a schema grant may be a pattern: % wildcard, \_ and \% escaped
GRANT_SCHEMA = re.compile(r'^(?:[A-Za-z0-9_$%-]|\\[_%]){1,128}$')
GRANT_TABLE = re.compile(r'^[A-Za-z0-9_$]{1,64}$')


def unescape_batch(field):
    out = []
    i = 0
    while i < len(field):
        c = field[i]
        if c != '\\':
            out.append(c)
            i += 1
            continue
        nxt = field[i + 1:i + 2]
        if nxt not in _BATCH_ESC:
            raise ValueError(f'unexpected escape in a DB reply: {field[:80]!r}')
        out.append(_BATCH_ESC[nxt])
        i += 2
    return ''.join(out)


def quote_ident(name):
    return '`' + name.replace('`', '``') + '`'


def revokes_sql(user, lines):
    """REVOKE TRIGGER for each schema- or table-level grant row of the account.
    lines: kind<TAB>GRANTEE<TAB>schema<TAB>table rows as `mysql -N -B` prints
    them (the client escapes a backslash, so an escaped-underscore schema
    grant arrives doubled). Global grants are not handled here."""
    if not NAME_USER.match(user or ''):
        raise ValueError(f'invalid DB user name: {user!r}')
    out = []
    for line in lines:
        line = line.rstrip('\n')
        if not line:
            continue
        parts = line.split('\t')
        if len(parts) != 4:
            raise ValueError(f'unexpected TRIGGER grant row: {line[:80]!r}')
        kind, grantee, schema, table = (unescape_batch(p) for p in parts)
        # fullmatch: `$` would also accept a trailing newline that
        # unescape_batch decoded from the batch output
        m = GRANTEE.fullmatch(grantee)
        if kind not in ('schema', 'table') or not m or m.group(1) != user or not HOST.fullmatch(m.group(2)) \
                or not GRANT_SCHEMA.fullmatch(schema) \
                or (kind == 'table' and not GRANT_TABLE.fullmatch(table)) or (kind == 'schema' and table):
            raise ValueError(f'unexpected TRIGGER grant, revoke it by hand: {line[:80]!r}')
        target = quote_ident(schema) + ('.' + quote_ident(table) if kind == 'table' else '.*')
        out.append(f'REVOKE TRIGGER ON {target} FROM {sql_str(user)}@{sql_str(m.group(2))};')
    return '\n'.join(out) + '\n' if out else ''


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('columns-query')
    sub.add_parser('stale-query')
    sub.add_parser('tables')
    p = sub.add_parser('schema')
    p.add_argument('--node', required=True)
    p = sub.add_parser('triggers')
    p.add_argument('--stale', default='', help='file with existing audit trigger names')
    p = sub.add_parser('grants')
    p.add_argument('--user', required=True)
    p = sub.add_parser('revokes')
    p.add_argument('--user', required=True)
    sub.add_parser('remove')
    args = ap.parse_args(argv)
    try:
        if args.cmd == 'columns-query':
            print(columns_query())
        elif args.cmd == 'stale-query':
            print(stale_query())
        elif args.cmd == 'tables':
            print('\n'.join(AUDITED_TABLES))
        elif args.cmd == 'schema':
            sys.stdout.write(schema_sql(args.node))
        elif args.cmd == 'triggers':
            existing = []
            if args.stale:
                with open(args.stale) as fh:
                    existing = parse_names(fh)
            sys.stdout.write(triggers_sql(parse_columns(sys.stdin), existing))
        elif args.cmd == 'grants':
            sys.stdout.write(grants_sql(args.user, sys.stdin))
        elif args.cmd == 'revokes':
            sys.stdout.write(revokes_sql(args.user, sys.stdin))
        elif args.cmd == 'remove':
            sys.stdout.write(remove_sql(parse_names(sys.stdin)))
    except ValueError as ex:
        print(f'audit_sql.py: {ex}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
