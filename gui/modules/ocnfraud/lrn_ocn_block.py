"""
The ONLY path that should write to dsip_lrn_ocn_blocklist.enforce and push the
change into the live Kamailio route -- same role ocn_block.py plays for
ocn_blocklist and caller_block.py for ocn_caller_blocklist.

What this list means: the caller ID's CARRIER OF RECORD (from an LRN dip -- see
lrn.py), not the OCN that signed the call. A row with enforce = 1 causes
route[LRN_OCN_BLOCK_CHECK] to 503 any call whose caller ID is hosted at that
OCN *and* which arrives with only a C (gateway) attestation from the Feature
Group D tandem. Calls signed A or B, and calls signed by anyone other than the
tandem, are never touched by this list.

Rows are seeded from defaults/dsip_lrn_ocn_blocklist.sql with enforce already
set; this module exists for changing that afterwards. Rows are never deleted by
enable()/disable() -- flipping enforce to 0 keeps the carrier, its measured
footprint and the reason it was considered, which is the point of keeping the
recommended-but-off rows in the table at all.

Reloads the "lrnocnblock" htable through the same JSONRPC interface as
htable_reload.py, so a change takes effect immediately without restarting
kamailio.
"""
import os
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')
# see lrn.py for why this is appended rather than inserted at 0
_gui_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _gui_root not in sys.path:
    sys.path.append(_gui_root)

import argparse

from .db import connection
from .htable_reload import reload_htable

UPSERT_SQL = """
    INSERT INTO dsip_lrn_ocn_blocklist (ocn_code, carrier_name, enforce, reason, carrier_group, added_by)
    VALUES (%(ocn_code)s, %(carrier_name)s, %(enforce)s, %(reason)s, %(carrier_group)s, %(added_by)s)
    ON DUPLICATE KEY UPDATE
        enforce = VALUES(enforce), reason = VALUES(reason), added_by = VALUES(added_by),
        carrier_name = COALESCE(NULLIF(VALUES(carrier_name), ''), carrier_name),
        carrier_group = COALESCE(NULLIF(VALUES(carrier_group), ''), carrier_group)
"""

SET_ENFORCE_SQL = """
    UPDATE dsip_lrn_ocn_blocklist SET enforce = %(enforce)s, added_by = %(added_by)s
    WHERE ocn_code = %(ocn_code)s
"""

SET_ENFORCE_GROUP_SQL = """
    UPDATE dsip_lrn_ocn_blocklist SET enforce = %(enforce)s, added_by = %(added_by)s
    WHERE carrier_group = %(carrier_group)s
"""

LIST_SQL = """
    SELECT ocn_code, carrier_name, enforce, never_block, carrier_group, reason, added_by, updated_at
    FROM dsip_lrn_ocn_blocklist
    ORDER BY enforce DESC, carrier_group, ocn_code
"""


SPID_SET_ENFORCE_SQL = """
    UPDATE dsip_lrn_spid_blocklist SET enforce = %(enforce)s, added_by = %(added_by)s
    WHERE spid = %(spid)s
"""

SPID_LIST_SQL = """
    SELECT spid, carrier_name, enforce, never_block, carrier_group, reason, added_by, updated_at
    FROM dsip_lrn_spid_blocklist
    ORDER BY enforce DESC, carrier_group, spid
"""


def _reload():
    try:
        return reload_htable('lrnocnblock')
    except Exception as ex:
        raise RuntimeError(f"dsip_lrn_ocn_blocklist row written but htable reload failed: {ex}")


def _reload_spid():
    try:
        return reload_htable('lrnspidblock')
    except Exception as ex:
        raise RuntimeError(f"dsip_lrn_spid_blocklist row written but htable reload failed: {ex}")


def list_spid_blocklist():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(SPID_LIST_SQL)
            return cur.fetchall()


class NeverBlockError(RuntimeError):
    """Raised on an attempt to enforce a row marked never_block."""


def _assert_not_never_block(table, key_col, key):
    """
    never_block is a sticky rail, not a default. It marks carriers where a C
    attestation from the transit tandem is the ONLY way their traffic ever
    arrives -- carriers whose numbers essentially nobody signs -- so blocking
    them rejects the call outright rather than closing a bypass. Onvoy (505B),
    Verizon Wireless (6006), Teleport (7125) and MCImetro (7229) are on it.
    Turning one on is not a judgement call to be made from a CLI flag; clear the
    column deliberately, with evidence, if that ever genuinely changes.
    """
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(f'SELECT never_block, carrier_name, reason FROM {table} '
                        f'WHERE {key_col} = %(key)s', {'key': key})
            row = cur.fetchone()
    if row and row['never_block']:
        raise NeverBlockError(
            f"{key} ({row['carrier_name']}) is marked never_block and will not be enforced.\n"
            f"  {row['reason']}"
        )


def set_spid_enforce(spid, enforce, added_by):
    """
    Flips one SPID row. This is the high-leverage switch: one SPID stands in for
    a carrier's entire per-state OCN range, so enabling one here can cover
    dozens of OCNs at once -- check the row's `reason` for the measured volume
    before flipping it on.

    Refuses to enable a never_block row (see _assert_not_never_block).
    """
    if enforce:
        _assert_not_never_block('dsip_lrn_spid_blocklist', 'spid', spid)
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(SPID_SET_ENFORCE_SQL,
                        {'spid': spid, 'enforce': 1 if enforce else 0, 'added_by': added_by})
    return _reload_spid()


def list_blocklist():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_SQL)
            return cur.fetchall()


def add(ocn_code, carrier_name, reason, added_by, carrier_group='', enforce=True):
    """Adds (or re-points) one carrier-of-record OCN and reloads the live htable."""
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(UPSERT_SQL, {
                'ocn_code': ocn_code, 'carrier_name': carrier_name, 'enforce': 1 if enforce else 0,
                'reason': reason, 'carrier_group': carrier_group, 'added_by': added_by,
            })
    return _reload()


def set_enforce(ocn_code, enforce, added_by):
    """Flips one existing row's enforce flag. Returns the htable reload output."""
    if enforce:
        _assert_not_never_block('dsip_lrn_ocn_blocklist', 'ocn_code', ocn_code)
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(SET_ENFORCE_SQL,
                        {'ocn_code': ocn_code, 'enforce': 1 if enforce else 0, 'added_by': added_by})
    return _reload()


def set_enforce_group(carrier_group, enforce, added_by):
    """
    Flips a whole carrier_group at once -- the useful unit in practice, since a
    single carrier holds one OCN per state (Level 3 alone has 20 here) and
    enabling half of them just makes the block depend on which state the caller
    ID happens to be rate-centred in.
    """
    # never_block rows are skipped rather than failing the whole group, so a
    # group that mixes blockable and never-block carriers still does the right
    # thing for the rest -- but the caller is told which were left alone.
    skipped = []
    with connection() as conn:
        with conn.cursor() as cur:
            if enforce:
                cur.execute('SELECT ocn_code, carrier_name FROM dsip_lrn_ocn_blocklist '
                            'WHERE carrier_group = %(g)s AND never_block = 1', {'g': carrier_group})
                skipped = [f"{r['ocn_code']} ({r['carrier_name']})" for r in cur.fetchall()]
            cur.execute(SET_ENFORCE_GROUP_SQL + (' AND never_block = 0' if enforce else ''),
                        {'carrier_group': carrier_group, 'enforce': 1 if enforce else 0,
                         'added_by': added_by})
    out = _reload()
    if skipped:
        out = f"{out}  [never_block, left disabled: {', '.join(skipped)}]"
    return out


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='cmd', required=True)

    sub.add_parser('list', help='Show every OCN row and whether it is enforced')
    sub.add_parser('list-spid', help='Show every SPID row and whether it is enforced')

    p_son = sub.add_parser('enable-spid', help='Set enforce=1 for one SPID (covers a whole carrier)')
    p_son.add_argument('spid')
    p_son.add_argument('--by', required=True)

    p_soff = sub.add_parser('disable-spid', help='Set enforce=0 for one SPID')
    p_soff.add_argument('spid')
    p_soff.add_argument('--by', required=True)

    p_add = sub.add_parser('add', help='Add a carrier-of-record OCN to the blocklist')
    p_add.add_argument('ocn_code')
    p_add.add_argument('--name', default='', help='Carrier name, for logs and the GUI')
    p_add.add_argument('--group', default='', help='carrier_group, so the whole carrier can be toggled at once')
    p_add.add_argument('--by', required=True, help='Who authorized this (name/username)')
    p_add.add_argument('--reason', required=True)

    p_on = sub.add_parser('enable', help='Set enforce=1 for one OCN')
    p_on.add_argument('ocn_code')
    p_on.add_argument('--by', required=True)

    p_off = sub.add_parser('disable', help='Set enforce=0 for one OCN (keeps the row)')
    p_off.add_argument('ocn_code')
    p_off.add_argument('--by', required=True)

    p_gon = sub.add_parser('enable-group', help='Set enforce=1 for every OCN in a carrier_group')
    p_gon.add_argument('carrier_group')
    p_gon.add_argument('--by', required=True)

    p_goff = sub.add_parser('disable-group', help='Set enforce=0 for every OCN in a carrier_group')
    p_goff.add_argument('carrier_group')
    p_goff.add_argument('--by', required=True)

    args = parser.parse_args()

    if args.cmd == 'list':
        rows = list_blocklist()
        live = sum(1 for r in rows if r['enforce'])
        print(f"{len(rows)} row(s), {live} enforced\n")
        print(f"{'OCN':7}{'live':6}{'carrier':40} group")
        for r in rows:
            print(f"{r['ocn_code']:7}{('YES' if r['enforce'] else '-'):6}"
                  f"{r['carrier_name'][:38]:40} {r['carrier_group']}")
    elif args.cmd == 'list-spid':
        rows = list_spid_blocklist()
        live = sum(1 for r in rows if r['enforce'])
        never = sum(1 for r in rows if r.get('never_block'))
        print(f"{len(rows)} SPID row(s), {live} enforced, {never} marked NEVER-block\n")
        print(f"{'SPID':7}{'state':8}{'carrier':46} group")
        for r in rows:
            state = 'NEVER' if r.get('never_block') else ('YES' if r['enforce'] else '-')
            print(f"{r['spid']:7}{state:8}{r['carrier_name'][:44]:46} {r['carrier_group']}")
    elif args.cmd in ('enable-spid', 'disable-spid'):
        want = args.cmd == 'enable-spid'
        try:
            out = set_spid_enforce(args.spid, want, args.by)
        except NeverBlockError as ex:
            print(f"REFUSED: {ex}", file=sys.stderr)
            raise SystemExit(2)
        print(f"SPID {args.spid} enforce={int(want)} and htable reloaded: {out}")
    elif args.cmd == 'add':
        out = add(args.ocn_code, args.name, args.reason, args.by, carrier_group=args.group)
        print(f"{args.ocn_code} added with enforce=1 and htable reloaded: {out}")
    elif args.cmd in ('enable', 'disable'):
        want = args.cmd == 'enable'
        try:
            out = set_enforce(args.ocn_code, want, args.by)
        except NeverBlockError as ex:
            print(f"REFUSED: {ex}", file=sys.stderr)
            raise SystemExit(2)
        print(f"{args.ocn_code} enforce={int(want)} and htable reloaded: {out}")
    elif args.cmd in ('enable-group', 'disable-group'):
        want = args.cmd == 'enable-group'
        out = set_enforce_group(args.carrier_group, want, args.by)
        print(f"group {args.carrier_group!r} enforce={int(want)} and htable reloaded: {out}")
