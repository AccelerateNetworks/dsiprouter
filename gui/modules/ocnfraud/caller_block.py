"""
The ONLY path that writes to ocn_caller_blocklist and enforces a block in
the live Kamailio route. Unlike ocn_block.py (OCN-level, only ever written
after an 8-day carrier escalation deadline), this is a manually-curated
list of specific caller ID numbers a human has already decided to block
outright (e.g. known insurance/debt-collection/merchant spam callers) --
there's no escalation lifecycle tied to this, so no MARK_BLOCKED-style
side table update.

Reloads the "tnblock" htable via Kamailio's JSONRPC interface (see
htable_reload.py) so the block takes effect immediately without restarting
kamailio.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import argparse

from .db import connection
from .htable_reload import reload_htable

INSERT_SQL = """
    INSERT INTO ocn_caller_blocklist (caller_tn, blocked_by, reason_code)
    VALUES (%(caller_tn)s, %(blocked_by)s, %(reason_code)s)
    ON DUPLICATE KEY UPDATE blocked_at = NOW(), blocked_by = %(blocked_by)s, reason_code = %(reason_code)s
"""

LIST_SQL = "SELECT * FROM ocn_caller_blocklist ORDER BY blocked_at DESC"
DELETE_BLOCK_SQL = "DELETE FROM ocn_caller_blocklist WHERE caller_tn = %(caller_tn)s"


def _reload_tnblock_htable():
    try:
        return reload_htable('tnblock')
    except Exception as ex:
        raise RuntimeError(f"ocn_caller_blocklist DB row written but htable reload failed: {ex}")


def list_blocklist():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_SQL)
            return cur.fetchall()


def block(caller_tn, blocked_by, reason_code):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(INSERT_SQL, {'caller_tn': caller_tn, 'blocked_by': blocked_by, 'reason_code': reason_code})
    return _reload_tnblock_htable()


def unblock(caller_tn):
    """Reverses a block -- e.g. blocked in error, or a number was reassigned/reclaimed since."""
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(DELETE_BLOCK_SQL, {'caller_tn': caller_tn})
    return _reload_tnblock_htable()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_block = sub.add_parser('block')
    p_block.add_argument('caller_tn')
    p_block.add_argument('--by', required=True, help='Who authorized this block (name/username)')
    p_block.add_argument('--reason', required=True, help='Classification, e.g. Insurance, Debt, Merchant')

    p_unblock = sub.add_parser('unblock')
    p_unblock.add_argument('caller_tn')

    args = parser.parse_args()

    if args.cmd == 'block':
        reload_output = block(args.caller_tn, args.by, args.reason)
        print(f"{args.caller_tn} added to ocn_caller_blocklist and htable reloaded: {reload_output}")
    elif args.cmd == 'unblock':
        reload_output = unblock(args.caller_tn)
        print(f"{args.caller_tn} removed from ocn_caller_blocklist and htable reloaded: {reload_output}")
