"""
The ONLY path that writes to ocn_blocklist and enforces a block in the live
Kamailio route. Always run manually by a human -- nothing in this codebase
calls this automatically. Intended to be run after an escalation reaches
READY_TO_BLOCK (see escalation.py) and a person has confirmed no adequate
reply came back from the carrier.

Reloads the "ocnblock" htable via Kamailio's JSONRPC interface (see
htable_reload.py) so the block takes effect immediately without restarting
kamailio.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import argparse

from .db import connection
from . import escalation
from .htable_reload import reload_htable

INSERT_SQL = """
    INSERT INTO ocn_blocklist (ocn_code, blocked_by, reason)
    VALUES (%(ocn_code)s, %(blocked_by)s, %(reason)s)
    ON DUPLICATE KEY UPDATE blocked_at = NOW(), blocked_by = %(blocked_by)s, reason = %(reason)s
"""

MARK_BLOCKED_SQL = "UPDATE ocn_escalation SET status = 'BLOCKED' WHERE ocn_code = %(ocn_code)s AND status != 'BLOCKED'"
DELETE_BLOCK_SQL = "DELETE FROM ocn_blocklist WHERE ocn_code = %(ocn_code)s"


def _reload_ocnblock_htable():
    try:
        return reload_htable('ocnblock')
    except Exception as ex:
        raise RuntimeError(f"ocn_blocklist DB row written but htable reload failed: {ex}")


def block(ocn_code, blocked_by, reason):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(INSERT_SQL, {'ocn_code': ocn_code, 'blocked_by': blocked_by, 'reason': reason})
            cur.execute(MARK_BLOCKED_SQL, {'ocn_code': ocn_code})
    return _reload_ocnblock_htable()


def unblock(ocn_code):
    """Reverses a block -- e.g. blocked in error, or the carrier resolved things after the fact."""
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(DELETE_BLOCK_SQL, {'ocn_code': ocn_code})
    return _reload_ocnblock_htable()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_block = sub.add_parser('block')
    p_block.add_argument('ocn_code')
    p_block.add_argument('--by', required=True, help='Who authorized this block (name/username)')
    p_block.add_argument('--reason', required=True)

    p_unblock = sub.add_parser('unblock')
    p_unblock.add_argument('ocn_code')

    args = parser.parse_args()

    if args.cmd == 'block':
        reload_output = block(args.ocn_code, args.by, args.reason)
        print(f"{args.ocn_code} added to ocn_blocklist and htable reloaded: {reload_output}")
    elif args.cmd == 'unblock':
        reload_output = unblock(args.ocn_code)
        print(f"{args.ocn_code} removed from ocn_blocklist and htable reloaded: {reload_output}")
