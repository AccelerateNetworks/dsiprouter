"""
Tracks the 8-day escalation clock per OCN.

`open` is meant to be run manually by a human right after they actually
send a drafted notice email (report.py) -- this script never sends
anything itself. `check-deadlines` is safe to run unattended on a daily
cron: it only flips status to READY_TO_BLOCK and returns the list for an
internal alert email to Trust & Safety -- it never touches ocn_blocklist or
the live Kamailio route. Only ocn_block.py (run manually) does that.
"""
import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

import argparse
from datetime import datetime

from .db import connection
from .registry import EXEMPT_OCNS

DEADLINE_DAYS = 8

OPEN_EXISTING_SQL = """
    SELECT id FROM ocn_escalation
    WHERE ocn_code = %(ocn_code)s AND status NOT IN ('RESOLVED', 'BLOCKED')
    ORDER BY id DESC LIMIT 1
"""

INSERT_SQL = """
    INSERT INTO ocn_escalation (ocn_code, first_notice_sent_at, last_notice_sent_at, notice_count, deadline_at, status)
    VALUES (%(ocn_code)s, %(sent_at)s, %(sent_at)s, 1, %(sent_at)s + INTERVAL %(deadline_days)s DAY, 'OPEN')
"""

BUMP_SQL = """
    UPDATE ocn_escalation
    SET last_notice_sent_at = NOW(), notice_count = notice_count + 1
    WHERE id = %(id)s
"""

LIST_SQL = """
    SELECT ocn_code, status, first_notice_sent_at, deadline_at, notice_count,
           DATEDIFF(deadline_at, NOW()) AS days_remaining
    FROM ocn_escalation
    WHERE status NOT IN ('RESOLVED', 'BLOCKED')
    ORDER BY deadline_at ASC
"""

PAST_DEADLINE_SQL = """
    SELECT id, ocn_code, deadline_at FROM ocn_escalation
    WHERE status IN ('OPEN', 'AWAITING_REPLY') AND deadline_at < NOW()
"""

MARK_READY_SQL = "UPDATE ocn_escalation SET status = 'READY_TO_BLOCK' WHERE id = %(id)s"

RESOLVE_SQL = "UPDATE ocn_escalation SET status = %(status)s, notes = %(notes)s WHERE ocn_code = %(ocn_code)s AND status NOT IN ('RESOLVED', 'BLOCKED')"


def open_escalation(ocn_code, deadline_days=DEADLINE_DAYS, sent_at=None):
    """
    sent_at lets you backdate the notice (e.g. a notice that was actually
    emailed days ago, before this tracker existed for that OCN) so the
    deadline reflects reality instead of resetting the clock in the
    carrier's favor. Defaults to now.
    """
    if ocn_code in EXEMPT_OCNS:
        raise ValueError(f"OCN {ocn_code} is exempt from escalation -- see registry.EXEMPT_OCNS")

    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(OPEN_EXISTING_SQL, {'ocn_code': ocn_code})
            existing = cur.fetchone()
            if existing:
                cur.execute(BUMP_SQL, {'id': existing['id']})
                return existing['id']
            cur.execute(INSERT_SQL, {
                'ocn_code': ocn_code,
                'deadline_days': deadline_days,
                'sent_at': sent_at or datetime.now(),
            })
            return cur.lastrowid


def list_open():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(LIST_SQL)
            return cur.fetchall()


def check_deadlines():
    """Flip anything past deadline to READY_TO_BLOCK; return what changed."""
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(PAST_DEADLINE_SQL)
            past_due = cur.fetchall()
            for row in past_due:
                cur.execute(MARK_READY_SQL, {'id': row['id']})
    return past_due


def resolve(ocn_code, status='RESOLVED', notes=''):
    if status not in ('RESOLVED', 'AWAITING_REPLY'):
        raise ValueError("status must be RESOLVED or AWAITING_REPLY (BLOCKED is set by ocn_block.py)")
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(RESOLVE_SQL, {'status': status, 'notes': notes, 'ocn_code': ocn_code})
            return cur.rowcount


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_open = sub.add_parser('open', help='Start/renew the 8-day clock after sending a notice email')
    p_open.add_argument('ocn_code')
    p_open.add_argument('--sent-at', default=None, help='Backdate the notice, e.g. "2026-08-06" (default: now)')

    sub.add_parser('list', help='List open escalations and days remaining')
    sub.add_parser('check-deadlines', help='Flip past-deadline escalations to READY_TO_BLOCK')

    p_resolve = sub.add_parser('resolve', help='Mark an escalation resolved or awaiting reply')
    p_resolve.add_argument('ocn_code')
    p_resolve.add_argument('--status', default='RESOLVED', choices=['RESOLVED', 'AWAITING_REPLY'])
    p_resolve.add_argument('--notes', default='')

    args = parser.parse_args()

    if args.cmd == 'open':
        eid = open_escalation(args.ocn_code, sent_at=args.sent_at)
        print(f"escalation #{eid} open for {args.ocn_code}, deadline {DEADLINE_DAYS} days from {args.sent_at or 'now'}")
    elif args.cmd == 'list':
        for row in list_open():
            print(f"{row['ocn_code']}\t{row['status']}\tdays_remaining={row['days_remaining']}\tdeadline={row['deadline_at']}")
    elif args.cmd == 'check-deadlines':
        changed = check_deadlines()
        for row in changed:
            print(f"{row['ocn_code']} is READY_TO_BLOCK (deadline was {row['deadline_at']})")
        if not changed:
            print("no escalations past deadline")
    elif args.cmd == 'resolve':
        n = resolve(args.ocn_code, status=args.status, notes=args.notes)
        print(f"updated {n} escalation row(s) for {args.ocn_code} -> {args.status}")
