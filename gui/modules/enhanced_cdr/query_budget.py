"""Wall-clock database budget for one enhanced-CDR request.

The GUI runs on bjoern: one process, one thread. A request that spends 90 s
in MariaDB (a wide date range on a busy gateway group) blocks every other
page, the login page and /redress for those 90 s, and requests queued behind
it time out at nginx while bjoern still computes them. That froze the admin
site for minutes at a time (diagnosed 2026-12-05).

BudgetedSession wraps a SQLAlchemy session for one request. Every read
statement (SELECT / WITH / parenthesised SELECT) runs as

    SET STATEMENT max_statement_time=<seconds left> FOR <statement>

so MariaDB itself aborts it (error 1969) once the request's budget is spent.
Writes and DDL pass through unchanged. No session variable is set, so nothing
leaks to the next user of the pooled connection.

No Flask or SQLAlchemy import here: the text() factory is passed in, which
keeps this unit-testable without the GUI's virtualenv.
"""
import re
import time

DEFAULT_BUDGET_SEC = 30.0
MIN_STATEMENT_SEC = 0.5           # less than this left: refuse instead of starting
STATEMENT_TIMEOUT_ERRNO = 1969    # ER_STATEMENT_TIMEOUT

_READ_RE = re.compile(r'^\s*\(*\s*(SELECT|WITH)\b', re.I)


class QueryBudgetExceeded(Exception):
    """The request used up its database time before starting another query."""


def budget_seconds(settings_module, default=DEFAULT_BUDGET_SEC):
    """ENHANCED_CDR_DB_BUDGET_SEC from settings.py, falling back to the default
    when absent or not a positive number."""
    try:
        v = float(getattr(settings_module, 'ENHANCED_CDR_DB_BUDGET_SEC', default))
    except (TypeError, ValueError):
        return default
    return v if v > 0 else default


def is_budget_error(exc):
    """True for our own refusal or MariaDB's max_statement_time abort, however
    the driver/SQLAlchemy wrapped it."""
    if isinstance(exc, QueryBudgetExceeded):
        return True
    for e in (exc, getattr(exc, 'orig', None)):
        args = getattr(e, 'args', None) or ()
        if args and args[0] == STATEMENT_TIMEOUT_ERRNO:
            return True
    # Not just 'max_statement_time': SQLAlchemy puts the statement in str(exc)
    # ("[SQL: SET STATEMENT max_statement_time=... FOR ...]"), so every error
    # on a budgeted read would contain it.
    return 'max_statement_time exceeded' in str(exc)


def budget_message(seconds):
    return (f'This report needed more than {seconds:g} s of database time and was stopped '
            f'so the admin site stays usable for everyone else. Narrow the date range or '
            f'add a search, then try again.')


class BudgetedSession:
    """Proxy for a session: execute() caps reads by the time left, everything
    else (rollback, close, query, ...) goes straight to the wrapped session."""

    def __init__(self, db, seconds, make_text, clock=time.monotonic):
        self._db = db
        self._text = make_text
        self._clock = clock
        self.seconds = seconds
        self.deadline = clock() + seconds

    def remaining(self):
        return self.deadline - self._clock()

    def execute(self, clause, *args, **kwargs):
        sql = getattr(clause, 'text', clause if isinstance(clause, str) else None)
        if isinstance(sql, str) and _READ_RE.match(sql):
            left = self.remaining()
            if left < MIN_STATEMENT_SEC:
                raise QueryBudgetExceeded(f'database budget of {self.seconds:g} s used up')
            clause = self._text(f'SET STATEMENT max_statement_time={left:.2f} FOR {sql}')
        return self._db.execute(clause, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._db, name)
