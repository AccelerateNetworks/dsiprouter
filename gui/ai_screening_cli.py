#!/usr/bin/env python3
"""
Top-level entrypoint for the AI call screening config CLI -- lives here
(not inside modules/ai_screening/) for the same reason dsiprouter_cron.py
does: running `python3 /opt/dsiprouter/gui/ai_screening_cli.py ...` puts
this file's own directory (/opt/dsiprouter/gui) at sys.path[0] automatically,
which is what makes the bare `util`/`database`/`modules` package imports
inside modules/ai_screening/db.py resolve. Invoking
modules/ai_screening/cli.py directly does NOT get that for free (sys.path[0]
would be modules/ai_screening instead), so this thin wrapper is the actual
supported entrypoint, not modules/ai_screening/cli.py itself.

Usage: /opt/dsiprouter/venv/bin/python3 /opt/dsiprouter/gui/ai_screening_cli.py <command> ...
(same invocation style as dsiprouter_cron.py's cron entries in crontab)
"""
import sys

if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from modules.ai_screening import cli

if __name__ == "__main__":
    cli.main()
