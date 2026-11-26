#!/usr/bin/env python3
"""
Top-level entrypoint for the GPU-slots poller daemon -- lives here for the
same sys.path reason as ai_screening_cli.py: this file's own directory
(/opt/dsiprouter/gui) needs to be on sys.path for the bare util/database
imports inside modules/ai_screening/db.py to resolve, which running
modules/ai_screening/slots_poller.py directly does not get for free.
"""
import sys

if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from modules.ai_screening import slots_poller

if __name__ == "__main__":
    slots_poller.main()
