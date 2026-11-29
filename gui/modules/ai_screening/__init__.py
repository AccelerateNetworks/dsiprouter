import sys
# Submodules import their siblings package-relative (from .db import ...).
# Do not put this package's own dir on sys.path: ocnfraud and ai_screening
# both have db.py and htable_reload.py, and bare imports of those resolved to
# whichever package was imported first. Only the gui settings dir goes first,
# the same convention as dsiprouter.py, so standalone runs find settings:
#   cd /opt/dsiprouter/gui && /opt/dsiprouter/venv/bin/python -m modules.ai_screening.<name>
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')
