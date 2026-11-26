import os
import sys
# this package's own dir isn't on sys.path just because "modules.ocnfraud" was
# imported (only the gui root is, per the sys.path.insert(0, '/etc/dsiprouter/gui')
# convention used throughout this codebase) -- add it here, once, so every
# submodule's bare sibling imports (from db import connection, etc.) resolve
# regardless of whether they're run standalone or imported as modules.ocnfraud.x
_pkg_dir = os.path.dirname(__file__)
if _pkg_dir not in sys.path:
    sys.path.insert(0, _pkg_dir)
