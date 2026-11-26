import os
import sys
# same convention as modules/ocnfraud/__init__.py: this package's own dir
# isn't on sys.path just because "modules.ai_screening" was imported (only
# the gui root is) -- add it here, once, so submodules' bare sibling imports
# resolve regardless of whether they're run standalone or imported as
# modules.ai_screening.x
_pkg_dir = os.path.dirname(__file__)
if _pkg_dir not in sys.path:
    sys.path.insert(0, _pkg_dir)
