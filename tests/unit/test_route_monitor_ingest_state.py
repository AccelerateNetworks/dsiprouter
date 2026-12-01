"""scripts/stirshaken_route_monitor.py finds the ingest state wherever the
ingest job keeps it (it moved out of the code tree)."""
import importlib.util
import os
import tempfile
import time
import unittest
from unittest import mock

from _helpers import REPO


def load():
    spec = importlib.util.spec_from_file_location(
        'route_monitor', os.path.join(REPO, 'scripts', 'stirshaken_route_monitor.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class IngestState(unittest.TestCase):

    def test_default_candidates_cover_every_location(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('STIRSHAKEN_INGEST_STATE', None)
            m = load()
        self.assertEqual(m.INGEST_STATE_FILES[0], '/var/lib/dsiprouter-ingest/stirshaken_ingest_state.json')
        self.assertIn('/var/lib/dsiprouter/stirshaken_ingest_state.json', m.INGEST_STATE_FILES)

    def test_newest_found_wins_and_missing_is_none(self):
        m = load()
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, 'a'), os.path.join(d, 'b')
            m.INGEST_STATE_FILES = [a, b]
            self.assertIsNone(m._ingest_saved_at())
            open(b, 'w').close()
            os.utime(b, (time.time() - 100, time.time() - 100))
            open(a, 'w').close()
            self.assertAlmostEqual(m._ingest_saved_at(), os.stat(a).st_mtime)

    def test_override(self):
        with mock.patch.dict(os.environ, {'STIRSHAKEN_INGEST_STATE': '/x/state.json'}):
            m = load()
        self.assertEqual(m.INGEST_STATE_FILES, ['/x/state.json'])


if __name__ == '__main__':
    unittest.main()
