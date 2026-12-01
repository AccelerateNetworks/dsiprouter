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

    def make(self, path, age=0, mode=0o644):
        with open(path, 'w') as fh:
            fh.write('{}')
        os.chmod(path, mode)
        os.utime(path, (time.time() - age, time.time() - age))

    def test_first_location_wins_and_missing_is_none(self):
        m = load()
        m.STATE_OWNER_UID = os.getuid()
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, 'a'), os.path.join(d, 'b')
            m.INGEST_STATE_FILES = [a, b]
            self.assertIsNone(m._ingest_saved_at())
            self.make(b)                       # an older location, newer mtime
            self.make(a, age=100)
            self.assertAlmostEqual(m._ingest_saved_at(), os.stat(a).st_mtime)

    def test_untrusted_files_ignored(self):
        m = load()
        m.STATE_OWNER_UID = os.getuid()
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, 'a'), os.path.join(d, 'b')
            m.INGEST_STATE_FILES = [a, b]
            self.make(b)
            os.symlink(b, a)                   # symlink in the first location
            with mock.patch.object(m, '_log'):
                self.assertIsNone(m._ingest_saved_at())
            os.remove(a)
            self.make(a, mode=0o666)           # writable by others
            with mock.patch.object(m, '_log'):
                self.assertIsNone(m._ingest_saved_at())
            os.chmod(a, 0o644)
            m.STATE_OWNER_UID = os.getuid() + 1   # not owned by "root"
            with mock.patch.object(m, '_log'):
                self.assertIsNone(m._ingest_saved_at())

    def test_lock_in_root_dir_not_tmp(self):
        m = load()
        m.STATE_OWNER_UID = os.getuid()
        with tempfile.TemporaryDirectory() as d:
            m.LOCK_DIR = os.path.join(d, 'state')
            fd = m._lock('evaluate')
            self.assertIsNotNone(fd)
            self.assertIsNone(m._lock('evaluate'))     # second holder refused
            os.close(fd)
            self.assertEqual(os.stat(m.LOCK_DIR).st_mode & 0o777, 0o700)
            victim = os.path.join(d, 'victim')
            open(victim, 'w').close()
            os.symlink(victim, os.path.join(m.LOCK_DIR, m.LOCK_NAME.format(mode='rebuild')))
            with self.assertRaises(OSError):
                m._lock('rebuild')
        self.assertFalse(hasattr(m, 'LOCK_FILE'))

    def test_override(self):
        with mock.patch.dict(os.environ, {'STIRSHAKEN_INGEST_STATE': '/x/state.json'}):
            m = load()
        self.assertEqual(m.INGEST_STATE_FILES, ['/x/state.json'])


if __name__ == '__main__':
    unittest.main()
