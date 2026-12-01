"""scripts/stirshaken_verification_ingest.py keeps its offsets outside the
code tree and carries them over from the old location once."""
import importlib.util
import json
import os
import tempfile
import unittest

from _helpers import REPO


def load(state, old):
    spec = importlib.util.spec_from_file_location(
        'ingest', os.path.join(REPO, 'scripts', 'stirshaken_verification_ingest.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.STATE_FILE, mod.OLD_STATE_FILE = state, old
    return mod


class StateFile(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.new = os.path.join(self.tmp.name, 'new.json')
        self.old = os.path.join(self.tmp.name, 'old.json')

    def test_default_is_outside_the_code_tree(self):
        mod = load(self.new, self.old)
        spec = importlib.util.spec_from_file_location(
            'ingest2', os.path.join(REPO, 'scripts', 'stirshaken_verification_ingest.py'))
        fresh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fresh)
        if 'STIRSHAKEN_INGEST_STATE' not in os.environ:
            self.assertTrue(fresh.STATE_FILE.startswith('/var/lib/dsiprouter/'))
        self.assertTrue(mod)

    def test_old_offsets_carried_over_then_old_file_removed(self):
        with open(self.old, 'w') as fh:
            json.dump({'/var/log/kamailio.log': 1234}, fh)
        mod = load(self.new, self.old)
        state = mod._load_state()
        self.assertEqual(state, {'/var/log/kamailio.log': 1234})
        mod._save_state(state)
        self.assertFalse(os.path.exists(self.old))
        with open(self.new) as fh:
            self.assertEqual(json.load(fh), {'/var/log/kamailio.log': 1234})

    def test_new_file_wins_and_missing_is_empty(self):
        mod = load(self.new, self.old)
        self.assertEqual(mod._load_state(), {})
        with open(self.new, 'w') as fh:
            json.dump({'a': 1}, fh)
        with open(self.old, 'w') as fh:
            json.dump({'a': 0}, fh)
        self.assertEqual(mod._load_state(), {'a': 1})


if __name__ == '__main__':
    unittest.main()
