"""scripts/stirshaken_verification_ingest.py keeps its offsets in a private
root-owned directory outside the code tree, refuses unsafe state, and carries
offsets over from the legacy locations once."""
import contextlib
import importlib.util
import io
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from _helpers import REPO

SCRIPT = os.path.join(REPO, 'scripts', 'stirshaken_verification_ingest.py')
GOOD = {'kamailio': {'inode': 5, 'offset': 1234}}


def load(env=None):
    """Fresh module import under a controlled environment."""
    with mock.patch.dict(os.environ):
        os.environ.pop('STIRSHAKEN_INGEST_STATE', None)
        if env:
            os.environ['STIRSHAKEN_INGEST_STATE'] = env
        spec = importlib.util.spec_from_file_location('ingest', SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    mod.STATE_OWNER_UID = os.getuid()
    return mod


def read(path):
    with open(path) as fh:
        return json.load(fh)


def write(path, obj):
    with open(path, 'w') as fh:
        json.dump(obj, fh)
    os.chmod(path, 0o644)   # independent of the umask


class Base(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, 'state')
        os.mkdir(self.dir, 0o700)
        self.new = os.path.join(self.dir, 'state.json')
        self.old1 = os.path.join(self.tmp.name, 'old1.json')
        self.old2 = os.path.join(self.tmp.name, 'old2.json')

    def mod(self, overridden=True, legacy=True):
        m = load(self.new)
        m.STATE_OVERRIDDEN = overridden
        if legacy:
            m.LEGACY_STATE_FILES = (self.old1, self.old2)
        return m


class Paths(unittest.TestCase):

    def test_default_path(self):
        m = load()
        self.assertEqual(m.STATE_FILE, '/var/lib/dsiprouter-ingest/stirshaken_ingest_state.json')
        self.assertFalse(m.STATE_OVERRIDDEN)
        self.assertIn('/var/lib/dsiprouter/stirshaken_ingest_state.json', m.LEGACY_STATE_FILES)
        self.assertIn('/opt/dsiprouter/scripts/.stirshaken_ingest_state.json',
                      m.LEGACY_STATE_FILES)

    def test_env_override(self):
        m = load('/x/y/state.json')
        self.assertEqual(m.STATE_FILE, '/x/y/state.json')
        self.assertTrue(m.STATE_OVERRIDDEN)


class StateDir(Base):

    def test_created_0700_when_missing(self):
        sub = os.path.join(self.tmp.name, 'fresh')
        m = load(os.path.join(sub, 's.json'))
        self.assertEqual(m._ensure_state_dir(), sub)
        self.assertEqual(stat.S_IMODE(os.stat(sub).st_mode), 0o700)

    def test_symlinked_dir_refused(self):
        link = os.path.join(self.tmp.name, 'lnk')
        os.symlink(self.dir, link)
        m = load(os.path.join(link, 's.json'))
        with self.assertRaises(m.StateError):
            m._ensure_state_dir()

    def test_group_world_writable_refused(self):
        os.chmod(self.dir, 0o770)
        m = self.mod()
        with self.assertRaises(m.StateError):
            m._ensure_state_dir()

    def test_wrong_owner_refused(self):
        m = self.mod()
        m.STATE_OWNER_UID = os.getuid() + 1
        with self.assertRaises(m.StateError):
            m._ensure_state_dir()


class Load(Base):

    def test_missing_is_first_run(self):
        self.assertIsNone(self.mod()._load_state())

    def test_roundtrip(self):
        m = self.mod()
        m._save_state(GOOD)
        self.assertEqual(m._load_state(), GOOD)
        self.assertEqual(stat.S_IMODE(os.stat(self.new).st_mode), 0o600)

    def test_symlinked_state_file_refused(self):
        write(self.old1, GOOD)
        os.symlink(self.old1, self.new)
        m = self.mod()
        with self.assertRaises(m.StateError):
            m._load_state()

    def test_fifo_refused(self):
        os.mkfifo(self.new)
        m = self.mod()
        with self.assertRaises(m.StateError):
            m._load_state()

    def test_oversize_refused(self):
        m = self.mod()
        m.STATE_MAX_BYTES = 10
        write(self.new, GOOD)
        with self.assertRaises(m.StateError):
            m._load_state()

    def test_corrupt_json_is_error_not_first_run(self):
        with open(self.new, 'w') as fh:
            fh.write('{nope')
        os.chmod(self.new, 0o644)
        m = self.mod()
        with self.assertRaises(m.StateError):
            m._load_state()

    def test_non_dict_is_error(self):
        write(self.new, [1, 2])
        m = self.mod()
        with self.assertRaises(m.StateError):
            m._load_state()

    def test_malformed_entry_in_active_file_is_error(self):
        for bad in ({'inode': 1, 'offset': -1}, 5, {'inode': True, 'offset': 1}):
            write(self.new, {'kamailio': {'inode': 1, 'offset': 2}, 'nginx': bad})
            m = self.mod()
            with self.assertRaises(m.StateError) as cm:
                m._load_state()
            self.assertIn("'nginx'", str(cm.exception))

    def test_active_file_wrong_owner_is_error(self):
        write(self.new, GOOD)
        m = self.mod()
        m.STATE_OWNER_UID = os.getuid() + 1
        with self.assertRaises(m.StateError):
            m._load_state()

    def test_active_file_group_writable_is_error(self):
        write(self.new, GOOD)
        for mode in (0o664, 0o646):
            os.chmod(self.new, mode)
            m = self.mod()
            with self.assertRaises(m.StateError):
                m._load_state()

    def test_main_exits_nonzero_before_sql_on_malformed_entry(self):
        write(self.new, {'kamailio': {'inode': 1, 'offset': 2},
                         'nginx': {'inode': 1, 'offset': -1}})
        m = self.mod()
        with mock.patch.object(m, '_run_sql') as sql, \
                mock.patch.object(m.subprocess, 'run') as run, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as cm:
                m.main()
        self.assertEqual(cm.exception.code, 1)
        self.assertIn("malformed entry 'nginx'", err.getvalue())
        sql.assert_not_called()
        run.assert_not_called()

    def test_main_exits_nonzero_before_sql_on_corrupt_state(self):
        with open(self.new, 'w') as fh:
            fh.write('garbage')
        os.chmod(self.new, 0o644)
        m = self.mod()
        with mock.patch.object(m, '_run_sql') as sql, \
                mock.patch.object(m.subprocess, 'run') as run, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as cm:
                m.main()
        self.assertEqual(cm.exception.code, 1)
        self.assertIn('not valid JSON', err.getvalue())
        sql.assert_not_called()
        run.assert_not_called()

    def test_main_exits_nonzero_on_unsafe_dir(self):
        os.chmod(self.dir, 0o777)
        m = self.mod()
        with mock.patch.object(m, '_run_sql') as sql, \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                m.main()
        sql.assert_not_called()


class Lock(Base):

    def test_lock_in_state_dir_and_symlink_refused(self):
        m = self.mod()
        # a planted symlink where the lock goes must not be followed
        target = os.path.join(self.tmp.name, 'victim')
        with open(target, 'w') as fh:
            fh.write('keep')
        os.symlink(target, os.path.join(self.dir, m.LOCK_NAME))
        with mock.patch.object(m, '_run_sql') as sql, \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(OSError):
                m.main()
        sql.assert_not_called()
        with open(target) as fh:
            self.assertEqual(fh.read(), 'keep')
        self.assertFalse(hasattr(m, 'LOCK_FILE'))


class Legacy(Base):

    def test_migrates_from_each_legacy_path(self):
        for first, second in ((self.old1, self.old2), (self.old2, self.old1)):
            for p in (self.old1, self.old2, self.new):
                if os.path.lexists(p):
                    os.remove(p)
            write(first, GOOD)
            m = self.mod(overridden=False)
            st = m._load_state()
            self.assertEqual(st, GOOD)
            m._save_state(st)
            self.assertFalse(os.path.lexists(first))
            self.assertEqual(read(self.new), GOOD)

    def test_new_file_wins_and_legacy_untouched_until_save(self):
        write(self.new, {'kamailio': {'inode': 9, 'offset': 9}})
        write(self.old1, GOOD)
        m = self.mod(overridden=False)
        self.assertEqual(m._load_state(), {'kamailio': {'inode': 9, 'offset': 9}})
        self.assertTrue(os.path.exists(self.old1))

    def test_both_legacy_removed_after_save(self):
        write(self.old1, GOOD)
        write(self.old2, GOOD)
        m = self.mod(overridden=False)
        m._save_state(m._load_state())
        self.assertFalse(os.path.lexists(self.old1))
        self.assertFalse(os.path.lexists(self.old2))

    def test_no_legacy_read_or_delete_when_overridden(self):
        write(self.old1, GOOD)
        m = self.mod(overridden=True)
        self.assertIsNone(m._load_state())
        m._save_state({})
        self.assertTrue(os.path.exists(self.old1))

    def test_realpath_guard_never_deletes_active_file(self):
        link = os.path.join(self.tmp.name, 'alias.json')
        m = self.mod(overridden=False)
        os.symlink(self.new, link)
        m.LEGACY_STATE_FILES = (link, self.old2)
        m._save_state(GOOD)
        self.assertTrue(os.path.lexists(link))
        self.assertEqual(read(self.new), GOOD)

    def test_unsafe_legacy_ignored_with_warning(self):
        write(self.old2, GOOD)
        os.symlink(self.old2, self.old1)   # old1 is a symlink: refused, not followed
        m = self.mod(overridden=False)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            st = m._load_state()
        self.assertEqual(st, GOOD)         # came from old2
        self.assertIn('ignoring legacy', err.getvalue())

    def test_legacy_wrong_owner_ignored(self):
        write(self.old1, GOOD)
        m = self.mod(overridden=False)
        m.STATE_OWNER_UID = os.getuid() + 1
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIsNone(m._load_state())
        self.assertIn('ignoring legacy', err.getvalue())
        self.assertIn('not owned', err.getvalue())

    def test_legacy_group_writable_ignored(self):
        write(self.old1, GOOD)
        os.chmod(self.old1, 0o664)
        write(self.old2, {'kamailio': {'inode': 7, 'offset': 7}})
        m = self.mod(overridden=False)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            st = m._load_state()
        self.assertEqual(st, {'kamailio': {'inode': 7, 'offset': 7}})  # old2 used
        self.assertIn('group/world-writable', err.getvalue())

    def test_legacy_with_malformed_entry_ignored_entirely(self):
        write(self.old1, {'kamailio': {'inode': 1, 'offset': 2},
                          'nginx': {'inode': 1, 'offset': -1}})
        m = self.mod(overridden=False)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertIsNone(m._load_state())
        self.assertIn('ignoring legacy', err.getvalue())

    def test_corrupt_legacy_ignored_is_first_run(self):
        with open(self.old1, 'w') as fh:
            fh.write('xx')
        os.chmod(self.old1, 0o644)
        m = self.mod(overridden=False)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIsNone(m._load_state())


class Save(Base):

    def test_temp_removed_when_replace_fails(self):
        m = self.mod()
        with mock.patch.object(m.os, 'replace', side_effect=OSError('boom')):
            with self.assertRaises(OSError):
                m._save_state(GOOD)
        self.assertEqual(os.listdir(self.dir), [])

    def test_fsync_called_for_file_and_dir(self):
        m = self.mod()
        with mock.patch.object(m.os, 'fsync', wraps=os.fsync) as fs:
            m._save_state(GOOD)
        self.assertGreaterEqual(fs.call_count, 2)
        self.assertEqual(os.listdir(self.dir), ['state.json'])

    def test_planted_tmp_symlink_not_followed(self):
        victim = os.path.join(self.tmp.name, 'victim')
        write(victim, 'keep')
        os.symlink(victim, self.new + '.tmp')
        self.mod()._save_state(GOOD)
        self.assertEqual(read(victim), 'keep')

    def test_save_refuses_unsafe_dir(self):
        os.chmod(self.dir, 0o777)
        m = self.mod()
        with self.assertRaises(m.StateError):
            m._save_state(GOOD)


if __name__ == '__main__':
    unittest.main()
