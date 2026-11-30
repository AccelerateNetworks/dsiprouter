import sys
if sys.path[0] != '/etc/dsiprouter/gui':
    sys.path.insert(0, '/etc/dsiprouter/gui')

from contextlib import contextmanager
import pymysql
import pymysql.cursors
import settings
from util.security import AES_CTR


def _kam_db_pass():
    # KAM_DB_PASS is stored AES_CTR-encrypted (bytes) once dsiprouter has been
    # configured through the GUI -- see database/__init__.py:createDBURI(),
    # which does the same isinstance/decrypt check. Plain-string values (e.g.
    # a fresh install's default) pass through unchanged. Copied verbatim from
    # modules/ocnfraud/db.py -- pure connection-string boilerplate, not
    # ocnfraud-specific.
    db_pass = settings.KAM_DB_PASS
    if isinstance(db_pass, bytes):
        db_pass = AES_CTR.decrypt(db_pass)
    return db_pass


@contextmanager
def connection():
    conn = pymysql.connect(
        host=settings.KAM_DB_HOST if isinstance(settings.KAM_DB_HOST, str) else settings.KAM_DB_HOST[0],
        port=int(settings.KAM_DB_PORT),
        user=settings.KAM_DB_USER,
        password=_kam_db_pass(),
        database=settings.KAM_DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )
    # Raw connection, not the SQLAlchemy engine: carry the GUI user to the
    # row-change audit triggers (resources/audit) as the engine's hooks do
    try:
        from util.audit import currentActor
        actor = currentActor()
        if actor:
            with conn.cursor() as cur:
                cur.execute('SET @dsip_actor = %s', (actor,))
    except Exception as ex:
        # the write still goes through, attributed to the DB account only
        try:
            from util.audit import _warn
            _warn('audit: could not set @dsip_actor on a raw connection: %s', type(ex).__name__)
        except Exception:
            pass
    try:
        yield conn
    finally:
        conn.close()
