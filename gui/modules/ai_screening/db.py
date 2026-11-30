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
    # Raw connection, not the SQLAlchemy engine: @dsip_actor is never set on
    # it, so the row-change audit (resources/audit) attributes changes made
    # here by db_user (the kamailio account) only, not by GUI user.
    conn = pymysql.connect(
        host=settings.KAM_DB_HOST if isinstance(settings.KAM_DB_HOST, str) else settings.KAM_DB_HOST[0],
        port=int(settings.KAM_DB_PORT),
        user=settings.KAM_DB_USER,
        password=_kam_db_pass(),
        database=settings.KAM_DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )
    try:
        yield conn
    finally:
        conn.close()
