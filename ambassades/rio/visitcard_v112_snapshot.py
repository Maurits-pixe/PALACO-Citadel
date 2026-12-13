"""Independent byte-pinned SQLite snapshots for local historical verification.

Pins must be obtained from a trusted source outside the supplied archive.
No filesystem paths or live producer connections are accepted here.
"""
import hashlib
import hmac
import sqlite3
from contextlib import contextmanager, ExitStack

ROLES=("handoff_db","retention_db","challenge_db")
MAX_DATABASE_BYTES=32*1024*1024
MAX_TOTAL_BYTES=96*1024*1024

@contextmanager
def isolated_runtime(snapshots, pins):
    if (type(snapshots) is not dict or type(pins) is not dict
        or set(snapshots)!=set(ROLES) or set(pins)!=set(ROLES)):
        raise ValueError("snapshot roles incomplete")
    # Capture immutable byte references before checking or opening databases.
    bodies=tuple(snapshots[role] for role in ROLES)
    expected=tuple(pins[role] for role in ROLES)
    if any(type(body) is not bytes or not 100<=len(body)<=MAX_DATABASE_BYTES
           or not body.startswith(b"SQLite format 3\x00") for body in bodies):
        raise ValueError("invalid SQLite snapshot")
    if sum(map(len,bodies))>MAX_TOTAL_BYTES:
        raise ValueError("snapshot budget exceeded")
    digests=tuple(hashlib.sha256(body).hexdigest() for body in bodies)
    if len(set(digests))!=len(ROLES):
        raise ValueError("duplicate snapshot bytes")
    for pin,digest in zip(expected,digests):
        if (type(pin) is not str or len(pin)!=64
            or any(c not in "0123456789abcdef" for c in pin)
            or not hmac.compare_digest(pin,digest)):
            raise ValueError("independent snapshot pin mismatch")
    with ExitStack() as stack:
        runtime={}
        for role,body in zip(ROLES,bodies):
            db=sqlite3.connect(":memory:")
            stack.callback(db.close)
            db.deserialize(body)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            if db.execute("PRAGMA quick_check(1)").fetchone()!=("ok",):
                raise ValueError("invalid snapshot integrity")
            runtime[role]=db
        yield runtime

def execution_permitted(*args,**kwargs):
    return False
